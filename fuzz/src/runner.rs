//! Runs a target over a fixed number of seeded cases on every core. A case fails on a panic (also
//! one that the C boundary caught), a broken property, memory that is not given back, memory out of
//! proportion to the input, or no progress for a while.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, Once};
use std::thread;
use std::time::{Duration, Instant};

use crate::alloc::measure;
use crate::arena::numbers_in;
use crate::engine::Rng;

/// One parser under test. `run` takes any bytes at all and names the outcome: "ok", or the parser's
/// own fixed reason for refusing. It panics if a property does not hold.
pub struct Target {
    pub name: &'static str,
    pub generate: fn(&mut Rng) -> Vec<u8>,
    pub run: fn(&[u8]) -> &'static str,
    /// Whether every case must free all it allocated. Not for state that outlives a case.
    pub frees_all: bool,
    /// Outcomes that a full run must reach. If one is missing, the fuzzer has gone shallow.
    pub reaches: &'static [&'static str],
}

const DEFAULT_SEED: u64 = 0x5eed_7ee0_2026_1226;
const DEFAULT_ITERS: u64 = if cfg!(fuzz_release) { 500_000 } else { 5_000 };
const FULL_RUN: u64 = 200_000;
const HANG: Duration = Duration::from_secs(30);
const BATCH: u64 = 64;

/// What a case may hold at its worst: the parsers keep at most some tens of bytes per input byte.
/// The fixed part is for certificates, signatures and the 256 KiB answer buffers.
fn most_memory(input: usize) -> usize {
    (2 << 20) + 100 * input
}

thread_local! {
    static PANICS: Cell<u64> = const { Cell::new(0) };
}

/// Counts panics per thread, since the C boundary turns one into a status that could go unseen.
fn count_panics() {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let print = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            PANICS.set(PANICS.get() + 1);
            print(info);
        }));
    });
}

fn env(name: &str) -> Option<u64> {
    let raw = std::env::var(name).ok()?;
    let parsed = match raw.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => raw.replace('_', "").parse(),
    };
    Some(parsed.unwrap_or_else(|_| panic!("{name} is not a number: {raw}")))
}

pub fn iterations() -> u64 {
    env("FUZZ_ITERS").unwrap_or(DEFAULT_ITERS)
}

pub fn seed() -> u64 {
    env("FUZZ_SEED").unwrap_or(DEFAULT_SEED)
}

fn artifacts() -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("artifacts");
    fs::create_dir_all(&dir).expect("artifacts folder");
    dir
}

/// Runs one input and says what is wrong with it, if anything is.
fn attempt(target: &Target, input: &[u8]) -> Result<(&'static str, usize), String> {
    let once = || {
        let panics = PANICS.get();
        let run = || catch_unwind(AssertUnwindSafe(|| (target.run)(input)));
        let (outcome, left, peak) = measure(run);
        let label = outcome.map_err(|_| "it panicked or broke a property".to_string())?;
        if PANICS.get() != panics {
            return Err("a panic was caught inside the library".to_string());
        }
        Ok((label, left, peak))
    };
    let (label, mut left, peak) = once()?;
    if target.frees_all && left != 0 {
        // Something set up once and kept is not a leak; a leak shows every time.
        left = once()?.1;
        if left != 0 {
            return Err(format!("{left} bytes were not freed"));
        }
    }
    let most = most_memory(input.len());
    if peak > most {
        return Err(format!("{peak} bytes held for an input of {}", input.len()));
    }
    Ok((label, peak))
}

/// The cases each worker is on, in a file: it survives a crash that nothing in the process can
/// catch, and then names the few cases to replay.
struct InFlight {
    path: PathBuf,
    /// The seed, and then the case of each worker.
    cases: &'static [AtomicU64],
}

impl InFlight {
    fn new(target: &Target, seed: u64, workers: usize) -> Self {
        let path = artifacts().join(format!("in-flight-{}", target.name));
        if let Ok(old) = fs::read(&path) {
            let words = old.as_chunks::<8>().0.iter();
            let words: Vec<u64> = words.map(|w| u64::from_ne_bytes(*w)).collect();
            if let Some((seed, cases)) = words.split_first() {
                println!(
                    "[{}] the last run did not end; it was at FUZZ_SEED={seed:#x}, FUZZ_INDEX one of {cases:?}",
                    target.name
                );
            }
            // A run that is still going keeps its own file.
            fs::remove_file(&path).expect("in-flight file");
        }
        let mut options = File::options();
        let file = options.read(true).write(true).create_new(true).open(&path);
        let cases = numbers_in(&file.expect("in-flight file"), workers + 1);
        cases[0].store(seed, Relaxed);
        Self { path, cases }
    }

    fn set(&self, worker: usize, index: u64) {
        self.cases[worker + 1].store(index, Relaxed);
    }
}

fn fail(target: &Target, input: &[u8], from: &str, why: &str) -> String {
    let name = target.name;
    let hash = tl_tee_core::crypto::sha256_hex(input);
    let path = artifacts().join(format!("{name}-{}.bin", &hash[..16]));
    fs::write(&path, input).expect("artifact");
    let path = path.display();
    format!("[{name}] {why}\n  case: {from}\n  input: {path} ({} bytes)\n  replay: FUZZ_REPLAY={path} cargo test --release --test {name} -- --nocapture", input.len())
}

/// Runs `target` as the environment asks: one saved input (`FUZZ_REPLAY`), one case (`FUZZ_INDEX`)
/// or `FUZZ_ITERS` cases from `FUZZ_SEED` on. Panics if any case fails.
pub fn fuzz(target: &Target) {
    fuzz_cases(target, iterations());
}

pub fn fuzz_cases(target: &Target, iters: u64) {
    count_panics();
    let (name, seed) = (target.name, seed());
    if let Ok(path) = std::env::var("FUZZ_REPLAY") {
        let input = fs::read(&path).expect("FUZZ_REPLAY names a file");
        let label = attempt(target, &input).map(|(label, _)| label);
        println!("[{name}] {path}: {label:?}");
        assert!(label.is_ok(), "the input still fails");
        return;
    }
    if let Some(index) = env("FUZZ_INDEX") {
        let input = (target.generate)(&mut Rng::for_case(seed, name, index));
        let start = String::from_utf8_lossy(&input[..input.len().min(600)]).into_owned();
        println!("[{name}] case {index}, {} bytes: {start:?}", input.len());
        match attempt(target, &input) {
            Ok((label, _)) => println!("[{name}] outcome: {label}"),
            Err(why) => panic!("{}", fail(target, &input, &format!("index {index}"), &why)),
        }
        return;
    }

    let cores = thread::available_parallelism().map_or(4, |n| n.get());
    let threads = env("FUZZ_THREADS").map_or(cores, |n| n.max(1) as usize);
    let in_flight = InFlight::new(target, seed, threads);
    let (next, done, stop) = (AtomicU64::new(0), AtomicU64::new(0), AtomicBool::new(false));
    let failures = Mutex::new(Vec::new());
    let totals = Mutex::new((BTreeMap::<&str, u64>::new(), 0u64, 0usize));
    // When each worker began its case, in milliseconds from `start`, and which one it is.
    let clocks: Vec<_> = (0..threads)
        .map(|_| (AtomicU64::new(0), AtomicU64::new(0)))
        .collect();
    let start = Instant::now();
    let millis = || start.elapsed().as_millis() as u64;

    let work = |worker: usize| {
        let (mut outcomes, mut bytes, mut peak) = (BTreeMap::<&str, u64>::new(), 0, 0);
        'batches: while !stop.load(Relaxed) {
            let first = next.fetch_add(BATCH, Relaxed);
            for index in first..(first + BATCH).min(iters) {
                in_flight.set(worker, index);
                clocks[worker].1.store(index, Relaxed);
                clocks[worker].0.store(millis(), Relaxed);
                let input = (target.generate)(&mut Rng::for_case(seed, name, index));
                match attempt(target, &input) {
                    Ok((label, held)) => {
                        *outcomes.entry(label).or_default() += 1;
                        peak = peak.max(held);
                    }
                    Err(why) => {
                        let from = format!("FUZZ_SEED={seed:#x} FUZZ_INDEX={index}");
                        failures
                            .lock()
                            .unwrap()
                            .push(fail(target, &input, &from, &why));
                        stop.store(true, Relaxed);
                        break 'batches;
                    }
                }
                bytes += input.len() as u64;
                done.fetch_add(1, Relaxed);
            }
            if first + BATCH >= iters {
                break;
            }
        }
        clocks[worker].0.store(u64::MAX, Relaxed);
        let mut totals = totals.lock().unwrap();
        for (label, n) in outcomes {
            *totals.0.entry(label).or_default() += n;
        }
        totals.1 += bytes;
        totals.2 = totals.2.max(peak);
    };
    thread::scope(|scope| {
        let work = &work;
        let workers: Vec<_> = (0..threads).map(|w| scope.spawn(move || work(w))).collect();
        while !workers.iter().all(|w| w.is_finished()) {
            thread::sleep(Duration::from_millis(20));
            for (began, index) in &clocks {
                let stuck = millis().saturating_sub(began.load(Relaxed));
                if stuck > HANG.as_millis() as u64 {
                    let index = index.load(Relaxed);
                    println!("[{name}] HANG: FUZZ_SEED={seed:#x} FUZZ_INDEX={index}");
                    std::process::abort();
                }
            }
        }
    });

    let took = start.elapsed();
    let (outcomes, bytes, peak) = totals.into_inner().unwrap();
    let ran = done.load(Relaxed);
    let rate = ran as f64 / took.as_secs_f64();
    println!(
        "[{name}] {ran} cases in {:.2} s ({rate:.0}/s, {threads} threads, {} MiB of input, seed {seed:#x}); most memory held by one case: {} KiB",
        took.as_secs_f64(), bytes >> 20, peak >> 10
    );
    let mut ranked: Vec<_> = outcomes.iter().collect();
    ranked.sort_by_key(|(_, n)| std::cmp::Reverse(**n));
    let ranked: Vec<_> = ranked.iter().map(|(l, n)| format!("{l}={n}")).collect();
    println!(
        "[{name}]   {} outcomes: {}",
        ranked.len(),
        ranked.join(", ")
    );
    // Gone already if another run of this target began meanwhile.
    let _ = fs::remove_file(&in_flight.path);
    let failures = failures.into_inner().unwrap();
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
    assert_eq!(ran, iters);
    if iters >= FULL_RUN {
        let missed = target
            .reaches
            .iter()
            .filter(|l| !outcomes.contains_key(**l));
        let missed: Vec<_> = missed.collect();
        assert!(missed.is_empty(), "[{name}] never reached: {missed:?}");
    }
}

/// One input from libFuzzer. It aborts on a failure, which libFuzzer then saves.
pub fn one(target: &Target, input: &[u8]) {
    count_panics();
    if let Err(why) = attempt(target, input) {
        eprintln!("[{}] {why}", target.name);
        std::process::abort();
    }
}

/// Writes `count` generated cases to `folder`, as a first corpus for libFuzzer.
pub fn write_corpus(target: &Target, folder: &std::path::Path, count: u64) {
    fs::create_dir_all(folder).expect("corpus folder");
    for index in 0..count {
        let input = (target.generate)(&mut Rng::for_case(seed(), target.name, index));
        fs::write(folder.join(format!("{index:06}")), input).expect("corpus file");
    }
}
