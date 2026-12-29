//! How PID 1 ends when it cannot go on. A panic may carry a piece of whatever was worked on, and the
//! host can read the console, so nothing of it is printed. `abort` would be a signal to PID 1 itself,
//! which the kernel may ignore; `_exit` ends the VM's one container for sure.

use std::path::Path;
use std::sync::{Mutex, PoisonError};

use crate::job::wipe_dir;
use crate::spawn::kill_every_program;

/// All that is ever said.
const LAST_WORD: &[u8] = b"tl-enclave-kernel: fatal\n";
pub const EXIT_CODE: i32 = 70;

/// Makes every panic end the process as [`end`] does.
pub fn on_panic(job_dir: &'static Path) {
    std::panic::set_hook(Box::new(move |_| end(job_dir)));
}

/// Maps static pre-job boot errors to distinct exit codes (71..=87) so operators can identify a
/// failed `harden_pid1` / boot invariant from the container exit status without printing anything
/// sensitive to the console. Unknown or runtime errors map to [`EXIT_CODE`] (70).
pub fn exit_code_for(code: &str) -> i32 {
    match code {
        "unexpected_capabilities" => 71,
        "missing_cap_syslog" => 72,
        "syslog_console_off_failed" => 73,
        "console_printk_active" => 74,
        "printk_unreadable" => 75,
        "ignore_loglevel_set" => 76,
        "ignore_loglevel_unreadable" => 77,
        "sysrq_enabled" | "sysrq_trigger_writable" | "sysrq_cmdline_enabled" => 78,
        "sysrq_unreadable" | "sysrq_trigger_stat_failed" => 79,
        "cap_ambient_clear_failed" => 80,
        "cap_syslog_drop_failed" => 81,
        "cap_syslog_remained" => 82,
        "swap_active" | "proc_swaps_unreadable" => 83,
        "dir_not_tmpfs" | "statfs_failed" => 84,
        "prctl_dumpable_failed"
        | "rlimit_core_failed"
        | "core_pattern_piped"
        | "core_pattern_unreadable"
        | "suid_dumpable_enabled"
        | "suid_dumpable_unreadable" => 85,
        "no_roots_in_image" | "no_build_time_in_image" => 86,
        "capget_failed" | "capbset_read_failed" => 87,
        _ => EXIT_CODE,
    }
}

/// Ends the other programs, deletes the job's folder as far as that goes, says [`LAST_WORD`] and exits
/// with [`EXIT_CODE`].
pub fn end(job_dir: &Path) -> ! {
    end_with_code(job_dir, EXIT_CODE)
}

/// Like [`end`], exiting with the caller's fixed status code (see [`exit_code_for`]).
/// A program that was just killed needs a moment to die, so the folder is tried for two seconds. What is
/// left then is in the VM's memory, and goes with it.
pub fn end_with_code(job_dir: &Path, exit_code: i32) -> ! {
    /// Held until the process is gone. A second thread that panics waits here for the first one's wipe,
    /// which its own exit would otherwise cut short.
    static ENDING: Mutex<()> = Mutex::new(());
    kill_every_program();
    let _first = ENDING.lock().unwrap_or_else(PoisonError::into_inner);
    let _ = wipe_dir(job_dir);
    // SAFETY: the bytes outlive the call that only reads them, and `_exit` takes nothing and does not
    // return. None of these runs anything else of this process.
    unsafe {
        // Whoever reads the console may have stopped, and a full pipe must not keep the VM alive.
        let flags = libc::fcntl(2, libc::F_GETFL);
        if flags >= 0 && libc::fcntl(2, libc::F_SETFL, flags | libc::O_NONBLOCK) >= 0 {
            libc::write(2, LAST_WORD.as_ptr().cast(), LAST_WORD.len());
        }
        libc::_exit(exit_code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::Barrier;
    use std::time::{Duration, Instant};

    /// Names the job's folder in the process that a test starts for itself.
    const ALONE: &str = "TL_TEST_FATAL_ALONE";

    fn alone(test: &str, job: &Path) -> Command {
        let mut alone = Command::new(std::env::current_exe().unwrap());
        let name = format!("fatal::tests::{test}");
        alone.args(["--exact", &name]).env(ALONE, job);
        alone
    }

    fn job(tag: &str) -> PathBuf {
        let job = std::env::temp_dir().join(format!("tl-fatal-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&job);
        std::fs::create_dir_all(job.join("in/deep")).unwrap();
        std::fs::write(job.join("in/deep/b0.bin"), b"messages").unwrap();
        job
    }

    /// BU-07: the exit of a second thread cut the first one's wipe short.
    #[test]
    fn threads_that_panic_together_wait_for_one_whole_wipe() {
        const THREADS: usize = 8;
        if let Some(job) = std::env::var_os(ALONE) {
            on_panic(PathBuf::from(job).leak());
            let together = Barrier::new(THREADS);
            std::thread::scope(|scope| {
                for _ in 0..THREADS {
                    scope.spawn(|| {
                        together.wait();
                        panic!("a private word")
                    });
                }
            });
            unreachable!("it went on after a panic");
        }
        let job = job("together");
        for i in 0..3000 {
            std::fs::write(job.join(format!("in/{i}")), b"messages").unwrap();
        }
        let test = "threads_that_panic_together_wait_for_one_whole_wipe";
        let ended = alone(test, &job).output().unwrap();
        assert_eq!(ended.status.code(), Some(EXIT_CODE), "{ended:?}");
        assert_eq!(ended.stderr, LAST_WORD, "said once");
        assert!(!job.exists());
    }

    /// BU-07: the host reads the console, or does not.
    #[test]
    fn a_console_that_nobody_reads_does_not_keep_the_process() {
        if let Some(job) = std::env::var_os(ALONE) {
            end(Path::new(&job));
        }
        let job = job("console");
        let (_unread, mut full) = std::io::pipe().unwrap();
        // SAFETY: changes a flag of a descriptor that is open here.
        let blocking = |on: bool| unsafe {
            let flags = if on { 0 } else { libc::O_NONBLOCK };
            assert!(libc::fcntl(full.as_raw_fd(), libc::F_SETFL, flags) >= 0);
        };
        blocking(false);
        while (&full).write(b"x").is_ok() {}
        blocking(true);
        full.flush().unwrap();
        let mut command = alone(
            "a_console_that_nobody_reads_does_not_keep_the_process",
            &job,
        );
        let command = command.stdout(Stdio::null()).stderr(full);
        let (mut child, started) = (command.spawn().unwrap(), Instant::now());
        let ended = loop {
            if let Some(ended) = child.try_wait().unwrap() {
                break ended;
            }
            if started.elapsed() > Duration::from_secs(20) {
                child.kill().unwrap();
                panic!("it waits for somebody to read");
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(ended.code(), Some(EXIT_CODE));
        assert!(!job.exists());
    }

    /// DC-13. The hook ends the process, so this runs alone in one of its own.
    #[test]
    fn a_panic_wipes_the_job_and_says_nothing_of_itself() {
        if let Some(job) = std::env::var_os(ALONE) {
            on_panic(PathBuf::from(job).leak());
            // Another thread than the main one, as most of PID 1's work is on.
            let _ = std::thread::spawn(|| panic!("a private word")).join();
            unreachable!("it went on after a panic");
        }
        let job = job("panic");
        let ended = alone("a_panic_wipes_the_job_and_says_nothing_of_itself", &job).output();
        let ended = ended.unwrap();
        assert_eq!(ended.status.code(), Some(EXIT_CODE), "{ended:?}");
        assert_eq!(ended.stderr, LAST_WORD);
        assert!(!String::from_utf8_lossy(&ended.stdout).contains("private"));
        assert!(!job.exists());
    }

    #[test]
    fn boot_error_exit_codes_are_distinct_and_default_to_exit_code() {
        let cases = [
            ("unexpected_capabilities", 71),
            ("missing_cap_syslog", 72),
            ("syslog_console_off_failed", 73),
            ("console_printk_active", 74),
            ("printk_unreadable", 75),
            ("ignore_loglevel_set", 76),
            ("ignore_loglevel_unreadable", 77),
            ("sysrq_enabled", 78),
            ("sysrq_trigger_writable", 78),
            ("sysrq_unreadable", 79),
            ("sysrq_trigger_stat_failed", 79),
            ("cap_ambient_clear_failed", 80),
            ("cap_syslog_drop_failed", 81),
            ("cap_syslog_remained", 82),
            ("swap_active", 83),
            ("proc_swaps_unreadable", 83),
            ("dir_not_tmpfs", 84),
            ("statfs_failed", 84),
            ("prctl_dumpable_failed", 85),
            ("rlimit_core_failed", 85),
            ("no_roots_in_image", 86),
            ("no_build_time_in_image", 86),
            ("capget_failed", 87),
            ("capbset_read_failed", 87),
        ];
        for (code, want) in cases {
            assert_eq!(exit_code_for(code), want, "{code}");
        }
        let mut unique: Vec<i32> = (71..=87).collect();
        let mut got: Vec<i32> = cases.iter().map(|(_, c)| *c).collect();
        got.sort_unstable();
        got.dedup();
        unique.sort_unstable();
        assert_eq!(got, unique);
        assert_eq!(exit_code_for("some_runtime_error"), EXIT_CODE);
        assert_eq!(exit_code_for(""), EXIT_CODE);
    }
}
