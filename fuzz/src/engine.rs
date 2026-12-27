//! A seeded random generator and byte mutators. Only `std`, so the regression tests of the three
//! crates include this file by path and need no new dependency.

/// SplitMix64. The same seed, target name and case index always give the same case.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn for_case(seed: u64, target: &str, index: u64) -> Self {
        let fnv = |h: u64, b: u8| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        let name = target.bytes().fold(0xcbf2_9ce4_8422_2325, fnv);
        let mut rng = Self(seed ^ name);
        let base = rng.u64();
        Self(base ^ index.wrapping_mul(0xd605_1d64_7e2b_4e8d))
    }

    pub fn u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn byte(&mut self) -> u8 {
        self.u64().to_be_bytes()[0]
    }

    /// A number in `0..n`; 0 if `n` is 0.
    pub fn below(&mut self, n: usize) -> usize {
        (self.u64() % (n.max(1) as u64)) as usize
    }

    /// A number in `low..=high`.
    pub fn range(&mut self, low: usize, high: usize) -> usize {
        low + self.below(high - low + 1)
    }

    /// True once in `n` times.
    pub fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    pub fn pick<'a, T: ?Sized>(&mut self, items: &[&'a T]) -> &'a T {
        items[self.below(items.len())]
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.byte()).collect()
    }

    pub fn array<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| self.byte())
    }

    /// A number at or next to a boundary that parsers get wrong, or any number at all.
    pub fn number(&mut self) -> u64 {
        const EDGES: [u64; 14] = [
            0,
            1,
            16,
            60,
            128,
            900,
            65_536,
            86_400,
            1_800_000_000,
            1 << 31,
            1 << 32,
            1 << 53,
            1 << 63,
            u64::MAX,
        ];
        match self.below(8) {
            0 => self.u64(),
            1 => self.u64() >> self.below(64),
            _ => {
                let edge = EDGES[self.below(EDGES.len())];
                edge.wrapping_add(self.below(3) as u64).wrapping_sub(1)
            }
        }
    }
}

fn span(rng: &mut Rng, len: usize) -> std::ops::Range<usize> {
    let start = rng.below(len + 1);
    let most = (len - start).min(if rng.one_in(8) { len } else { 24 });
    start..start + rng.below(most + 1)
}

/// Changes `data` with one to eight stacked steps: bit flips, boundary numbers, inserted, removed,
/// repeated and moved ranges, words from `dict`, and a splice with one of `others`.
pub fn havoc(rng: &mut Rng, data: &mut Vec<u8>, dict: &[&[u8]], others: &[&[u8]]) {
    for _ in 0..1 + rng.below(4) * rng.below(3) {
        let len = data.len();
        let at = rng.below(len);
        match rng.below(16) {
            0..=2 if len > 0 => data[at] ^= 1 << rng.below(8),
            3 if len > 0 => data[at] = rng.byte(),
            4 if len > 0 => {
                data[at] = [0, 1, 0x7f, 0x80, 0xff, b'"', b'\\', b'\r'][rng.below(8)];
            }
            5 if len > 0 => {
                let by = rng.range(1, 16) as u8;
                data[at] = match rng.one_in(2) {
                    true => data[at].wrapping_add(by),
                    false => data[at].wrapping_sub(by),
                };
            }
            6 if len >= 4 => {
                let at = rng.below(len - 3);
                let word = rng.number() as u32;
                data[at..at + 4].copy_from_slice(&word.to_be_bytes());
            }
            7 if len >= 8 => {
                let at = rng.below(len - 7);
                let word = rng.number().to_be_bytes();
                data[at..at + 8].copy_from_slice(&word);
            }
            8 => {
                let n = rng.range(1, 12);
                let new = rng.bytes(n);
                data.splice(at..at, new);
            }
            9 => drop(data.drain(span(rng, len))),
            10 => {
                let part = data[span(rng, len)].to_vec();
                let to = rng.below(len + 1);
                data.splice(to..to, part);
            }
            11 => {
                let part = data[span(rng, len)].to_vec();
                let to = rng.below(len - part.len() + 1);
                data[to..to + part.len()].copy_from_slice(&part);
            }
            12 | 13 if !dict.is_empty() => {
                let word = rng.pick(dict).to_vec();
                let over = if rng.one_in(2) { word.len() } else { 0 };
                data.splice(at..(at + over).min(len), word);
            }
            14 if !others.is_empty() => {
                let other = rng.pick(others);
                let tail = &other[rng.below(other.len() + 1)..];
                data.truncate(rng.below(len + 1));
                data.extend_from_slice(tail);
            }
            _ => data.truncate(rng.below(len + 1)),
        }
    }
}
