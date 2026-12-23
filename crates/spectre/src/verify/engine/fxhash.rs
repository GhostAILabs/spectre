//! Fast, deterministic, non-cryptographic `FxHasher` for internal verifier sets and maps.

use core::hash::{BuildHasherDefault, Hasher};
use std::collections::{HashMap, HashSet};

const K: u64 = 0x517c_c1b7_2722_0a95;

#[derive(Default)]
pub(crate) struct FxHasher {
    hash: u64,
}

impl FxHasher {
    #[inline]
    fn add_to_hash(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(K);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let chunk: [u8; 8] = bytes[..8].try_into().expect("slice length >= 8");
            self.add_to_hash(u64::from_ne_bytes(chunk));
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let chunk: [u8; 4] = bytes[..4].try_into().expect("slice length >= 4");
            self.add_to_hash(u64::from(u32::from_ne_bytes(chunk)));
            bytes = &bytes[4..];
        }
        if bytes.len() >= 2 {
            let chunk: [u8; 2] = bytes[..2].try_into().expect("slice length >= 2");
            self.add_to_hash(u64::from(u16::from_ne_bytes(chunk)));
            bytes = &bytes[2..];
        }
        if let Some(&byte) = bytes.first() {
            self.add_to_hash(u64::from(byte));
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add_to_hash(u64::from(i));
    }

    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.add_to_hash(u64::from(i));
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add_to_hash(u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add_to_hash(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add_to_hash(i as u64);
    }

    #[inline]
    fn finish(&self) -> u64 {
        let mut h = self.hash;
        h ^= h >> 33;
        h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
        h ^= h >> 33;
        h
    }
}

pub(crate) type FxBuildHasher = BuildHasherDefault<FxHasher>;
pub(crate) type FxHashSet<T> = HashSet<T, FxBuildHasher>;
#[allow(dead_code)]
pub(crate) type FxHashMap<K, V> = HashMap<K, V, FxBuildHasher>;

#[cfg(test)]
mod tests {
    use core::hash::{Hash, Hasher};

    use super::FxHasher;

    #[test]
    fn high_bit_shifted_keys_distribute_across_low_buckets() {
        let mut buckets = [0usize; 1024];
        for i in 0..1024u64 {
            let key = i << 40;
            let mut hasher = FxHasher::default();
            key.hash(&mut hasher);
            let h = hasher.finish();
            buckets[(h & 1023) as usize] += 1;
        }
        let occupied = buckets.iter().filter(|&&c| c > 0).count();
        let max_load = buckets.iter().copied().max().unwrap_or(0);
        assert!(
            occupied >= 500,
            "expected shifted keys to occupy >= 500 of 1024 low buckets, got {occupied}"
        );
        assert!(
            max_load <= 16,
            "expected max bucket load <= 16 for shifted keys, got {max_load}"
        );
    }
}
