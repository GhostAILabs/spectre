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
        while let Some((&chunk, rest)) = bytes.split_first_chunk::<8>() {
            self.add_to_hash(u64::from_ne_bytes(chunk));
            bytes = rest;
        }
        if let Some((&chunk, rest)) = bytes.split_first_chunk::<4>() {
            self.add_to_hash(u64::from(u32::from_ne_bytes(chunk)));
            bytes = rest;
        }
        if let Some((&chunk, rest)) = bytes.split_first_chunk::<2>() {
            self.add_to_hash(u64::from(u16::from_ne_bytes(chunk)));
            bytes = rest;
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

    #[test]
    fn write_methods_and_xor_mixing_are_distinct() {
        let hash_bytes = |b: &[u8]| {
            let mut h = FxHasher::default();
            h.write(b);
            h.finish()
        };
        assert_ne!(
            hash_bytes(b"abcdefghijklmno"),
            hash_bytes(b"abcdefghijklmnp")
        );
        assert_ne!(hash_bytes(b"abcd"), hash_bytes(b"abce"));
        assert_ne!(hash_bytes(b"ab"), hash_bytes(b"ac"));
        assert_ne!(hash_bytes(b"a"), hash_bytes(b"b"));

        let mut hu8_a = FxHasher::default();
        hu8_a.write_u8(1);
        let mut hu8_b = FxHasher::default();
        hu8_b.write_u8(2);
        assert_ne!(hu8_a.finish(), hu8_b.finish());

        let mut hu16_a = FxHasher::default();
        hu16_a.write_u16(0x0102);
        let mut hu16_b = FxHasher::default();
        hu16_b.write_u16(0x0103);
        assert_ne!(hu16_a.finish(), hu16_b.finish());

        let mut hu32_a = FxHasher::default();
        hu32_a.write_u32(0x1234_5678);
        let mut hu32_b = FxHasher::default();
        hu32_b.write_u32(0x1234_5679);
        assert_ne!(hu32_a.finish(), hu32_b.finish());

        let mut husize_a = FxHasher::default();
        husize_a.write_usize(10);
        let mut husize_b = FxHasher::default();
        husize_b.write_usize(11);
        assert_ne!(husize_a.finish(), husize_b.finish());

        // Verify XOR mixing in add_to_hash and finish (OR would saturate high/all-ones bits).
        let mut h_xor = FxHasher::default();
        h_xor.write_u64(u64::MAX);
        h_xor.write_u64(u64::MAX);
        let h_val = h_xor.finish();
        let expected_raw = (0u64.rotate_left(5) ^ u64::MAX).wrapping_mul(super::K);
        let expected_raw = (expected_raw.rotate_left(5) ^ u64::MAX).wrapping_mul(super::K);
        let mut expected = expected_raw;
        expected ^= expected >> 33;
        expected = expected.wrapping_mul(0xff51_afd7_ed55_8ccd);
        expected ^= expected >> 33;
        assert_eq!(h_val, expected);
    }
}
