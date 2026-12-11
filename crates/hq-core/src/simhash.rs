//! Deterministic 64-bit SimHash encoder (`simhash_64`) for text similarity search.

const FNV_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01B3;

/// Computes the standard 64-bit FNV-1a hash of a byte slice.
#[inline]
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Avalanche finalizer (Murmur3 `fmix64`) ensuring uniform bit distribution across all 64 bits,
/// even for short 3-character trigrams.
#[inline]
fn mix64(mut h: u64) -> u64 {
    h ^= h >> 33;
    h = h.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    h ^= h >> 33;
    h = h.wrapping_mul(0xC4CE_B9FE_1A85_EC53);
    h ^ (h >> 33)
}

#[inline]
fn hash_feature(prefix: &[u8], token: &str) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    for &b in prefix {
        hash ^= b as u64;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    for &b in token.as_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    mix64(hash)
}

#[inline]
fn vote_hash(acc: &mut [i32; 64], hash: u64, weight: i32) {
    for (i, slot) in acc.iter_mut().enumerate() {
        if ((hash >> i) & 1) == 1 {
            *slot += weight;
        } else {
            *slot -= weight;
        }
    }
}

/// Encodes `text` into a 64-bit locality-sensitive SimHash fingerprint.
///
/// Pipeline (Section 3.1 / Stage 5):
/// 1. Normalizes text to Unicode lowercase and splits on non-alphanumeric boundaries.
/// 2. Votes into a 64-bit accumulator using full words and character 3-grams (for typo resilience),
///    hashed via 64-bit FNV-1a with bit-avalanche mixing.
/// 3. Sets bit `i` to `1` iff `acc[i] > 0`.
pub fn simhash_64(text: &str) -> u64 {
    let mut acc = [0i32; 64];
    let normalized = text.to_lowercase();

    let mut char_buf: Vec<char> = Vec::new();
    let mut trigram_buf = String::with_capacity(12);

    for word in normalized.split(|c: char| !c.is_alphanumeric()) {
        if word.is_empty() {
            continue;
        }

        // Full word token vote
        let h_word = hash_feature(b"w:", word);
        vote_hash(&mut acc, h_word, 1);

        // Character 3-gram votes for typo & morphological resilience (UTF-8 safe)
        char_buf.clear();
        char_buf.extend(word.chars());
        if char_buf.len() >= 3 {
            for win in char_buf.windows(3) {
                trigram_buf.clear();
                for &ch in win {
                    trigram_buf.push(ch);
                }
                let h_tri = hash_feature(b"g:", &trigram_buf);
                vote_hash(&mut acc, h_tri, 1);
            }
        }
    }

    let mut result = 0u64;
    for (i, &v) in acc.iter().enumerate() {
        if v > 0 {
            result |= 1u64 << i;
        }
    }
    result
}

/// Exact Hamming distance between two 64-bit SimHash values.
#[inline]
pub fn hamming_distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}
