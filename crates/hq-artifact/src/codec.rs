//! Encoding primitives shared by snapshot and log records.
use hq_core::HQ_FINGERPRINT_SIZE;
use serde::Serialize;
use std::io;

/// Computes standard IEEE 802.3 CRC32 (polynomial `0xEDB8_8320`, zero external crates).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Encode a fixed-size HQS1 fingerprint using lowercase hex.
pub fn fingerprint_hex(bytes: &[u8; HQ_FINGERPRINT_SIZE]) -> String {
    hex(bytes)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub(crate) mod serde_fp_hex {
    use hq_core::HQ_FINGERPRINT_SIZE;
    use serde::{de, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; HQ_FINGERPRINT_SIZE], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&super::fingerprint_hex(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; HQ_FINGERPRINT_SIZE], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s: String = serde::Deserialize::deserialize(deserializer)?;
        if s.len() != HQ_FINGERPRINT_SIZE * 2 {
            return Err(de::Error::custom(format!(
                "expected 112 hex chars for 56-byte HQS1 fingerprint, got {}",
                s.len()
            )));
        }
        // Validate ASCII before slicing at two-byte boundaries. from_str_radix
        // on its own also accepts a leading plus sign.
        if !s.as_bytes().iter().all(u8::is_ascii_hexdigit) {
            return Err(de::Error::custom("invalid hex in HQS1 fingerprint"));
        }
        let mut out = [0u8; HQ_FINGERPRINT_SIZE];
        for (i, dst) in out.iter_mut().enumerate() {
            *dst = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
                .map_err(|_| de::Error::custom("invalid hex in HQS1 fingerprint"))?;
        }
        Ok(out)
    }
}

pub(crate) mod optional_sha256 {
    use serde::{de, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        digest: &Option<[u8; 32]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match digest {
            Some(bytes) => serializer.serialize_str(&super::hex(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 32]>, D::Error> {
        let Some(s) = Option::<String>::deserialize(d)? else {
            return Ok(None);
        };
        if s.len() != 64 || !s.as_bytes().iter().all(u8::is_ascii_hexdigit) {
            return Err(de::Error::custom("expected a 64-digit SHA-256 hex string"));
        }
        let mut bytes = [0; 32];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(de::Error::custom)?;
        }
        Ok(Some(bytes))
    }
}

pub(crate) fn jsonl<T: Serialize>(records: &[T]) -> io::Result<String> {
    let mut out = String::new();
    for r in records {
        let line =
            serde_json::to_string(r).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

pub(crate) fn sql_table(table_name: &str, fallback: &str) -> String {
    let name: String = table_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() {
        fallback.to_owned()
    } else {
        name
    }
}
