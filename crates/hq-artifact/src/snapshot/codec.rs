use super::{crc32_ieee, Snapshot, SnapshotEntry, HQSNAP_MAGIC, HQSNAP_V1_MAGIC, HQSNAP_VERSION};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;

// Apply the same field checks as Inspector before trusting a v2 digest.
// Keep the v1 wire contract unchanged, including skipped placeholders.
fn valid_measurements(e: &SnapshotEntry) -> bool {
    (0.0..=1.0).contains(&e.noise_ratio)
        && e.rs_payload_est.is_finite()
        && (e.skipped_large()
            || e.decoded_fingerprint().is_some_and(|fp| {
                // Finite harmonics can still overflow when squared.
                fp.energies()
                    .to_array()
                    .iter()
                    .chain(&fp.quaternion)
                    .all(|v| v.is_finite())
            }))
}

/// Encode a built or decoded snapshot in its original format.
///
/// # Panics
/// Panics on inconsistent manually constructed records. For untrusted objects
/// use [`try_encode_snapshot`]. Saving to a file uses the fallible interface.
pub fn encode_snapshot(snap: &Snapshot) -> Vec<u8> {
    try_encode_snapshot(snap).expect("inconsistent snapshot")
}

/// Validate the version and digest coverage before emitting any bytes.
pub fn try_encode_snapshot(snap: &Snapshot) -> io::Result<Vec<u8>> {
    let magic = match snap.version {
        1 => HQSNAP_V1_MAGIC,
        HQSNAP_VERSION => HQSNAP_MAGIC,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported snapshot version",
            ))
        }
    };
    let mut paths = std::collections::HashSet::new();
    let mut buf = Vec::with_capacity(64 + snap.entries.len() * 154);
    buf.extend_from_slice(magic);
    buf.extend_from_slice(&snap.version.to_le_bytes());
    buf.extend_from_slice(&snap.created_unix.to_le_bytes());
    buf.extend_from_slice(&snap.total_bytes.to_le_bytes());

    let label_bytes = snap.root_label.as_bytes();
    buf.extend_from_slice(&(label_bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(label_bytes);

    buf.extend_from_slice(&(snap.entries.len() as u32).to_le_bytes());

    for e in &snap.entries {
        if e.content_sha256.is_some() != (snap.version == HQSNAP_VERSION && !e.skipped_large()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "inconsistent SHA-256 coverage",
            ));
        }
        if snap.version == HQSNAP_VERSION && !valid_measurements(e) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid HQSNAP02 measurements",
            ));
        }
        if snap.version == HQSNAP_VERSION && !paths.insert(&e.rel_path) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "duplicate snapshot path",
            ));
        }
        let p = e.rel_path.as_bytes();
        buf.extend_from_slice(&(p.len() as u32).to_le_bytes());
        buf.extend_from_slice(p);
        buf.extend_from_slice(&e.size_bytes.to_le_bytes());
        buf.extend_from_slice(&e.mtime_unix.to_le_bytes());
        buf.extend_from_slice(&e.fingerprint);
        buf.extend_from_slice(&e.noise_ratio.to_le_bytes());
        buf.extend_from_slice(&e.anomaly_count.to_le_bytes());
        buf.extend_from_slice(&e.first_anomaly_offset.to_le_bytes());
        buf.extend_from_slice(&e.first_anomaly_len.to_le_bytes());
        buf.push(e.media_format);
        buf.push(e.media_flags);
        buf.extend_from_slice(&e.media_width.to_le_bytes());
        buf.extend_from_slice(&e.media_height.to_le_bytes());
        buf.extend_from_slice(&e.trailing_bytes.to_le_bytes());
        buf.extend_from_slice(&e.rs_payload_est.to_le_bytes());
        if snap.version == HQSNAP_VERSION {
            buf.extend_from_slice(e.content_sha256.as_ref().unwrap_or(&[0; 32]));
        }
    }

    let crc = crc32_ieee(&buf);
    buf.extend_from_slice(&crc.to_le_bytes());
    Ok(buf)
}

/// Decodes and CRC32-verifies a binary `HQSNAP` snapshot buffer.
pub fn decode_snapshot(data: &[u8]) -> io::Result<Snapshot> {
    if data.len() < 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot truncated (shorter than header + CRC32)",
        ));
    }
    let payload_len = data.len() - 4;
    let payload = &data[..payload_len];
    let expected_crc = u32::from_le_bytes([
        data[payload_len],
        data[payload_len + 1],
        data[payload_len + 2],
        data[payload_len + 3],
    ]);
    let actual_crc = crc32_ieee(payload);
    if actual_crc != expected_crc {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "snapshot CRC32 mismatch (expected {expected_crc:#010x}, got {actual_crc:#010x})"
            ),
        ));
    }

    let mut pos = 0usize;
    let read_exact = |pos: &mut usize, n: usize| -> io::Result<&[u8]> {
        if n > payload.len() - *pos {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF while decoding HQSNAP",
            ));
        }
        let s = &payload[*pos..*pos + n];
        *pos += n;
        Ok(s)
    };

    let magic = read_exact(&mut pos, 8)?;
    let version = u32::from_le_bytes(read_exact(&mut pos, 4)?.try_into().unwrap());
    let record_size = match version {
        1 if magic == HQSNAP_V1_MAGIC => 122,
        HQSNAP_VERSION if magic == HQSNAP_MAGIC => 154,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HQSNAP magic or version",
            ))
        }
    };
    let created_unix = u64::from_le_bytes(read_exact(&mut pos, 8)?.try_into().unwrap());
    let total_bytes = u64::from_le_bytes(read_exact(&mut pos, 8)?.try_into().unwrap());

    let label_len = u32::from_le_bytes(read_exact(&mut pos, 4)?.try_into().unwrap()) as usize;
    let root_label = String::from_utf8(read_exact(&mut pos, label_len)?.to_vec())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    let count = u32::from_le_bytes(read_exact(&mut pos, 4)?.try_into().unwrap()) as usize;
    if count > (payload.len() - pos) / record_size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "inconsistent HQSNAP entry count",
        ));
    }
    let mut entries = Vec::with_capacity(count);
    let mut paths = std::collections::HashSet::new();

    for _ in 0..count {
        let p_len = u32::from_le_bytes(read_exact(&mut pos, 4)?.try_into().unwrap()) as usize;
        let path_bytes = read_exact(&mut pos, p_len)?;
        if version == HQSNAP_VERSION && !paths.insert(path_bytes) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "duplicate snapshot path",
            ));
        }
        let rel_path = String::from_utf8(path_bytes.to_vec())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let size_bytes = u64::from_le_bytes(read_exact(&mut pos, 8)?.try_into().unwrap());
        let mtime_unix = u64::from_le_bytes(read_exact(&mut pos, 8)?.try_into().unwrap());
        let fingerprint: [u8; 56] = read_exact(&mut pos, 56)?.try_into().unwrap();
        let noise_ratio = f32::from_le_bytes(read_exact(&mut pos, 4)?.try_into().unwrap());
        let anomaly_count = u32::from_le_bytes(read_exact(&mut pos, 4)?.try_into().unwrap());
        let first_anomaly_offset = u64::from_le_bytes(read_exact(&mut pos, 8)?.try_into().unwrap());
        let first_anomaly_len = u64::from_le_bytes(read_exact(&mut pos, 8)?.try_into().unwrap());
        let media_format = read_exact(&mut pos, 1)?[0];
        let media_flags = read_exact(&mut pos, 1)?[0];
        let media_width = u32::from_le_bytes(read_exact(&mut pos, 4)?.try_into().unwrap());
        let media_height = u32::from_le_bytes(read_exact(&mut pos, 4)?.try_into().unwrap());
        let trailing_bytes = u64::from_le_bytes(read_exact(&mut pos, 8)?.try_into().unwrap());
        let rs_payload_est = f32::from_le_bytes(read_exact(&mut pos, 4)?.try_into().unwrap());

        let content_sha256 = if version == HQSNAP_VERSION {
            let digest: [u8; 32] = read_exact(&mut pos, 32)?.try_into().unwrap();
            if media_flags & super::FLAG_SKIPPED_LARGE != 0 {
                if digest != [0; 32] {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "digest on skipped file",
                    ));
                }
                None
            } else {
                Some(digest)
            }
        } else {
            None
        };
        let entry = SnapshotEntry {
            content_sha256,
            rel_path,
            size_bytes,
            mtime_unix,
            fingerprint,
            noise_ratio,
            anomaly_count,
            first_anomaly_offset,
            first_anomaly_len,
            media_format,
            media_width,
            media_height,
            trailing_bytes,
            rs_payload_est,
            media_flags,
        };
        if version == HQSNAP_VERSION && !valid_measurements(&entry) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HQSNAP02 measurements",
            ));
        }
        entries.push(entry);
    }

    if pos != payload.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected bytes after HQSNAP entries",
        ));
    }

    Ok(Snapshot {
        version,
        created_unix,
        root_label,
        total_bytes,
        entries,
    })
}

/// Writes a [`Snapshot`] to disk in binary `HQSNAP` format.
pub fn save_snapshot(snap: &Snapshot, out_path: &Path) -> io::Result<usize> {
    let encoded = try_encode_snapshot(snap)?;
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    crate::atomic_write::replace(out_path, |file| file.write_all(&encoded))?;
    Ok(encoded.len())
}

/// Reads and verifies a binary `HQSNAP` snapshot from disk.
pub fn load_snapshot(path: &Path) -> io::Result<Snapshot> {
    let mut data = Vec::new();
    File::open(path)?.read_to_end(&mut data)?;
    decode_snapshot(&data)
}
