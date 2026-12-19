use super::{DocRef, LocalSearchIndex, DEFAULT_CHUNK_CHARS, DEFAULT_OVERLAP_CHARS};
use hq_core::mih::MultiIndexHamming;
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;

/// Binary file magic for compact v3 MIH [`LocalSearchIndex`] archives (`.hqs`).
const INDEX_MAGIC_V3: &[u8; 4] = b"HQS3";

/// Legacy magic prefixes detected for clear migration errors.
const LEGACY_MAGIC_V1_PREFIX: &[u8; 4] = b"HQSI";
const LEGACY_MAGIC_V2: &[u8; 4] = b"HQS2";

impl LocalSearchIndex {
    /// Saves the index to disk in the compact `.hqs` v3 (`HQS3`) format (16 bytes per chunk).
    pub fn save(&self, path: &Path) -> io::Result<()> {
        crate::atomic_write::replace(path, |file| self.write_index(file))
    }

    fn write_index(&self, file: &mut File) -> io::Result<()> {
        let mut w = BufWriter::with_capacity(256 * 1024, file);

        w.write_all(INDEX_MAGIC_V3)?;

        let doc_count = u32::try_from(self.docs.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "too many documents"))?;
        w.write_all(&doc_count.to_le_bytes())?;
        for doc in &self.docs {
            let b = doc.as_bytes();
            let len = u32::try_from(b.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "path too long"))?;
            w.write_all(&len.to_le_bytes())?;
            w.write_all(b)?;
        }

        let entry_count = u32::try_from(self.mih.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "too many entries"))?;
        w.write_all(&entry_count.to_le_bytes())?;

        for &(hash, doc_ref) in self.mih.entries() {
            let mut rec = [0u8; 16];
            rec[0..8].copy_from_slice(&hash.to_le_bytes());
            rec[8..12].copy_from_slice(&doc_ref.doc_id.to_le_bytes());
            rec[12..16].copy_from_slice(&doc_ref.chunk_offset.to_le_bytes());
            w.write_all(&rec)?;
        }

        w.flush()
    }

    /// Loads a compact `.hqs` v3 (`HQS3`) search index from disk.
    ///
    /// Record, batch and CSR reservation failures return `OutOfMemory`.
    /// The fixed 256 KiB reader still uses an infallible allocation. Even
    /// sparse files can require memory proportional to their logical length.
    ///
    /// Returns a clear migration error if a legacy v1 (`HQSIDX01`) or v2 (`HQS2`) file is provided.
    pub fn load(path: &Path) -> io::Result<Self> {
        let mut docs = Vec::new();
        let (mut r, _, entry_count) = read_index_header(path, |label| {
            docs.try_reserve(1)
                .map_err(|_| io::ErrorKind::OutOfMemory)?;
            docs.push(label);
            Ok(())
        })?;
        let mut items = Vec::new();
        items
            .try_reserve_exact(entry_count)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        let mut entries_sorted = true;
        let mut prev_key: Option<(u32, u32)> = None;
        let doc_len = docs.len();

        const BATCH: usize = 4096;
        let batch_bytes = entry_count
            .min(BATCH)
            .checked_mul(16)
            .ok_or(io::ErrorKind::InvalidData)?;
        let mut batch_buf = Vec::new();
        batch_buf
            .try_reserve_exact(batch_bytes)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        batch_buf.resize(batch_bytes, 0u8);
        let mut remaining = entry_count;
        while remaining > 0 {
            let take_recs = remaining.min(BATCH);
            let slice = &mut batch_buf[..take_recs * 16];
            r.read_exact(slice)?;
            for rec in slice.as_chunks::<16>().0 {
                let hash = u64::from_le_bytes(rec[0..8].try_into().expect("8 bytes"));
                let doc_id = u32::from_le_bytes(rec[8..12].try_into().expect("4 bytes"));
                if doc_id as usize >= doc_len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid HQS3 document ID",
                    ));
                }
                let chunk_offset = u32::from_le_bytes(rec[12..16].try_into().expect("4 bytes"));
                if entries_sorted {
                    if let Some(prev) = prev_key {
                        if prev > (doc_id, chunk_offset) {
                            entries_sorted = false;
                        }
                    }
                    prev_key = Some((doc_id, chunk_offset));
                }
                items.push((
                    hash,
                    DocRef {
                        doc_id,
                        chunk_offset,
                    },
                ));
            }
            remaining -= take_recs;
        }

        let mih = MultiIndexHamming::try_from_entries(items)?;

        Ok(Self {
            docs,
            mih,
            mem_texts: HashMap::new(),
            chunk_chars: DEFAULT_CHUNK_CHARS,
            overlap_chars: DEFAULT_OVERLAP_CHARS,
            entries_sorted,
        })
    }
}

fn read_u32<R: Read>(r: &mut R) -> io::Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

/// Read only the labels and counts for manifest inspection. Validate lengths
/// against the same open file before allocating memory for any records.
pub(crate) fn read_index_header(
    path: &Path,
    mut label: impl FnMut(String) -> io::Result<()>,
) -> io::Result<(io::Take<BufReader<File>>, usize, usize)> {
    let file = File::open(path)?;
    let len = file.metadata()?.len();
    let mut r = BufReader::with_capacity(256 * 1024, file).take(len);
    let mut magic = [0u8; 4];
    r.read_exact(&mut magic)?;
    if &magic == LEGACY_MAGIC_V1_PREFIX {
        return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "legacy v1 index format (HQSIDX01) is not compatible with compact v3 (HQS3); please rebuild with `hqs index`",
            ));
    }
    if &magic == LEGACY_MAGIC_V2 {
        return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "legacy v2 index format (HQS2) is superseded by compact v3 (HQS3); please rebuild with `hqs index` or click Re-index",
            ));
    }
    if &magic != INDEX_MAGIC_V3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "invalid HQ-Search index magic header: expected {:?}, got {:?}",
                INDEX_MAGIC_V3, magic
            ),
        ));
    }

    let doc_count = read_u32(&mut r)?;
    if u64::from(doc_count) * 4 + 4 > r.limit() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "inconsistent HQS3 document count",
        ));
    }
    for _ in 0..doc_count {
        let size = u64::from(read_u32(&mut r)?);
        if size + 4 > r.limit() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HQS3 label length",
            ));
        }
        // Keep incremental reads for long labels, including sparse or truncated files.
        let mut text = String::new();
        text.try_reserve_exact(size.min(4096) as usize)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        if r.by_ref().take(size).read_to_string(&mut text)? as u64 != size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated HQS3 label",
            ));
        }
        label(text)?;
    }
    let count = read_u32(&mut r)?;
    if r.limit() != u64::from(count) * 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "inconsistent HQS3 record count",
        ));
    }
    Ok((r, doc_count as usize, count as usize))
}
