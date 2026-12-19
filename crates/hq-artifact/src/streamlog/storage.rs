use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use super::{
    StreamLogRecord, HQSLOG_HEADER_SIZE, HQSLOG_MAGIC, HQSLOG_RECORD_SIZE, HQSLOG_VERSION,
};

/// Append-only writer for `.hqlog` (`HQSLOG01`) files.
pub struct StreamLogWriter {
    file: File,
    records_written: u64,
}

impl StreamLogWriter {
    /// Opens a single-writer regular file. Rejects links at the final path component,
    /// special files and partial or corrupt final frames. Earlier records are checked
    /// by [`read_stream_log`]. Unix creation requests 0600 without chmod on append.
    /// Callers must serialize writes. Flushing does not guarantee power-loss durability.
    pub fn open_append(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let invalid_output = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "stream log must be a regular file, not a link or special file",
            )
        };
        match fs::symlink_metadata(path) {
            Ok(meta) if !meta.is_file() => return Err(invalid_output()),
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }

        let mut options = OpenOptions::new();
        options.create(true).read(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // Keep the final-component check in force at open time. A FIFO
            // substituted after the metadata check must not block the writer.
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
        }
        let mut file = options.open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(invalid_output());
        }
        let len = metadata.len();
        if len == 0 {
            let mut hdr = [0u8; HQSLOG_HEADER_SIZE];
            hdr[0..8].copy_from_slice(HQSLOG_MAGIC);
            hdr[8..12].copy_from_slice(&HQSLOG_VERSION.to_le_bytes());
            hdr[12..16].copy_from_slice(&(HQSLOG_RECORD_SIZE as u32).to_le_bytes());
            file.write_all(&hdr)?;
            file.flush()?;
        } else {
            file.seek(SeekFrom::Start(0))?;
            let mut hdr = [0u8; HQSLOG_HEADER_SIZE];
            file.read_exact(&mut hdr)?;
            verify_header(&hdr)?;
            let body_len = len.checked_sub(HQSLOG_HEADER_SIZE as u64).ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "incomplete HQSLOG01 header")
            })?;
            let tail = body_len % HQSLOG_RECORD_SIZE as u64;
            if tail != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("incomplete HQSLOG01 final record ({tail} bytes); use a new log path"),
                ));
            }
            if body_len > 0 {
                file.seek(SeekFrom::Start(len - HQSLOG_RECORD_SIZE as u64))?;
                let mut last = [0; HQSLOG_RECORD_SIZE];
                file.read_exact(&mut last)?;
                StreamLogRecord::from_bytes(&last)?;
            }
        }

        Ok(Self {
            file,
            records_written: 0,
        })
    }

    /// Appends one CRC32-protected 96-byte record to the log file.
    pub fn append(&mut self, record: &StreamLogRecord) -> io::Result<()> {
        let raw = record.to_bytes();
        self.file.write_all(&raw)?;
        self.records_written += 1;
        Ok(())
    }

    /// Flushes buffered writes to the OS.
    pub fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }

    /// Number of records appended by this writer instance.
    pub fn records_written(&self) -> u64 {
        self.records_written
    }
}

fn verify_header(hdr: &[u8; HQSLOG_HEADER_SIZE]) -> io::Result<()> {
    if &hdr[0..8] != HQSLOG_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid HQSLOG01 magic header",
        ));
    }
    let ver = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
    if ver != HQSLOG_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported HQSLOG version {ver} (expected {HQSLOG_VERSION})"),
        ));
    }
    let rec_size = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
    if rec_size != HQSLOG_RECORD_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported HQSLOG record size {rec_size} (expected {HQSLOG_RECORD_SIZE})"),
        ));
    }
    Ok(())
}

/// Reads and CRC32-verifies all complete records from a `.hqlog` file.
pub fn read_stream_log(path: &Path) -> io::Result<Vec<StreamLogRecord>> {
    let mut data = Vec::new();
    File::open(path)?.read_to_end(&mut data)?;
    if data.len() < HQSLOG_HEADER_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "HQSLOG01 file shorter than 16-byte header",
        ));
    }
    let hdr: [u8; HQSLOG_HEADER_SIZE] = data[0..HQSLOG_HEADER_SIZE].try_into().unwrap();
    verify_header(&hdr)?;

    let body = &data[HQSLOG_HEADER_SIZE..];
    let (frames, _partial_tail) = body.as_chunks::<HQSLOG_RECORD_SIZE>();
    let mut records = Vec::with_capacity(frames.len());
    for frame in frames {
        records.push(StreamLogRecord::from_bytes(frame)?);
    }
    Ok(records)
}
