//! Publish complete index and snapshot files by replacing a sibling on success.
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

pub(crate) fn replace(
    path: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let permissions = match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "output must be a regular file, not a link or directory",
            ))
        }
        Ok(meta) => {
            // Retain the write-access check of File::create without truncation.
            OpenOptions::new().write(true).open(path)?;
            Some(meta.permissions())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let (tmp, mut file) = loop {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".hqs-{}-{id}.tmp", std::process::id()));
        if tmp == path {
            continue;
        }
        match opts.open(&tmp) {
            Ok(file) => break (tmp, file),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    let result = (|| {
        write(&mut file)?;
        if let Some(mode) = permissions {
            file.set_permissions(mode)?;
        }
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicUsize;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static DIR_ID: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "hqs-write-{tag}-{}-{}",
                std::process::id(),
                DIR_ID.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
            }
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn write_error_leaves_old_bytes_and_no_temporary_file() {
        let dir = TempDir::new("err");
        let path = dir.0.join("out");
        fs::write(&path, b"old").unwrap();
        let error = replace(&path, |f| {
            f.write_all(b"partial")?;
            Err(io::Error::other("simulated write error"))
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "simulated write error");
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
    }

    #[test]
    fn rename_failure_cleans_up_temporary_file() {
        let dir = TempDir::new("rename");
        let path = dir.0.join("dest");
        let error = replace(&path, |f| {
            f.write_all(b"new-bytes")?;
            // Turn the target path into a directory before rename runs so rename fails.
            fs::create_dir(&path)
        })
        .unwrap_err();
        assert!(path.is_dir(), "unexpected error: {error}");
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
    }

    #[test]
    fn existing_temporary_files_do_not_collide_or_get_removed() {
        let dir = TempDir::new("collision");
        let base = NEXT.load(Ordering::Relaxed);
        let pid = std::process::id();
        let mut precreated = Vec::new();
        for offset in 0..64u64 {
            let name = format!(".hqs-{pid}-{}.tmp", base + offset);
            let p = dir.0.join(name);
            fs::write(&p, b"keep-me").unwrap();
            precreated.push(p);
        }

        let path = dir.0.join("out");
        replace(&path, |f| f.write_all(b"fresh")).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"fresh");
        for p in &precreated {
            assert_eq!(fs::read(p).unwrap(), b"keep-me");
        }
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), precreated.len() + 1);
    }

    #[test]
    fn rejects_directory_as_destination() {
        let dir = TempDir::new("dir-dest");
        let subdir = dir.0.join("sub");
        fs::create_dir(&subdir).unwrap();
        let err = replace(&subdir, |f| f.write_all(b"data")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(subdir.is_dir());
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn unix_modes_new_inode_symlinks_and_readonly_parent() {
        use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

        let dir = TempDir::new("unix");
        let path = dir.0.join("fresh");
        replace(&path, |f| f.write_all(b"v1")).unwrap();
        let meta_v1 = fs::metadata(&path).unwrap();
        assert_eq!(meta_v1.permissions().mode() & 0o777, 0o600);

        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        let ino_before = fs::metadata(&path).unwrap().ino();
        replace(&path, |f| f.write_all(b"v2")).unwrap();
        let meta_v2 = fs::metadata(&path).unwrap();
        assert_eq!(meta_v2.permissions().mode() & 0o777, 0o640);
        assert_ne!(meta_v2.ino(), ino_before);
        assert_eq!(fs::read(&path).unwrap(), b"v2");

        // Reject both live and dangling symlinks.
        let live_link = dir.0.join("live-link");
        symlink(&path, &live_link).unwrap();
        assert_eq!(
            replace(&live_link, |f| f.write_all(b"nope"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(fs::read(&path).unwrap(), b"v2");
        assert!(live_link.is_symlink());

        let dangling = dir.0.join("dangling-link");
        symlink(dir.0.join("missing-target"), &dangling).unwrap();
        assert_eq!(
            replace(&dangling, |f| f.write_all(b"nope"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(dangling.is_symlink());
        assert!(!dir.0.join("missing-target").exists());

        // Read-only parent directory must fail cleanly without mutating a writable target file.
        let ro_dir = dir.0.join("ro");
        fs::create_dir(&ro_dir).unwrap();
        let ro_target = ro_dir.join("out");
        fs::write(&ro_target, b"preserved").unwrap();
        fs::set_permissions(&ro_target, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
        let probe = ro_dir.join(".probe");
        let can_write_ro_dir = fs::File::create(&probe).is_ok();
        let _ = fs::remove_file(&probe);
        if !can_write_ro_dir {
            let err = replace(&ro_target, |f| f.write_all(b"overwrite")).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(fs::read(&ro_target).unwrap(), b"preserved");
            assert_eq!(fs::read_dir(&ro_dir).unwrap().count(), 1);
        }
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
}
