//! Keep this test in its own process. Only reject the specified allocation
//! while loading a 4096-record file. Never exhaust actual machine memory.
use hq_artifact::LocalSearchIndex;
use std::alloc::{GlobalAlloc, Layout, System};
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

static SIZE: AtomicUsize = AtomicUsize::new(0);
static COUNT: AtomicUsize = AtomicUsize::new(0);
static REJECT: AtomicUsize = AtomicUsize::new(0);
struct TestAllocator;

// SAFETY: return null on the selected allocation and forward all other
// requests, including the original layout and pointer, to the system allocator.
unsafe impl GlobalAlloc for TestAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == SIZE.load(SeqCst)
            && COUNT.fetch_add(1, SeqCst) + 1 == REJECT.load(SeqCst)
        {
            return std::ptr::null_mut();
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: TestAllocator = TestAllocator;

#[test]
fn failed_record_batch_and_csr_reservations_leave_file_intact() {
    let dir = std::env::temp_dir().join(format!("hqs-load-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("records.hqs");
    let mut bytes = b"HQS3".to_vec();
    bytes.extend(1u32.to_le_bytes());
    bytes.extend(1u32.to_le_bytes());
    bytes.push(b'x');
    bytes.extend(4096u32.to_le_bytes());
    bytes.resize(bytes.len() + 4096 * 16, 0);
    fs::write(&path, &bytes).unwrap();

    // Records and batch both use 64 KiB. CSR offsets use 65537 u32s.
    for (size, n) in [(65536, 1), (65536, 2), (65537 * 4, 1)] {
        COUNT.store(0, SeqCst);
        REJECT.store(n, SeqCst);
        SIZE.store(size, SeqCst);
        let result = LocalSearchIndex::load(&path);
        SIZE.store(0, SeqCst);
        assert_eq!(COUNT.load(SeqCst), n);
        assert_eq!(
            result.err().unwrap().kind(),
            std::io::ErrorKind::OutOfMemory
        );
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
    assert_eq!(LocalSearchIndex::load(&path).unwrap().chunk_count(), 4096);
    fs::remove_dir_all(dir).unwrap();
}
