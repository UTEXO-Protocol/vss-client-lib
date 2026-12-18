//! No memory that a job or a handle frees holds a key.
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

use futures_executor::block_on;
use vss_client_lib::backup::{OwnedBackup, TargetState};
use vss_client_lib::{NativeTransport, SecretKey, VssStore};
use zeroize::Zeroizing;

#[allow(dead_code)]
#[path = "../src/job.rs"]
mod job;

type Backup = OwnedBackup<VssStore<NativeTransport>>;

const SIGNING: [u8; 32] = [0x5a; 32];
const ENCRYPTION: [u8; 32] = [0x6b; 32];
/// The boxed config of the job, and the boxed backup of the upload.
static CONFIG: AtomicUsize = AtomicUsize::new(0);
static BACKUP: AtomicUsize = AtomicUsize::new(0);
static LEAKS: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Set while `prepare` boxes the backup on this thread.
    static PREPARE: Cell<bool> = const { Cell::new(false) };
}

struct Watch;

/// A key field that is not all zero at deallocation is a leak.
fn leak(key: &[u8; 32]) {
    if key.iter().any(|&b| b != 0) {
        LEAKS.fetch_add(1, Ordering::SeqCst);
    }
}

// SAFETY: it forwards to `System`. It reads only the key fields of the two values it watches.
unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if layout == Layout::new::<Backup>() && PREPARE.with(Cell::get) {
            BACKUP.store(p as usize, Ordering::SeqCst);
        }
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        let a = p as usize;
        if CONFIG
            .compare_exchange(a, 0, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            let c = p.cast::<job::Config>();
            unsafe {
                leak(&(*c).signing);
                leak(&(*c).encryption);
            }
        }
        if BACKUP
            .compare_exchange(a, 0, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            unsafe { leak(&(*p.cast::<Backup>()).encryption_key) };
        }
        unsafe { System.dealloc(p, layout) }
    }
}

#[global_allocator]
static WATCH: Watch = Watch;

#[test]
fn freed_memory_holds_no_key() {
    // The input of a call, as in the async work.
    let config = Box::new(job::Config {
        url: "https://vss.test/vss".into(),
        store_id: "store".into(),
        fingerprint: "73c5da0a".into(),
        network: "regtest".into(),
        signing: Zeroizing::new(SIGNING),
        encryption: Zeroizing::new(ENCRYPTION),
        plain: false,
    });
    CONFIG.store(&*config as *const job::Config as usize, Ordering::SeqCst);
    drop(job::Job::Target(Some(config)));
    assert_eq!(CONFIG.load(Ordering::SeqCst), 0);

    // The upload of a handle. With no attempt ids, `prepare` sends nothing.
    let secret = SecretKey::from_slice(&SIGNING).unwrap();
    let transport = NativeTransport::new().unwrap();
    let backup = OwnedBackup {
        store: VssStore::new(
            "https://vss.test/vss".into(),
            "store".into(),
            secret,
            transport,
        ),
        key: "key".into(),
        fingerprint: "73c5da0a".into(),
        encryption_key: Zeroizing::new(ENCRYPTION),
    };
    PREPARE.with(|p| p.set(true));
    let upload = block_on(backup.prepare(b"payload", TargetState::default())).unwrap();
    PREPARE.with(|p| p.set(false));
    assert_ne!(BACKUP.load(Ordering::SeqCst), 0);
    drop(upload);
    assert_eq!(BACKUP.load(Ordering::SeqCst), 0);

    assert_eq!(LEAKS.load(Ordering::SeqCst), 0);
}
