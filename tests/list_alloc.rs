//! A list page of many empty entries fails before prost allocates them.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::RefCell;
use std::sync::atomic::{AtomicUsize, Ordering};

use futures_executor::block_on;
use rgb_lib_vss::*;

struct Counting;
static ALLOCATED: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATED.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

struct OnePage(RefCell<Option<Vec<u8>>>);

impl HttpTransport for OnePage {
    fn post(&self, _: HttpRequest) -> StoreFuture<'_, HttpResponse> {
        let body = self.0.borrow_mut().take().unwrap();
        Box::pin(async move { Ok(HttpResponse { status: 200, body }) })
    }
    fn unix_secs(&self) -> Result<u64, Error> {
        Ok(1)
    }
}

#[test]
fn empty_entries_page_allocates_little() {
    let body = [0x0a, 0x00].repeat(MAX_LIST_RESPONSE / 2);
    let secret = SecretKey::from_slice(&[1; 32]).unwrap();
    let store = VssStore::new(
        "http://x".into(),
        "s".into(),
        secret,
        OnePage(RefCell::new(Some(body))),
    );
    let before = ALLOCATED.load(Ordering::Relaxed);
    let err = block_on(store.list("backup")).unwrap_err();
    let used = ALLOCATED.load(Ordering::Relaxed) - before;
    assert!(matches!(err, Error::TooLarge { .. }));
    assert_eq!(err.to_string(), "backup store list has too many keys");
    assert!(used < 64 * 1024, "{used} bytes");
}
