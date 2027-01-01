use ringbuf::{
    HeapRb,
    traits::{Consumer, Observer, Producer, Split},
};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Tracked {
    drops: Arc<AtomicUsize>,
    armed: bool,
    id: usize,
    observed: Arc<std::sync::Mutex<Vec<usize>>>,
}

impl Drop for Tracked {
    fn drop(&mut self) {
        self.observed.lock().unwrap().push(self.id);
        self.drops.fetch_add(1, Ordering::SeqCst);
        if self.armed {
            self.armed = false;
            panic!("intentional drop panic");
        }
    }
}

fn tracked(
    counter: &Arc<AtomicUsize>,
    observed: &Arc<std::sync::Mutex<Vec<usize>>>,
    id: usize,
    panic_on_drop: bool,
) -> Tracked {
    Tracked {
        drops: counter.clone(),
        armed: panic_on_drop,
        id,
        observed: observed.clone(),
    }
}

#[test]
fn skip_is_panic_safe_and_does_not_double_drop() {
    let drops = Arc::new(AtomicUsize::new(0));
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (mut prod, mut cons) = HeapRb::<Tracked>::new(4).split();

    prod.try_push(tracked(&drops, &observed, 0, false)).ok().unwrap();
    prod.try_push(tracked(&drops, &observed, 1, true)).ok().unwrap();
    prod.try_push(tracked(&drops, &observed, 2, false)).ok().unwrap();

    let result = catch_unwind(AssertUnwindSafe(|| {
        cons.skip(2);
    }));
    assert!(result.is_err(), "the intentional panic must propagate");

    // Both skipped slots are released: item 0 dropped once, item 1's
    // destructor ran once, and the ring buffer must never visit them again.
    assert_eq!(drops.load(Ordering::SeqCst), 2);
    assert_eq!(cons.occupied_len(), 1);
    drop(cons);
    drop(prod);
    assert_eq!(drops.load(Ordering::SeqCst), 3);
    let observed = observed.lock().unwrap();
    assert_eq!(observed.iter().filter(|&&id| id == 0).count(), 1);
    assert_eq!(observed.iter().filter(|&&id| id == 1).count(), 1);
    assert_eq!(observed.iter().filter(|&&id| id == 2).count(), 1);
}

#[test]
fn clear_is_panic_safe_and_frees_all_slots() {
    let drops = Arc::new(AtomicUsize::new(0));
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (mut prod, mut cons) = HeapRb::<Tracked>::new(4).split();

    prod.try_push(tracked(&drops, &observed, 0, false)).ok().unwrap();
    prod.try_push(tracked(&drops, &observed, 1, true)).ok().unwrap();
    prod.try_push(tracked(&drops, &observed, 2, false)).ok().unwrap();

    let result = catch_unwind(AssertUnwindSafe(|| {
        cons.clear();
    }));
    assert!(result.is_err(), "the intentional panic must propagate");

    // clear() unwinds at item 1; slots 0 and 1 stay consumed, item 2 remains.
    assert_eq!(drops.load(Ordering::SeqCst), 2);
    assert_eq!(cons.occupied_len(), 1);
    assert!(prod.try_push(tracked(&drops, &observed, 3, false)).is_ok());

    drop(cons);
    drop(prod);
    let observed = observed.lock().unwrap();
    for id in 0..=3 {
        assert_eq!(
            observed.iter().filter(|&&seen| seen == id).count(),
            1,
            "item {id} must be dropped exactly once"
        );
    }
}
