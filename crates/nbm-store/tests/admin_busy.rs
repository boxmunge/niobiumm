#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Admin's write transaction gets the store while another connection writes back to back.
mod common;

use common::*;
use nbm_store::{open_store, outbox, OpenMode};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[test]
fn admin_write_gets_the_lock_between_back_to_back_front_writes() {
    let (_dir, path) = fresh();
    let stop = Arc::new(AtomicBool::new(false));
    let writer = {
        let (path, stop) = (path.clone(), Arc::clone(&stop));
        std::thread::spawn(move || {
            let mut front = open_store(&path, &realm(), OpenMode::Front).unwrap();
            let mut held = 0_u64;
            while !stop.load(Ordering::Relaxed) {
                front
                    .write_tx(|_| {
                        std::thread::sleep(Duration::from_millis(3));
                        Ok(())
                    })
                    .unwrap();
                held += 1;
            }
            held
        })
    };
    // Let the writer take the lock first.
    std::thread::sleep(Duration::from_millis(50));
    let mut admin = admin(&path);
    let started = Instant::now();
    let done = admin.write_tx(|tx| outbox::stage(tx, b"{}").map(drop));
    let waited = started.elapsed();
    stop.store(true, Ordering::Relaxed);
    assert!(writer.join().unwrap() > 0);
    done.unwrap();
    assert!(waited < Duration::from_secs(20), "{waited:?}");
}
