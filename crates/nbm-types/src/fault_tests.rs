//! Tests for the fault points.
#![allow(clippy::unwrap_used)]
#![cfg(feature = "test-hooks")]
use super::*;
use std::sync::{Arc, Mutex};

#[test]
fn observer_sees_each_point_hit_until_removed() {
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = Arc::clone(&seen);
    set_observer(Some(Box::new(move |n| {
        sink.lock().unwrap().push(n.to_owned())
    })));
    hit("a.point");
    hit("b.point");
    set_observer(None);
    hit("c.point");
    assert_eq!(*seen.lock().unwrap(), ["a.point", "b.point"]);
}

#[test]
fn commit_points_are_listed_in_order() {
    assert_eq!(COMMIT_POINTS.len(), 4);
    assert_eq!(COMMIT_POINTS[0], "commit.intent_written");
}
