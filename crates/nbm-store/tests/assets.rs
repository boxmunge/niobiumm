#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod fixtures;
use fixtures::*;
use nbm_store::assets::{self, MediaType};
use nbm_types::ErrorCode;
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;

fn png(extra: u8) -> Vec<u8> {
    let mut v = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    v.push(extra);
    v
}

#[test]
fn detect_types() {
    assert_eq!(assets::detect(&png(0)), Some(MediaType::Png));
    assert_eq!(
        assets::detect(&[0xFF, 0xD8, 0xFF, 0xE0]),
        Some(MediaType::Jpeg)
    );
    assert_eq!(
        assets::detect(b"RIFF\x01\x02\x03\x04WEBPVP8 "),
        Some(MediaType::Webp)
    );
    assert_eq!(assets::detect(b"RIFF\x01\x02\x03\x04WAVE"), None);
    let svgs: [&[u8]; 6] = [
        b"<svg xmlns='http://www.w3.org/2000/svg'/>",
        b"\xEF\xBB\xBF  \n<svg/>",
        b"<?xml version=\"1.0\"?>\n<svg></svg>",
        b"<!-- hi --><svg>",
        b"<!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" \"x.dtd\"><svg>",
        b"\xEF\xBB\xBF<?xml version=\"1.0\"?><!-- a --> <!DOCTYPE svg [<!ENTITY a \"b>\">]> <!-- c --><svg\n>",
    ];
    for s in svgs {
        assert_eq!(
            assets::detect(s),
            Some(MediaType::Svg),
            "{}",
            String::from_utf8_lossy(s)
        );
    }
    for bad in [
        &b"<html><svg/></html>"[..],
        b"<svgx/>",
        b"<svg:svg/>",
        b"<?xml version=\"1.0\"?><?php ?><svg/>",
        b"<!-- unterminated <svg/>",
        b"\xFF\xFE<svg/>",
        b"<svg\xFF/>",
        b"",
        b"hello",
    ] {
        assert_eq!(
            assets::detect(bad),
            None,
            "{}",
            String::from_utf8_lossy(bad)
        );
    }
    assert_eq!(
        assets::detect(b"<!DOCTYPE html><svg/>"),
        Some(MediaType::Svg)
    );
    // R52: a PNG signature with an svg-looking tail is a PNG.
    let mut p = png(0);
    p.extend_from_slice(b"<svg/>");
    assert_eq!(assets::detect(&p), Some(MediaType::Png));
    assert_eq!(MediaType::Svg.as_str(), "image/svg+xml");
}

#[test]
fn asset_put_stores_and_is_idempotent_at_cap() {
    let d = tempfile::tempdir().unwrap();
    let r = realm(REALM_A);
    let first = assets::put(d.path(), &r, &png(0)).unwrap();
    assert!(first.stored);
    assert_eq!(first.media_type, MediaType::Png);
    assert_eq!(first.bytes, 9);
    let path = assets::path(d.path(), &r, &first.sha256);
    assert_eq!(fs::read(&path).unwrap(), png(0));
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert_eq!(
        fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o750
    );
    for i in 1..16u8 {
        assert!(assets::put(d.path(), &r, &png(i)).unwrap().stored);
    }
    let again = assets::put(d.path(), &r, &png(0)).unwrap();
    assert!(!again.stored);
    let e = assets::put(d.path(), &r, &png(99)).unwrap_err();
    assert_eq!(e.code, ErrorCode::CapExceeded);
    assert_eq!(
        e.fix,
        "Run realm.apply; it removes images the brand doesn't name."
    );
}

#[test]
fn asset_put_refuses_bad_input() {
    let d = tempfile::tempdir().unwrap();
    let r = realm(REALM_A);
    let e = assets::put(d.path(), &r, b"<html>").unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidValue);
    assert!(e
        .message
        .contains("This isn't a PNG, JPEG, WebP or SVG file."));
    let mut big = png(0);
    big.resize(65_537, 0);
    assert_eq!(
        assets::put(d.path(), &r, &big).unwrap_err().code,
        ErrorCode::InvalidValue
    );
    big.truncate(65_536);
    assert!(assets::put(d.path(), &r, &big).is_ok());
}

#[test]
fn asset_gc_keeps_named() {
    let d = tempfile::tempdir().unwrap();
    let r = realm(REALM_A);
    let a = assets::put(d.path(), &r, &png(1)).unwrap();
    let b = assets::put(d.path(), &r, &png(2)).unwrap();
    let keep: BTreeSet<_> = [a.sha256.clone()].into();
    assert_eq!(
        assets::gc(d.path(), &r, &keep).removed,
        vec![b.sha256.clone()]
    );
    assert!(assets::path(d.path(), &r, &a.sha256).exists());
    assert!(!assets::path(d.path(), &r, &b.sha256).exists());
    // No directory yet is nothing to do.
    assert_eq!(
        assets::gc(d.path(), &realm(REALM_B), &BTreeSet::new()),
        assets::GcOutcome::default()
    );
}

#[test]
fn asset_gc_reports_foreign_file_and_keeps_it() {
    let d = tempfile::tempdir().unwrap();
    let r = realm(REALM_A);
    let a = assets::put(d.path(), &r, &png(1)).unwrap();
    let dir = assets::path(d.path(), &r, &a.sha256)
        .parent()
        .unwrap()
        .to_path_buf();
    fs::write(dir.join("notes.txt"), b"x").unwrap();
    let out = assets::gc(d.path(), &r, &BTreeSet::new());
    assert_eq!(out.removed, vec![a.sha256.clone()]);
    let e = out.error.unwrap();
    assert!(e.message.contains("notes.txt"), "{e}");
    assert!(dir.join("notes.txt").exists());
    assert!(
        !assets::path(d.path(), &r, &a.sha256).exists(),
        "named hashes still collected"
    );
}

#[test]
fn asset_gc_removes_stale_temp_but_not_other_unknowns() {
    let d = tempfile::tempdir().unwrap();
    let r = realm(REALM_A);
    let a = assets::put(d.path(), &r, &png(1)).unwrap();
    let dir = assets::path(d.path(), &r, &a.sha256)
        .parent()
        .unwrap()
        .to_path_buf();
    let stale = dir.join(format!(".{}.tmp.1234.7", "ab".repeat(32)));
    fs::write(&stale, b"half").unwrap();
    let keep: BTreeSet<_> = [a.sha256.clone()].into();
    let out = assets::gc(d.path(), &r, &keep);
    assert_eq!(
        (out.removed.len(), out.temps_removed),
        (0, 1),
        "temps aren't images"
    );
    assert!(out.error.is_none());
    assert!(!stale.exists());
    assert!(assets::path(d.path(), &r, &a.sha256).exists());
    // Near-misses are not temps.
    for name in [
        ".abc.tmp.1.2".to_owned(),
        format!(".{}.tmp.x.2", "ab".repeat(32)),
        "notes.txt".to_owned(),
    ] {
        fs::write(dir.join(&name), b"x").unwrap();
        assert!(assets::gc(d.path(), &r, &keep)
            .error
            .unwrap()
            .message
            .contains(&name));
        fs::remove_file(dir.join(&name)).unwrap();
    }
}
