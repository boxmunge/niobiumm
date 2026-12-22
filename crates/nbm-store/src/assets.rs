//! Brand images, `config/assets/<realm_id>/<sha256>` (contract §6.22). `admin` writes them.
//! The file path is built only from the realm id and a validated hash.
use crate::config::FILE_MODE;
use nbm_types::fsutil::atomic_write;
use nbm_types::{ErrorCode, NbmError, RealmId, Sha256Hex};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const MAX_IMAGE_BYTES: usize = 65_536;
pub const MAX_IMAGES: usize = 16;
const DIR_MODE: u32 = 0o750;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaType {
    Png,
    Jpeg,
    Webp,
    Svg,
}

impl MediaType {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Webp => "image/webp",
            Self::Svg => "image/svg+xml",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutOutcome {
    pub sha256: Sha256Hex,
    pub media_type: MediaType,
    pub bytes: usize,
    /// `false` when the image was already stored.
    pub stored: bool,
}

/// Detects the type from the content, in the order of contract §6.22.
#[must_use]
pub fn detect(bytes: &[u8]) -> Option<MediaType> {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some(MediaType::Png)
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(MediaType::Jpeg)
    } else if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP".as_slice()) {
        Some(MediaType::Webp)
    } else if is_svg(bytes) {
        Some(MediaType::Svg)
    } else {
        None
    }
}

/// Skips to just past `end` in `s`, or `None` when it never comes.
fn after<'a>(s: &'a str, end: &str) -> Option<&'a str> {
    s.find(end).and_then(|i| s.get(i.checked_add(end.len())?..))
}

/// Skips a DOCTYPE: to the `>` that closes it, outside quotes and any `[...]` subset.
fn skip_doctype(s: &str) -> Option<&str> {
    let (mut quote, mut depth) = (None, 0u32);
    for (i, c) in s.char_indices() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'') => quote = Some(c),
            (None, '[') => depth = depth.saturating_add(1),
            (None, ']') => depth = depth.saturating_sub(1),
            (None, '>') if depth == 0 => return s.get(i.checked_add(1)?..),
            _ => {}
        }
    }
    None
}

fn is_svg(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let mut s = text.strip_prefix('\u{feff}').unwrap_or(text).trim_start();
    if s.starts_with("<?xml")
        && s.get(5..)
            .is_some_and(|r| r.starts_with(char::is_whitespace))
    {
        match after(s, "?>") {
            Some(r) => s = r.trim_start(),
            None => return false,
        }
    }
    let mut doctype_seen = false;
    loop {
        if s.starts_with("<!--") {
            match s.get(4..).and_then(|r| after(r, "-->")) {
                Some(r) => s = r.trim_start(),
                None => return false,
            }
        } else if !doctype_seen && s.starts_with("<!DOCTYPE") {
            doctype_seen = true;
            match skip_doctype(s) {
                Some(r) => s = r.trim_start(),
                None => return false,
            }
        } else {
            break;
        }
    }
    s.strip_prefix("<svg").is_some_and(|r| {
        r.chars()
            .next()
            .is_some_and(|c| c.is_whitespace() || c == '>' || c == '/')
    })
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn realm_dir(dir: &Path, realm_id: &RealmId) -> PathBuf {
    dir.join("assets").join(realm_id.to_string())
}

/// The file for `hash` in `realm_id`'s image directory, under the config directory `dir`.
#[must_use]
pub fn path(dir: &Path, realm_id: &RealmId, hash: &Sha256Hex) -> PathBuf {
    realm_dir(dir, realm_id).join(hash.as_str())
}

/// Deletes the realm's whole image directory (realm tombstone). Absent is fine.
///
/// # Errors
/// `internal` when the directory can't be removed.
pub fn remove_all(dir: &Path, realm_id: &RealmId) -> Result<(), NbmError> {
    let rdir = realm_dir(dir, realm_id);
    match std::fs::remove_dir_all(&rdir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err(&rdir, &e)),
    }
}

fn io_err(p: &Path, e: &io::Error) -> NbmError {
    NbmError::new(
        ErrorCode::Internal,
        None,
        format!("{}: {e}", p.display()),
        "Check the config directory permissions and disk space, then retry.",
    )
}

fn ensure_dir(p: &Path) -> io::Result<()> {
    match fs::DirBuilder::new().mode(DIR_MODE).create(p) {
        Ok(()) => fs::set_permissions(p, fs::Permissions::from_mode(DIR_MODE)),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

fn is_hash_name(name: &std::ffi::OsStr) -> bool {
    name.to_str().is_some_and(|n| Sha256Hex::parse(n).is_ok())
}

/// Stores one image. Idempotent, including at the 16-image cap.
///
/// # Errors
/// `invalid_value` (too large, not an image), `cap_exceeded` (a new 17th image), `internal`.
pub fn put(dir: &Path, realm_id: &RealmId, bytes: &[u8]) -> Result<PutOutcome, NbmError> {
    if bytes.len() > MAX_IMAGE_BYTES {
        return Err(NbmError::invalid(
            format!(
                "The image is {} bytes; the limit is {MAX_IMAGE_BYTES} (contract §6.22)",
                bytes.len()
            ),
            "Use a smaller image file.",
        ));
    }
    let media_type = detect(bytes).ok_or_else(|| {
        NbmError::invalid(
            "This isn't a PNG, JPEG, WebP or SVG file.",
            "Convert the image to PNG, JPEG, WebP or SVG.",
        )
    })?;
    let sha256 = Sha256Hex::parse(&hex(&Sha256::digest(bytes)))?;
    let outcome = |stored| PutOutcome {
        sha256: sha256.clone(),
        media_type,
        bytes: bytes.len(),
        stored,
    };
    let file = path(dir, realm_id, &sha256);
    match fs::symlink_metadata(&file) {
        Ok(m) if m.is_file() => return Ok(outcome(false)),
        Ok(_) => {
            return Err(NbmError::new(
                ErrorCode::Internal,
                None,
                format!("{} exists but is not a regular file", file.display()),
                "Remove it, then put the image again.",
            ))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_err(&file, &e)),
    }
    if stored_count(dir, realm_id)? >= MAX_IMAGES {
        return Err(NbmError::new(
            ErrorCode::CapExceeded,
            None,
            format!("The realm already has {MAX_IMAGES} stored images (contract §6.22)"),
            "Run realm.apply; it removes images the brand doesn't name.",
        ));
    }
    let rdir = realm_dir(dir, realm_id);
    for d in [rdir.parent().unwrap_or(dir), rdir.as_path()] {
        ensure_dir(d).map_err(|e| io_err(d, &e))?;
    }
    atomic_write(&file, bytes, FILE_MODE).map_err(|e| io_err(&file, &e))?;
    Ok(outcome(true))
}

fn stored_count(dir: &Path, realm_id: &RealmId) -> Result<usize, NbmError> {
    let rdir = realm_dir(dir, realm_id);
    match fs::read_dir(&rdir) {
        Ok(rd) => {
            let mut n = 0usize;
            for e in rd {
                let e = e.map_err(|e| io_err(&rdir, &e))?;
                if is_hash_name(&e.file_name()) {
                    n = n.saturating_add(1);
                }
            }
            Ok(n)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(io_err(&rdir, &e)),
    }
}

/// `.<64 hex>.tmp.<pid>.<seq>`: what a crashed `atomic_write` leaves behind.
fn is_stale_temp(name: &str) -> bool {
    let Some(rest) = name.strip_prefix('.') else {
        return false;
    };
    let mut parts = rest.splitn(4, '.');
    let (hash, tmp, pid, seq) = (parts.next(), parts.next(), parts.next(), parts.next());
    let digits =
        |s: Option<&str>| s.is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()));
    hash.is_some_and(|h| Sha256Hex::parse(h).is_ok())
        && tmp == Some("tmp")
        && digits(pid)
        && digits(seq)
}

/// What one clean-up removed, and what it couldn't.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcOutcome {
    /// The stored images deleted, in directory order.
    pub removed: Vec<Sha256Hex>,
    /// Stale temp files of crashed writes deleted (not images; not counted as removed).
    pub temps_removed: usize,
    /// Everything that went wrong, as one `internal` error naming the files; the images in
    /// `removed` were deleted anyway.
    pub error: Option<NbmError>,
}

/// Deletes the realm's stored images that are not in `keep`, and stale temp files of crashed
/// writes (the caller holds the realm's op lock, so none is live).
/// A file whose name is not a 64-hex hash is never removed: it is reported in
/// [`GcOutcome::error`], naming it, so the caller can log and audit it.
#[must_use]
pub fn gc(dir: &Path, realm_id: &RealmId, keep: &BTreeSet<Sha256Hex>) -> GcOutcome {
    let rdir = realm_dir(dir, realm_id);
    let mut out = GcOutcome::default();
    let rd = match fs::read_dir(&rdir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return out,
        Err(e) => {
            out.error = Some(io_err(&rdir, &e));
            return out;
        }
    };
    let mut problems = Vec::new();
    for entry in rd {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                problems.push(format!("cannot list the directory: {e}"));
                break;
            }
        };
        let name = entry.file_name();
        if name.to_str().is_some_and(is_stale_temp) {
            match fs::remove_file(entry.path()) {
                Ok(()) => out.temps_removed = out.temps_removed.saturating_add(1),
                Err(e) => problems.push(format!("cannot remove {}: {e}", name.to_string_lossy())),
            }
            continue;
        }
        let Some(hash) = name.to_str().and_then(|n| Sha256Hex::parse(n).ok()) else {
            problems.push(format!("unexpected file {}", name.to_string_lossy()));
            continue;
        };
        if keep.contains(&hash) {
            continue;
        }
        match fs::remove_file(entry.path()) {
            Ok(()) => out.removed.push(hash),
            Err(e) => problems.push(format!("cannot remove {hash}: {e}")),
        }
    }
    if !problems.is_empty() {
        out.error = Some(NbmError::new(
            ErrorCode::Internal,
            None,
            format!(
                "{}: {} (removed {} unreferenced image(s) anyway)",
                rdir.display(),
                problems.join("; "),
                out.removed.len()
            ),
            "Inspect the directory, delete anything that isn't a brand image, and apply again.",
        ));
    }
    out
}

/// The hashes of the images stored for the realm (files named as a hash).
///
/// # Errors
/// `internal` on an I/O failure.
pub fn stored(dir: &Path, realm_id: &RealmId) -> Result<BTreeSet<Sha256Hex>, NbmError> {
    let rdir = realm_dir(dir, realm_id);
    let rd = match fs::read_dir(&rdir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(e) => return Err(io_err(&rdir, &e)),
    };
    let mut out = BTreeSet::new();
    for e in rd {
        let e = e.map_err(|e| io_err(&rdir, &e))?;
        let is_file = e
            .file_type()
            .map_err(|err| io_err(&e.path(), &err))?
            .is_file();
        if let (true, Some(h)) = (
            is_file,
            e.file_name()
                .to_str()
                .and_then(|n| Sha256Hex::parse(n).ok()),
        ) {
            out.insert(h);
        }
    }
    Ok(out)
}
