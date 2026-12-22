//! The message catalogue's strict TOML subset, shared by the build script and the tests.
//!
//! Lines are `# comment`, blank, or `<id> = "<text>"`. An id is two or more dot-separated
//! segments of lowercase letters, digits and `_`, each starting with a letter (a later segment
//! may start with a digit). Text is a one-line basic string with the escapes `\"` and `\\`
//! only. A placeholder is `{name}` with `name` in `[a-z_]+`; any other brace is an error.

/// One catalogue entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub id: String,
    /// The enum variant: the id's `.`/`_` segments in CamelCase.
    pub variant: String,
    pub text: String,
    /// Placeholder names in order of first appearance.
    pub placeholders: Vec<String>,
}

/// Parses a whole catalogue.
///
/// # Errors
/// `"<line>: <why>"` for the first malformed line, duplicate id or variant collision.
pub fn parse(src: &str) -> Result<Vec<Entry>, String> {
    let mut entries: Vec<Entry> = Vec::new();
    for (idx, raw) in src.lines().enumerate() {
        let line = idx.saturating_add(1);
        if raw.trim().is_empty() || raw.starts_with('#') {
            continue;
        }
        let entry = parse_line(raw).map_err(|why| format!("{line}: {why}"))?;
        if entries.iter().any(|e| e.id == entry.id) {
            return Err(format!("{line}: duplicate id `{}`", entry.id));
        }
        if let Some(other) = entries.iter().find(|e| e.variant == entry.variant) {
            return Err(format!(
                "{line}: `{}` and `{}` both become `{}`",
                other.id, entry.id, entry.variant
            ));
        }
        entries.push(entry);
    }
    Ok(entries)
}

fn parse_line(line: &str) -> Result<Entry, String> {
    if line.starts_with(char::is_whitespace) || line.ends_with(char::is_whitespace) {
        return Err("leading or trailing whitespace".to_owned());
    }
    let (id, rest) = line
        .split_once('=')
        .ok_or_else(|| "expected `<id> = \"<text>\"`".to_owned())?;
    let id = id
        .strip_suffix(' ')
        .ok_or_else(|| "expected exactly one space before `=`".to_owned())?;
    let rest = rest
        .strip_prefix(' ')
        .ok_or_else(|| "expected exactly one space after `=`".to_owned())?;
    check_id(id)?;
    let text = parse_string(rest)?;
    if text.is_empty() {
        return Err("the text is empty".to_owned());
    }
    let placeholders = placeholders(&text)?;
    Ok(Entry {
        id: id.to_owned(),
        variant: variant(id),
        text,
        placeholders,
    })
}

fn check_id(id: &str) -> Result<(), String> {
    let bad = || format!("`{id}` is not a valid id (lowercase dotted segments, at least two)");
    let mut segments = 0usize;
    for (i, seg) in id.split('.').enumerate() {
        segments = segments.saturating_add(1);
        let mut chars = seg.chars();
        let first = chars.next().ok_or_else(bad)?;
        let start_ok = first.is_ascii_lowercase() || (i > 0 && first.is_ascii_digit());
        let rest_ok = chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
        if !start_ok || !rest_ok {
            return Err(bad());
        }
    }
    if segments < 2 {
        return Err(bad());
    }
    Ok(())
}

fn parse_string(s: &str) -> Result<String, String> {
    let mut chars = s.chars();
    if chars.next() != Some('"') {
        return Err("the text must be a double-quoted string".to_owned());
    }
    let mut out = String::new();
    loop {
        match chars.next() {
            None => return Err("unterminated string".to_owned()),
            Some('"') => break,
            Some('\\') => match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                _ => return Err("only the escapes \\\" and \\\\ are allowed".to_owned()),
            },
            Some(c) if c.is_control() => return Err("control character in the text".to_owned()),
            Some(c) => out.push(c),
        }
    }
    if chars.next().is_some() {
        return Err("unexpected text after the closing quote".to_owned());
    }
    Ok(out)
}

fn placeholders(text: &str) -> Result<Vec<String>, String> {
    let mut found: Vec<String> = Vec::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '{' => {
                let mut name = String::new();
                loop {
                    match chars.next() {
                        Some('}') => break,
                        Some(n) if n.is_ascii_lowercase() || n == '_' => name.push(n),
                        _ => return Err("a `{` must open a `{name}` placeholder".to_owned()),
                    }
                }
                if name.is_empty() {
                    return Err("empty placeholder".to_owned());
                }
                if !found.contains(&name) {
                    found.push(name);
                }
            }
            '}' => return Err("a `}` with no matching `{`".to_owned()),
            _ => {}
        }
    }
    Ok(found)
}

fn variant(id: &str) -> String {
    id.split(['.', '_'])
        .filter(|s| !s.is_empty())
        .map(|s| {
            let mut c = s.chars();
            c.next().map_or_else(String::new, |f| {
                f.to_ascii_uppercase().to_string() + c.as_str()
            })
        })
        .collect()
}
