//! The template layer. Templates hold markup only: every word a page shows comes from the
//! catalogue and enters through a slot. `Slot::Text` is escaped here, exactly once, at
//! insertion; `Slot::Html` carries a `Fragment` this crate built itself.
use nbm_types::{ErrorCode, NbmError};

/// HTML this crate produced: a rendered template, or CSS and script built by trusted code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fragment(String);

impl Fragment {
    /// Marks `html` as trusted. Only for output of our own builders, never for request data.
    pub(crate) fn trusted(html: String) -> Self {
        Self(html)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

/// The concatenation of already-rendered fragments, in order. The only way a list reaches a
/// slot: the parts are escaped already, so nothing is escaped again.
pub fn join(parts: impl IntoIterator<Item = Fragment>) -> Fragment {
    Fragment::trusted(parts.into_iter().map(Fragment::into_string).collect())
}

/// A template from the `templates/` directory. Only `template!` builds one outside tests, so
/// every template a page renders is a file the literal-copy lint reads.
#[derive(Debug, Clone, Copy)]
pub struct Template {
    pub(crate) name: &'static str,
    src: &'static str,
}

impl Template {
    #[doc(hidden)]
    pub(crate) const fn from_file(name: &'static str, src: &'static str) -> Self {
        Self { name, src }
    }

    /// A template from inline source, for tests of the layer itself.
    #[cfg(test)]
    pub(crate) const fn inline(name: &'static str, src: &'static str) -> Self {
        Self { name, src }
    }
}

/// `template!("layout")` is `templates/layout.html`, named `layout`.
macro_rules! template {
    ($name:literal) => {
        $crate::pages::tpl::Template::from_file(
            $name,
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/templates/",
                $name,
                ".html"
            )),
        )
    };
}
pub(crate) use template;

/// A value for a `{{name}}` placeholder.
#[derive(Debug, Clone)]
pub enum Slot {
    /// Plain text, HTML-escaped on insertion; safe in element content and in quoted attributes.
    Text(String),
    /// Trusted markup, inserted as-is.
    Html(Fragment),
}

fn escape(text: &str, out: &mut String) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
}

pub(super) fn is_slot_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

/// Whether any HTML comment in `src` holds a `{{`; an unterminated comment runs to the end.
fn comment_has_slot(src: &str) -> bool {
    let mut rest = src;
    while let Some((_, tail)) = rest.split_once("<!--") {
        let (body, after) = tail.split_once("-->").unwrap_or((tail, ""));
        if body.contains("{{") {
            return true;
        }
        rest = after;
    }
    false
}

/// Replaces each `{{name}}` in `src` in one left-to-right pass; inserted values are never
/// scanned again.
///
/// # Errors
/// `internal` (field = `name`) for an unknown, unused or duplicate slot, or a malformed `{{`.
pub(crate) fn render_template(
    template: &Template,
    slots: &[(&'static str, Slot)],
) -> Result<Fragment, NbmError> {
    let Template { name, src } = *template;
    let fail = |message: String| {
        NbmError::new(
            ErrorCode::Internal,
            Some(name.to_string()),
            message,
            "fix the template or the slots passed to it",
        )
    };
    for (i, (slot, _)) in slots.iter().enumerate() {
        if slots.iter().take(i).any(|(earlier, _)| earlier == slot) {
            return Err(fail(format!("template `{name}`: duplicate slot `{slot}`")));
        }
    }
    if comment_has_slot(src) {
        return Err(fail(format!("template `{name}`: `{{{{` inside a comment")));
    }
    let mut used = vec![false; slots.len()];
    let mut out = String::with_capacity(src.len());
    let mut rest = src;
    while let Some((head, tail)) = rest.split_once("{{") {
        out.push_str(head);
        let (slot, after) = tail
            .split_once("}}")
            .filter(|(slot, _)| is_slot_name(slot))
            .ok_or_else(|| fail(format!("template `{name}`: malformed `{{{{`")))?;
        let idx = slots
            .iter()
            .position(|(n, _)| *n == slot)
            .ok_or_else(|| fail(format!("template `{name}`: unknown slot `{slot}`")))?;
        if let Some((_, value)) = slots.get(idx) {
            match value {
                Slot::Text(t) => escape(t, &mut out),
                Slot::Html(f) => out.push_str(f.as_str()),
            }
        }
        if let Some(u) = used.get_mut(idx) {
            *u = true;
        }
        rest = after;
    }
    out.push_str(rest);
    if let Some(((unused, _), _)) = slots.iter().zip(&used).find(|(_, u)| !**u) {
        return Err(fail(format!("template `{name}`: unused slot `{unused}`")));
    }
    Ok(Fragment(out))
}

#[cfg(test)]
#[path = "tpl_lint.rs"]
mod lint_impl;
#[cfg(test)]
pub(crate) use lint_impl::lint;

#[cfg(test)]
#[path = "tpl_tests.rs"]
mod tests;
