//! The literal-copy lint: the CI check that templates carry markup only, no words.
use super::is_slot_name;

/// Attributes whose value is user-visible copy, so must be exactly one slot.
const COPY_ATTRS: [&str; 15] = [
    "alt",
    "title",
    "placeholder",
    "aria-label",
    "label",
    "value",
    "aria-description",
    "aria-roledescription",
    "aria-placeholder",
    "aria-braillelabel",
    "aria-brailleroledescription",
    "aria-valuetext",
    "summary",
    "abbr",
    "srcdoc",
];

/// Whether `attr` on `tag` carries copy. `content` does only on a `<meta>` that is not the
/// viewport declaration.
fn is_copy(tag: &str, attr: &str, attrs: &[(String, String)]) -> bool {
    if attr == "content" {
        return tag == "meta"
            && !attrs
                .iter()
                .any(|(k, v)| k == "name" && v.eq_ignore_ascii_case("viewport"));
    }
    COPY_ATTRS.contains(&attr)
}

/// A cursor over template source.
struct Cur<'a>(&'a str);

impl<'a> Cur<'a> {
    fn peek(&self) -> Option<char> {
        self.0.chars().next()
    }

    fn starts(&self, p: &str) -> bool {
        self.0.starts_with(p)
    }

    fn bump(&mut self) {
        if let Some(c) = self.peek() {
            self.0 = self.0.split_at(c.len_utf8()).1;
        }
    }

    fn take_while(&mut self, f: impl Fn(char) -> bool) -> &'a str {
        let end = self.0.find(|c| !f(c)).unwrap_or(self.0.len());
        let (head, tail) = self.0.split_at(end);
        self.0 = tail;
        head
    }

    /// Takes everything before `pat` and leaves `pat` unread; `None` if `pat` is absent.
    fn take_before(&mut self, pat: &str) -> Option<&'a str> {
        let at = self.0.find(pat)?;
        let (head, tail) = self.0.split_at(at);
        self.0 = tail;
        Some(head)
    }

    /// Takes everything before `pat` and consumes `pat`; `None` if `pat` is absent.
    fn take_through(&mut self, pat: &str) -> Option<&'a str> {
        let (head, tail) = self.0.split_once(pat)?;
        self.0 = tail;
        Some(head)
    }
}

/// `{{name}}` and nothing else.
fn is_slot(s: &str) -> bool {
    s.strip_prefix("{{")
        .and_then(|s| s.strip_suffix("}}"))
        .is_some_and(is_slot_name)
}

/// The problems in a template, one finding per broken rule: text outside tags and slots must
/// be whitespace; copy attributes must be exactly one slot; a slot inside a tag must sit in a
/// double-quoted attribute value; `<style>` and `<script>` bodies are one slot or empty.
pub(crate) fn lint(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = Cur(src);
    while let Some(c) = cur.peek() {
        if cur.starts("{{") {
            let Some(slot) = cur.take_through("}}") else {
                out.push("unterminated `{{`".to_string());
                return out;
            };
            if !slot.strip_prefix("{{").is_some_and(is_slot_name) {
                out.push(format!("malformed slot `{slot}`"));
            }
        } else if cur.starts("<![CDATA[") {
            // Its text renders inside `<svg>` and `<math>`, so no template may hold one.
            out.push("CDATA section: templates carry no foreign content".to_string());
            if cur.take_through("]]>").is_none() {
                return out;
            }
        } else if cur.starts("<!--") {
            let Some(body) = cur.take_through("-->") else {
                out.push("unterminated comment".to_string());
                return out;
            };
            if body.contains("{{") {
                out.push("slot inside a comment".to_string());
            }
        } else if c == '<' && starts_tag(cur.0) {
            if !lint_tag(&mut cur, &mut out) {
                return out;
            }
        } else if c.is_whitespace() {
            cur.bump();
        } else {
            cur.bump();
            let text = cur.take_while(|c| c != '<' && c != '{');
            out.push(format!("literal text `{c}{text}` outside a slot"));
        }
    }
    out
}

/// A `<` opens a tag only before an ASCII letter, `/` or `!`; any other `<` is text.
fn starts_tag(s: &str) -> bool {
    s.chars()
        .nth(1)
        .is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, '/' | '!'))
}

/// Lints one tag (cursor on `<`), and the body of a `<style>` or `<script>`. `false` when the
/// source ends inside it.
fn lint_tag(cur: &mut Cur, out: &mut Vec<String>) -> bool {
    cur.bump();
    let closing = cur.peek() == Some('/');
    if closing {
        cur.bump();
    }
    let tag = cur
        .take_while(|c| !c.is_whitespace() && !matches!(c, '>' | '/'))
        .to_ascii_lowercase();
    if tag.contains("{{") {
        out.push(format!("slot in tag name `<{tag}`"));
    }
    let mut attrs: Vec<(String, String)> = Vec::new();
    loop {
        cur.take_while(|c| c.is_whitespace() || c == '/');
        match cur.peek() {
            None => {
                out.push(format!("unterminated tag `<{tag}`"));
                return false;
            }
            Some('>') => {
                cur.bump();
                break;
            }
            _ => {}
        }
        if cur.starts("{{") {
            if cur.take_through("}}").is_none() {
                out.push("unterminated `{{`".to_string());
                return false;
            }
            out.push(format!(
                "slot in `<{tag}>` outside a quoted attribute value"
            ));
            continue;
        }
        let attr = cur
            .take_while(|c| !c.is_whitespace() && !matches!(c, '=' | '>' | '/'))
            .to_ascii_lowercase();
        if attr.contains("{{") {
            out.push(format!("slot in attribute name `{attr}` of `<{tag}>`"));
        }
        cur.take_while(char::is_whitespace);
        if cur.peek() != Some('=') {
            if attr.is_empty() {
                cur.bump();
            }
            continue;
        }
        cur.bump();
        cur.take_while(char::is_whitespace);
        let Some(value) = lint_value(cur, &tag, &attr, out) else {
            return false;
        };
        attrs.push((attr, value.to_string()));
    }
    for (attr, value) in &attrs {
        if is_copy(&tag, attr, &attrs) && !is_slot(value) {
            out.push(format!("`{attr}` in `<{tag}>` is not exactly one slot"));
        }
    }
    if !closing && matches!(tag.as_str(), "style" | "script") {
        let Some(body) = cur.take_before("</") else {
            out.push(format!("unterminated `<{tag}>`"));
            return false;
        };
        let body = body.trim();
        if !body.is_empty() && !is_slot(body) {
            out.push(format!("`<{tag}>` body is not a single slot"));
        }
    }
    true
}

/// Lints one attribute value (cursor on its first character) and returns it. `None` when the
/// source ends inside it.
fn lint_value<'a>(
    cur: &mut Cur<'a>,
    tag: &str,
    attr: &str,
    out: &mut Vec<String>,
) -> Option<&'a str> {
    let quote = cur.peek().filter(|c| matches!(c, '"' | '\''));
    let value = if let Some(q) = quote {
        cur.bump();
        let Some(v) = cur.take_through(&q.to_string()) else {
            out.push(format!("unterminated value of `{attr}` in `<{tag}>`"));
            return None;
        };
        v
    } else {
        cur.take_while(|c| !c.is_whitespace() && c != '>')
    };
    if quote != Some('"') && value.contains("{{") {
        out.push(format!(
            "`{attr}` in `<{tag}>` has a slot outside double quotes"
        ));
    }
    Some(value)
}
