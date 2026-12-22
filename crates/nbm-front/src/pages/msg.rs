//! The compiled message catalogue: `Msg` names every string a page can show.
//!
//! Every string here is PLAIN TEXT, never HTML; escaping happens exactly once, in `tpl`, where
//! text is inserted into a page.
use nbm_types::{ErrorCode, NbmError};

include!(concat!(env!("OUT_DIR"), "/messages.rs"));

impl Msg {
    /// The English text (plain text, not HTML: the template escapes it on insertion) with each `{name}` replaced by its argument, in one left-to-right pass
    /// (argument values are never re-scanned).
    ///
    /// # Errors
    /// `internal` unless the argument names are exactly this message's placeholders.
    pub fn fill(self, args: &[(&str, &str)]) -> Result<String, NbmError> {
        let want = self.placeholders();
        let exact = args.len() == want.len()
            && want
                .iter()
                .all(|p| args.iter().filter(|(k, _)| k == p).count() == 1);
        if !exact {
            return Err(self.error(format!(
                "message `{}` takes {want:?} but was given {:?}",
                self.id(),
                args.iter().map(|(k, _)| *k).collect::<Vec<_>>()
            )));
        }
        let mut out = String::new();
        let mut rest = self.en();
        while let Some(open) = rest.find('{') {
            let (head, tail) = rest.split_at(open);
            out.push_str(head);
            let close = tail
                .find('}')
                .ok_or_else(|| self.error("unclosed placeholder".into()))?;
            let name = tail
                .get(1..close)
                .ok_or_else(|| self.error("placeholder bounds".into()))?;
            let value = args
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| *v)
                .ok_or_else(|| self.error(format!("no argument for `{name}`")))?;
            out.push_str(value);
            rest = tail
                .get(close.saturating_add(1)..)
                .ok_or_else(|| self.error("placeholder bounds".into()))?;
        }
        out.push_str(rest);
        Ok(out)
    }

    /// The English text of a message with no placeholders. Plain text, not HTML: the template
    /// escapes it on insertion.
    ///
    /// # Errors
    /// `internal` when the message has placeholders (use [`Msg::fill`]).
    pub fn text(self) -> Result<&'static str, NbmError> {
        if self.placeholders().is_empty() {
            Ok(self.en())
        } else {
            Err(self.error(format!(
                "message `{}` has placeholders {:?} and needs fill()",
                self.id(),
                self.placeholders()
            )))
        }
    }

    fn error(self, message: String) -> NbmError {
        NbmError::new(ErrorCode::Internal, None, message, "report this as a bug")
    }
}

#[cfg(test)]
#[path = "msg_tests.rs"]
mod tests;
