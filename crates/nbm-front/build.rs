//! Compiles `messages/en.toml` into the `Msg` enum, with no dependencies.
use std::fmt::Write as _;
use std::path::PathBuf;

#[path = "catalogue.rs"]
mod catalogue;

fn main() -> Result<(), String> {
    println!("cargo:rerun-if-changed=messages/en.toml");
    println!("cargo:rerun-if-changed=catalogue.rs");
    let var = |k: &str| std::env::var(k).map_err(|e| format!("{k}: {e}"));
    let src_path = PathBuf::from(var("CARGO_MANIFEST_DIR")?).join("messages/en.toml");
    let src =
        std::fs::read_to_string(&src_path).map_err(|e| format!("{}: {e}", src_path.display()))?;
    let entries = catalogue::parse(&src).map_err(|e| format!("messages/en.toml:{e}"))?;
    let out = PathBuf::from(var("OUT_DIR")?).join("messages.rs");
    std::fs::write(&out, generate(&entries)).map_err(|e| format!("{}: {e}", out.display()))
}

fn generate(entries: &[catalogue::Entry]) -> String {
    let mut s = String::from("#[derive(Debug, Clone, Copy, PartialEq, Eq)]\npub enum Msg {\n");
    let mut all = String::new();
    let (mut ids, mut ens, mut phs) = (String::new(), String::new(), String::new());
    for e in entries {
        let v = &e.variant;
        let _ = writeln!(s, "    {v},");
        let _ = write!(all, "Msg::{v}, ");
        let _ = writeln!(ids, "            Msg::{v} => {:?},", e.id);
        let _ = writeln!(ens, "            Msg::{v} => {:?},", e.text);
        let _ = writeln!(phs, "            Msg::{v} => &{:?},", e.placeholders);
    }
    let _ = write!(
        s,
        "}}\n\nimpl Msg {{\n    pub const ALL: &'static [Msg] = &[{all}];\n\n    \
         #[must_use]\n    pub fn id(self) -> &'static str {{\n        match self {{\n{ids}        }}\n    }}\n\n    \
         #[must_use]\n    pub fn en(self) -> &'static str {{\n        match self {{\n{ens}        }}\n    }}\n\n    \
         #[must_use]\n    pub fn placeholders(self) -> &'static [&'static str] {{\n        match self {{\n{phs}        }}\n    }}\n}}\n"
    );
    s
}
