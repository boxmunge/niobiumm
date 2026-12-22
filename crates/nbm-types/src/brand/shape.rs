//! Hand-walk of the closed brand shape (contract §6.21) so every shape error
//! carries a structural code and a pointer at the offending member.
use super::{Font, HexColor, LangTag, Radius, Sha256Hex};
use crate::error::{pointer_push, ErrorCode, NbmError};
use serde_json::{Map, Value};

const FIX: &str = "See contract §6.21 for the brand's shape.";
const PALETTE: [&str; 6] = [
    "accent",
    "accent_text",
    "background",
    "surface",
    "text",
    "muted_text",
];
const SLOTS: [&str; 6] = [
    "tab_title",
    "sign_in_heading",
    "sign_in_intro",
    "invite_heading",
    "invite_intro",
    "signed_out_message",
];

fn object<'a>(
    v: &'a Value,
    ptr: &str,
    known: &[&str],
    required: &[&str],
) -> Result<&'a Map<String, Value>, NbmError> {
    let Value::Object(m) = v else {
        return Err(NbmError::invalid("This member must be an object", FIX).at(ptr));
    };
    if let Some(k) = m.keys().find(|k| !known.contains(&k.as_str())) {
        return Err(NbmError::new(
            ErrorCode::UnknownField,
            Some(pointer_push(ptr, k)),
            format!("Unknown member `{k}`; the brand is a closed set of values"),
            FIX,
        ));
    }
    if let Some(r) = required.iter().find(|r| !m.contains_key(**r)) {
        return Err(NbmError::new(
            ErrorCode::MissingField,
            Some(pointer_push(ptr, r)),
            format!("Required member `{r}` is missing"),
            FIX,
        ));
    }
    Ok(m)
}

fn string<'a>(v: &'a Value, ptr: &str) -> Result<&'a str, NbmError> {
    v.as_str()
        .ok_or_else(|| NbmError::invalid("This member must be a string", FIX).at(ptr))
}

fn palette(v: &Value, ptr: &str) -> Result<(), NbmError> {
    for (k, c) in object(v, ptr, &PALETTE, &PALETTE)? {
        let at = pointer_push(ptr, k);
        HexColor::parse(string(c, &at)?).map_err(|e| e.at(at))?;
    }
    Ok(())
}

fn enumeration<T: serde::de::DeserializeOwned>(
    v: &Value,
    ptr: &str,
    allowed: &str,
) -> Result<(), NbmError> {
    serde_json::from_value::<T>(v.clone())
        .map(drop)
        .map_err(|_| {
            NbmError::invalid(format!("This member must be one of {allowed}"), FIX).at(ptr)
        })
}

/// Checks the whole brand object under `ptr`.
pub(super) fn check(v: &Value, ptr: &str) -> Result<(), NbmError> {
    let known = [
        "colors",
        "colors_dark",
        "font",
        "radius",
        "logo",
        "favicon",
        "text",
    ];
    let top = object(v, ptr, &known, &[])?;
    for (key, val) in top {
        let at = pointer_push(ptr, key);
        match key.as_str() {
            "colors" | "colors_dark" => palette(val, &at)?,
            "font" => enumeration::<Font>(
                val,
                &at,
                "system-sans, system-serif, system-rounded, system-mono",
            )?,
            "radius" => enumeration::<Radius>(val, &at, "none, small, medium, large")?,
            "logo" => {
                let m = object(val, &at, &["sha256", "alt"], &["sha256"])?;
                for (k, x) in m {
                    let f = pointer_push(&at, k);
                    let s = string(x, &f)?;
                    if k == "sha256" {
                        Sha256Hex::parse(s).map_err(|e| e.at(f))?;
                    }
                }
            }
            "favicon" => {
                let m = object(val, &at, &["sha256"], &["sha256"])?;
                for (k, x) in m {
                    let f = pointer_push(&at, k);
                    Sha256Hex::parse(string(x, &f)?).map_err(|e| e.at(f))?;
                }
            }
            _ => text(val, &at)?,
        }
    }
    Ok(())
}

fn text(v: &Value, ptr: &str) -> Result<(), NbmError> {
    let Value::Object(langs) = v else {
        return Err(
            NbmError::invalid("This member must be an object keyed by language tag", FIX).at(ptr),
        );
    };
    for (lang, slots) in langs {
        let at = pointer_push(ptr, lang);
        LangTag::parse(lang).map_err(|e| e.at(at.clone()))?;
        for (k, x) in object(slots, &at, &SLOTS, &[])? {
            string(x, &pointer_push(&at, k))?;
        }
    }
    Ok(())
}
