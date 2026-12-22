//! Canonical JSON: sorted keys (UTF-8 byte order), no whitespace, UTF-8.
use serde_json::Value;

/// Serialises `v` canonically. Strings are escaped and numbers printed exactly
/// as serde_json does; object keys are sorted here, not by the map type.
#[must_use]
pub fn canonical_json(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    write(v, &mut out);
    out
}

fn write_str(s: &str, out: &mut Vec<u8>) {
    #[allow(clippy::expect_used)] // Serialising a str to a Vec cannot fail.
    serde_json::to_writer(&mut *out, s).expect("a string always serialises");
}

/// Appends [`canonical_json`]`(v)` to `out`.
pub fn write(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Value::Number(n) => out.extend_from_slice(n.to_string().as_bytes()),
        Value::String(s) => write_str(s, out),
        Value::Array(a) => {
            out.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write(x, out);
            }
            out.push(b']');
        }
        Value::Object(m) => {
            let mut entries: Vec<(&String, &Value)> = m.iter().collect();
            entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            out.push(b'{');
            for (i, (k, x)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_str(k, out);
                out.push(b':');
                write(x, out);
            }
            out.push(b'}');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sorts_and_compacts() {
        assert_eq!(
            canonical_json(&json!({"b":1,"a":{"d":2,"c":3}})),
            br#"{"a":{"c":3,"d":2},"b":1}"#
        );
    }

    #[test]
    fn scalars_arrays_escapes() {
        let v = json!({"z":[1,-2,1.5,true,false,null,"a\"b\\c\n\u{1}é"],"é":0,"e":1});
        assert_eq!(
            String::from_utf8(canonical_json(&v)).unwrap(),
            "{\"e\":1,\"z\":[1,-2,1.5,true,false,null,\"a\\\"b\\\\c\\n\\u0001é\"],\"é\":0}"
        );
        assert_eq!(canonical_json(&json!({})), b"{}");
        assert_eq!(canonical_json(&json!([])), b"[]");
    }

    #[test]
    fn byte_order_not_utf16_order() {
        // U+FF5E sorts after U+10000 in UTF-16 but before it in UTF-8.
        let v = json!({"\u{10000}": 1, "\u{ff5e}": 2});
        assert_eq!(
            String::from_utf8(canonical_json(&v)).unwrap(),
            "{\"\u{ff5e}\":2,\"\u{10000}\":1}"
        );
    }

    #[test]
    fn idempotent_through_parse() {
        let v = json!({"b":[{"y":1,"x":2}],"a":null});
        let once = canonical_json(&v);
        let again = canonical_json(&serde_json::from_slice::<Value>(&once).unwrap());
        assert_eq!(once, again);
    }
}
