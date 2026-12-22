//! Differential test: the typed fast `parse_line` against the reference parser it replaced,
//! over mutations of sealed lines. The two must agree on every input: the same verdict
//! (accepted, too new, or bad with the same reason) and, when accepted, the same line and hash.
use super::reference::parse_line_reference;
use super::*;
use nbm_store::Head;

const RID: &str = "rlm_5y8ze13semhavg0a4t4ajgpbyc";

fn sealed(at: i64, subject: Value, actor: Value, details: Value) -> Vec<u8> {
    let id = RealmId::parse(RID).unwrap();
    let prev = Head {
        seq: 41,
        hash: [0xab; 32],
    };
    let l = JournalLine::seal(
        prev,
        at,
        Origin::Front,
        &id,
        Event::UserDisabled,
        subject,
        actor,
        details,
    );
    let mut b = l.unwrap().to_line_bytes();
    b.pop();
    b
}

fn seeds() -> [Vec<u8>; 2] {
    let plain = sealed(
        -5,
        json!({"user_id": "01jf0000000000000000000001"}),
        json!({"kind": "system"}),
        json!({}),
    );
    let odd = json!({
        "z": [1, -2, 1.5, 1e300, null, true, "a\"b\\c\n\u{1}\u{2028}\u{fffd}é"],
        "é": {"b": {"c": [{}]}, "a": "\u{1f600}"}, "\u{10000}": 0
    });
    let rich = sealed(
        i64::MAX,
        odd.clone(),
        json!({"kind": "admin_socket", "id": "x\u{7f}"}),
        odd,
    );
    [plain, rich]
}

/// Byte strings inserted at every position.
const INSERTS: &[&[u8]] = &[
    b" ",
    b"\t",
    b"\n",
    b"{",
    b"}",
    b"[",
    b"]",
    b",",
    b":",
    b"\"",
    b"\\",
    b"0",
    b"-",
    b"\xff",
    b"\xc3",
    b"a",
    b".0",
    b"e0",
    b"E+0",
    b",\"x\":1",
    b"\"jv\":1,",
    b"\"jv\":2,",
    b"\"hash\":\"\",",
];

/// Bytes substituted at every position.
const SUBS: &[u8] = b" \"\\,:{}[]0a\xff";

/// Whole-line rewrites: number forms, escapes, duplicates and the array form.
fn rewrites(seed: &[u8]) -> Vec<Vec<u8>> {
    let s = String::from_utf8(seed.to_vec()).unwrap();
    let swaps = [
        ("\"jv\":1", "\"jv\":2"),
        ("\"jv\":1", "\"jv\":1.0"),
        ("\"jv\":1", "\"jv\":1e0"),
        ("\"jv\":1", "\"jv\":4294967297"),
        ("\"jv\":1", "\"jv\":-1"),
        ("\"at\":-5", "\"at\":-0"),
        ("\"at\":-5", "\"at\":-5.0"),
        ("\"at\":-5", "\"at\":18446744073709551615"),
        ("\"seq\":42", "\"seq\":42.0"),
        ("\"seq\":42", "\"seq\":4.2e1"),
        ("{\"actor\"", "{\"\\u0061ctor\""),
        (
            "\"kind\":\"system\"",
            "\"kind\":\"system\",\"kind\":\"system\"",
        ),
        ("1.5", "1.50"),
        ("1.5", "15e-1"),
        ("é", "\\u00e9"),
        ("\\u0001", "\\ud800"),
        ("\"seq\":", "\"seq\": "),
    ];
    let mut out: Vec<Vec<u8>> = swaps
        .iter()
        .filter(|(a, _)| s.contains(a))
        .map(|(a, b)| s.replacen(a, b, 1).into_bytes())
        .collect();
    let v: Value = serde_json::from_slice(seed).unwrap();
    let fields = [
        "jv", "seq", "at", "origin", "realm_id", "event", "subject", "actor", "details", "prev",
        "hash",
    ];
    for jv in [1, 2] {
        let mut arr: Vec<Value> = fields.iter().map(|f| v[*f].clone()).collect();
        arr[0] = json!(jv);
        out.push(serde_json::to_vec(&arr).unwrap());
    }
    out
}

fn cases(seed: &[u8]) -> Vec<Vec<u8>> {
    let mut out = vec![seed.to_vec()];
    for i in 0..=seed.len() {
        let (a, b) = seed.split_at(i);
        out.extend(INSERTS.iter().map(|x| [a, x, b].concat()));
        if let Some((_, rest)) = b.split_first() {
            out.push([a, rest].concat());
            out.extend(SUBS.iter().map(|c| [a, &[*c], rest].concat()));
        }
    }
    out.extend(rewrites(seed));
    out
}

#[test]
fn fast_parse_agrees_with_the_reference_on_mutated_lines() {
    let (mut n, mut accepted) = (0usize, 0usize);
    for seed in seeds() {
        assert!(parse_line(&seed).is_ok(), "the seed parses");
        for c in cases(&seed) {
            let (fast, reference) = (parse_line(&c), parse_line_reference(&c));
            assert_eq!(fast, reference, "{}", String::from_utf8_lossy(&c));
            n += 1;
            accepted += usize::from(fast.is_ok());
        }
    }
    // The case count is recorded in the perf report; a shrunk generator fails here.
    assert!(n >= 29_000, "only {n} cases");
    assert!(accepted >= 2, "{accepted} accepted");
    println!("{n} cases, {accepted} accepted");
}
