#![forbid(unsafe_code)]

use std::io::{self, Cursor, Write};

use fixture_mask::{Action, Error, Masker, Policy, Rule};
use serde_json::{json, Value};

const KEY: [u8; 32] = [0x27; 32];

fn fixture() -> Masker {
    Masker::new(
        Policy::new([
            Rule::new("/id", Action::pseudonymize("people")),
            Rule::new("/owner", Action::pseudonymize("people")),
            Rule::new("/score", Action::pseudonymize("score")),
            Rule::new("/private", Action::Redact),
        ])
        .unwrap(),
        KEY,
    )
}

#[test]
fn shares_string_tokens_between_json_ndjson_and_csv() {
    let mask = fixture();
    let mut output = Vec::new();
    let audit = mask
        .mask_json(
            br#"{"id":"sample-record","owner":"sample-record","label":"public"}"#.as_slice(),
            &mut output,
        )
        .unwrap();
    let document: Value = serde_json::from_slice(&output).unwrap();
    let token = document["id"].as_str().unwrap();
    assert_eq!(token, "fm1_e419a8d1bd9899a78d93739f057f65ea");
    assert_eq!(document["owner"], token);
    assert_eq!(document["label"], "public");
    assert_eq!(audit.processed_records, 1);
    assert_eq!(audit.rules[0].replaced, 1);
    assert_eq!(audit.rules[3].matched, 0);

    let mut output = Vec::new();
    let audit = mask
        .mask_ndjson(
            Cursor::new(b"\r\n{\"id\":\"sample-record\"}\r\n  \n{\"owner\":\"sample-record\"}"),
            &mut output,
        )
        .unwrap();
    let rows: Vec<Value> = String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows, [json!({"id":token}), json!({"owner":token})]);
    assert_eq!(audit.processed_records, 2);

    let mut output = Vec::new();
    let audit = mask
        .mask_csv(
            b"id,owner,label\nsample-record,sample-record,\"quoted, \"\"value\"\"\nnext line\"\n"
                .as_slice(),
            &mut output,
        )
        .unwrap();
    let rows: Vec<_> = csv::Reader::from_reader(output.as_slice())
        .records()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(rows[0].get(0), Some(token));
    assert_eq!(rows[0].get(1), Some(token));
    assert_eq!(rows[0].get(2), Some("quoted, \"value\"\nnext line"));
    assert_eq!(audit.processed_records, 1);
}

#[test]
fn retains_type_array_order_and_null_and_keeps_join_relationships() {
    let policy = Policy::new([
        Rule::new("/people/*/id", Action::pseudonymize("people")),
        Rule::new("/orders/*/person", Action::pseudonymize("people")),
        Rule::new("/orders/0/amount", Action::pseudonymize("amounts")),
        Rule::new("/orders/0/approved", Action::Redact),
        Rule::new("/orders/0/note", Action::Redact),
    ])
    .unwrap();
    let masker = Masker::new(policy, KEY);
    let (value, audit) = masker
        .mask_value(json!({
            "people": [{"id": i64::MIN}, {"id": u64::MAX}, {"id": null}],
            "orders": [
                {"person": u64::MAX, "amount": 64.25, "approved": true, "note": "private"},
                {"person": i64::MIN, "amount": 17.0, "approved": true},
            ]
        }))
        .unwrap();
    assert_eq!(value["people"][0]["id"], value["orders"][1]["person"]);
    assert_eq!(value["people"][1]["id"], value["orders"][0]["person"]);
    assert_ne!(value["people"][0]["id"], value["people"][1]["id"]);
    assert!(value["people"][0]["id"].is_i64());
    assert!(value["people"][2]["id"].is_null());
    assert!(value["orders"][0]["amount"].is_f64());
    assert_eq!(value["orders"][1]["amount"], 17.0);
    assert_eq!(value["orders"][0]["approved"], false);
    assert_eq!(value["orders"][0]["note"], "[redacted]");
    assert_eq!(audit.rules[0].matched, 3);
    assert_eq!(audit.rules[0].replaced, 2);
}

#[test]
fn namespaces_keys_and_scalar_types_are_separate() {
    let build = |key| {
        Masker::new(
            Policy::new([
                Rule::new("/a", Action::pseudonymize("one")),
                Rule::new("/b", Action::pseudonymize("two")),
                Rule::new("/c", Action::pseudonymize("one")),
                Rule::new("/d", Action::pseudonymize("one")),
            ])
            .unwrap(),
            key,
        )
    };
    let input = json!({"a":"42","b":"42","c":42,"d":42.0});
    let (a, _) = build(KEY).mask_value(input.clone()).unwrap();
    let (a_again, _) = build(KEY).mask_value(input.clone()).unwrap();
    let (b, _) = build([12; 32]).mask_value(input).unwrap();
    assert_eq!(a, a_again);
    assert_ne!(a["a"], a["b"]);
    assert_ne!(a["a"], b["a"]);
    assert!(a["c"].is_i64());
    assert!(a["d"].is_f64());
}

#[test]
fn rule_precedence_and_pointer_escaping_are_explicit() {
    let policy = Policy::from_json(
        r#"[
        {"selector":"/safe","action":{"kind":"keep"}},
        {"selector":"/a~1b~0c/~2","action":{"kind":"redact"}},
        {"selector":"/*/secret","action":{"kind":"redact"}},
        {"selector":"/matrix/01","action":{"kind":"redact"}},
        {"selector":"/matrix/1","action":{"kind":"redact"}}
    ]"#,
    )
    .unwrap();
    let (value, audit) = Masker::new(policy, KEY)
        .mask_value(json!({
            "safe": {"secret":"keep"},
            "a/b~c": {"*":"literal","secret":"masked"},
            "matrix":[1,2],
        }))
        .unwrap();
    assert_eq!(value["safe"]["secret"], "keep");
    assert_eq!(value["a/b~c"]["*"], "[redacted]");
    assert_eq!(value["a/b~c"]["secret"], "[redacted]");
    assert_eq!(value["matrix"], json!([1, 0]));
    assert_eq!(audit.rules[3].matched, 0);
}

#[test]
fn audit_and_errors_do_not_echo_input_values_or_field_names() {
    let mask = Masker::new(
        Policy::new([Rule::new(
            "/secret-selector",
            Action::pseudonymize("secret-namespace"),
        )])
        .unwrap(),
        KEY,
    );
    let (_, audit) = mask
        .mask_value(json!({"secret-selector":"sensitive-value"}))
        .unwrap();
    let report = serde_json::to_string(&audit).unwrap();
    for secret in [
        "secret-selector",
        "secret-namespace",
        "sensitive-value",
        "fm1_",
    ] {
        assert!(!report.contains(secret));
    }
    let mut output = Vec::new();
    let error = mask
        .mask_ndjson(
            Cursor::new(b"{\"secret-selector\":\"redact-me\"}\n\nprivate-bad-input\n"),
            &mut output,
        )
        .unwrap_err();
    assert_eq!(error, Error::InvalidJson { line: Some(3) });
    assert!(!error.to_string().contains("private-bad-input"));
    assert!(!String::from_utf8(output).unwrap().contains("redact-me"));
}

#[test]
fn rejects_invalid_policy_values_and_unsupported_actions() {
    for selector in ["without-a-slash", "/~t", "/~"] {
        assert!(matches!(
            Policy::new([Rule::new(selector, Action::Redact)]),
            Err(Error::InvalidRule { rule: 0 })
        ));
    }
    assert!(matches!(
        Policy::new([Rule::new("/name", Action::pseudonymize(""))]),
        Err(Error::InvalidRule { rule: 0 })
    ));
    assert!(matches!(
        Policy::from_json(r#"[{"selector":"","action":{"kind":"redact","unexpected":true}}]"#),
        Err(Error::InvalidPolicyJson)
    ));
    let mask = fixture();
    for input in [
        json!({"id":true}),
        json!({"id":{"value":42}}),
        json!({"private":[42]}),
    ] {
        assert!(matches!(
            mask.mask_value(input),
            Err(Error::UnsupportedValue { record: 1, .. })
        ));
    }
    let mut output = Vec::new();
    assert!(matches!(
        mask.mask_json(b"{\"id\": 0} extra".as_slice(), &mut output),
        Err(Error::InvalidJson { line: None })
    ));
    assert!(output.is_empty());
}

#[test]
fn rejects_duplicate_headers_invalid_utf8_and_wrong_csv_width() {
    let mut output = Vec::new();
    assert_eq!(
        fixture().mask_csv(b"id,id\n1,2\n".as_slice(), &mut output),
        Err(Error::DuplicateCsvHeader)
    );
    assert!(output.is_empty());
    for bytes in [b"id,label\nx\n".as_slice(), b"id,label\n\xff,42\n"] {
        assert_eq!(
            fixture().mask_csv(bytes, io::sink()),
            Err(Error::InvalidCsv)
        );
    }
    assert_eq!(
        fixture()
            .mask_csv(b"".as_slice(), &mut output)
            .unwrap()
            .processed_records,
        0
    );
    assert!(output.is_empty());
}

#[test]
fn propagates_io_failures_without_echoing_error_messages() {
    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "sensitive data"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mask = fixture();
    for result in [
        mask.mask_json(b"{\"id\":42}".as_slice(), FailingWriter),
        mask.mask_ndjson(Cursor::new(b"{\"id\":42}\n"), FailingWriter),
        mask.mask_csv(b"id\n42\n".as_slice(), FailingWriter),
    ] {
        assert_eq!(result, Err(Error::Io(io::ErrorKind::BrokenPipe)));
    }
}
