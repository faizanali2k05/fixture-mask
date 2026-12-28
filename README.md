# fixture-mask

[![CI](https://github.com/faizanali2k05/fixture-mask/actions/workflows/ci.yml/badge.svg)](https://github.com/faizanali2k05/fixture-mask/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)

Pseudonymize selected fields in JSON, NDJSON, and CSV test fixtures offline.
Share a namespace across related fields to keep joins working. Audit counts
show which rules matched without including original values or tokens.

**Pseudonymized fixtures can still contain sensitive information.** Review
the policy, the masked output, and the data-sharing context before reuse.

## Example

```rust
use fixture_mask::{Action, Masker, Policy, Rule};
use serde_json::json;

fn main() -> Result<(), fixture_mask::Error> {
    let policy = Policy::new([
        Rule::new("/users/*/id", Action::pseudonymize("users")),
        Rule::new("/orders/*/user_id", Action::pseudonymize("users")),
        Rule::new("/users/*/email", Action::Redact),
    ])?;

    // Example key only. Supply a securely generated random 32-byte key for real data.
    let masker = Masker::new(policy, [42; 32]);
    let (masked, audit) = masker.mask_value(json!({
        "users": [{"id": 9123, "email": "example@example.com"}],
        "orders": [{"user_id": 9123, "total": 55.5}]
    }))?;

    assert_eq!(masked["users"][0]["id"], masked["orders"][0]["user_id"]);
    assert_eq!(masked["users"][0]["email"], "[redacted]");
    assert_eq!(audit.rules[0].matched, 1);
    Ok(())
}
```

Use `mask_json` with readers and writers, `mask_ndjson` with a buffered
reader, and `mask_csv` with header-based UTF-8 CSV. Run
`cargo run --example mask_fixtures` for a CSV-to-JSON relationship example.
The same string matched under the same key and namespace produces the same
token across all three formats.

## Field policies

`Policy::from_json` reads an ordered array of rules. The first matching rule
wins. Unmatched fields are kept. A selector uses JSON Pointer segments with
`*` matching one object key or array index. Use `~0` for a literal tilde,
`~1` for a slash, and `~2` for an asterisk. The empty selector matches the
root value. A CSV header is exposed as one selector segment.

```json
[
  {"selector": "/public", "action": {"kind": "keep"}},
  {"selector": "/account_id", "action": {"kind": "pseudonymize", "namespace": "accounts"}},
  {"selector": "/contact", "action": {"kind": "redact"}}
]
```

| Action | Effect |
| --- | --- |
| `pseudonymize` | Keyed deterministic tokens for strings, integers, and finite floats. Use the same namespace for fields you need to join. |
| `redact` | Replace strings with `[redacted]`, integers with `0`, floats with `0.0`, and booleans with `false`. |
| `keep` | Preserve a value, including descendants of a selected container. |

A selected null stays null. Select descendants for masking when a field is an
array or object. Applying redact or pseudonymize to a container is an error.
Boolean pseudonymization is unsupported because there are only two possible
values. Choose redact or keep explicitly. CSV treats every cell as a string,
including cells with digits or an empty value.

## Determinism and privacy limits

- Tokens use HMAC-SHA-256 with a caller-provided key and include the namespace
  and scalar type in their input. Strings receive a versioned 128-bit text
  token. Integers use a nonnegative 53-bit range, and floats use finite
  binary64 values in `[1, 2)`. Types are preserved. Formats, numeric
  distances, signs, ordering, and application-specific constraints can change.
- A distinct-input token collision in one namespace and type aborts the
  operation. Cross-file runs share deterministic tokens, but collision
  tracking covers each call individually. Process a combined dataset when
  you need collision detection across all its records.
- Repeated tokens reveal equality and frequency. Record order, schema,
  column names, unselected fields, small domains, and outside information can
  identify records. The crate does not detect personal information.
- Input and output are handled offline through caller-supplied readers and
  writers. Keep the secret key separate from fixtures, use separate keys
  or namespaces for unrelated datasets, and treat outputs as sensitive.
- NDJSON and CSV stream one record at a time and retain a collision index in
  memory. On error, earlier records may already have been written. Use a
  temporary output if publication of a partial fixture would be inappropriate.
- JSON uses serde_json's normal depth and number handling. Object formatting,
  whitespace, CSV quoting, and line endings can change. CSV requires unique
  column headers and consistent record widths.

Audit report schema `1` includes `processed_records` and a list of rule
counters in policy order. Inspect rules with zero matches to catch policy
typos or unexpected fixture shapes.

## Related tools

- `seedfaker` emphasizes generated synthetic datasets and includes a
  deterministic replacement mode. `fixture-mask` focuses on explicit,
  nested policies, scalar type preservation, and per-rule reports for
  existing fixtures. [seedfaker](https://crates.io/crates/seedfaker)
- `serde_mask` provides masking through Serde derives. `fixture-mask`
  transforms runtime data through one policy API across JSON and streaming
  formats. [serde_mask documentation](https://docs.rs/serde_mask/)
- `pii-veil-core` offers PII detection and reversible token vaults.
  `fixture-mask` targets declared fields and deterministic joins without
  storing a reversible mapping. [pii-veil-core documentation](https://docs.rs/pii-veil-core/)

## Development

Minimum supported Rust is **1.85**. CI verifies stable Rust on Linux,
Windows, and macOS and tests the MSRV on Linux.

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps
cargo bench --locked --bench mask
cargo deny --locked --all-features check advisories
cargo package --locked
```

## License

Licensed under either [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at
your option.
