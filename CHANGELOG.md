# Changelog

## 0.1.0

- Add offline fixture masking for JSON documents, NDJSON streams, and UTF-8 CSV.
- Support ordered selectors, wildcard segments, redaction, and keep rules.
- Preserve repeated identifiers across fields using keyed, namespaced tokens
  for strings, integers, and floats.
- Detect token collisions and report aggregate per-rule counts without
  including fixture values.
- Add streaming benchmarks, examples, Rust 1.85 support, and cross-platform CI.
