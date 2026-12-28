#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! Pseudonymize selected fields in JSON, NDJSON, and CSV test fixtures.
//!
//! ```
//! use fixture_mask::{Action, Masker, Policy, Rule};
//! use serde_json::json;
//!
//! let policy = Policy::new([
//!     Rule::new("/user_id", Action::pseudonymize("users")),
//!     Rule::new("/owner_id", Action::pseudonymize("users")),
//! ])?;
//! // Example key only. Generate a random secret key for real data.
//! let masker = Masker::new(policy, [42; 32]);
//! let (masked, audit) = masker.mask_value(json!({"user_id": 45, "owner_id": 45}))?;
//! assert_eq!(masked["user_id"], masked["owner_id"]);
//! assert_eq!(audit.rules[0].replaced, 1);
//! # Ok::<(), fixture_mask::Error>(())
//! ```
//!
//! Equality, unselected fields, and data structure can still disclose sensitive
//! information. Treat pseudonymized datasets as sensitive.

mod policy;
mod token;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{self, BufRead, Read, Write};

pub use policy::{Action, Policy, Rule};
use serde::Serialize;
use serde_json::{Number, Value};

use crate::{policy::PathPart, token::Token};

const REDACTED: &str = "[redacted]";

/// An error containing only static context and record or rule numbers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// The policy JSON could not be decoded.
    InvalidPolicyJson,
    /// A rule has invalid selector syntax or an empty namespace.
    InvalidRule {
        /// Zero-based rule index.
        rule: usize,
    },
    /// A document or NDJSON line could not be parsed as JSON.
    InvalidJson {
        /// One-based line number for NDJSON, absent for a JSON document.
        line: Option<usize>,
    },
    /// CSV could not be parsed as a header and rectangular UTF-8 records.
    InvalidCsv,
    /// At least two CSV columns have the same header.
    DuplicateCsvHeader,
    /// Pseudonymization or redaction was directed at a container, or
    /// pseudonymization was directed at an unsupported scalar.
    UnsupportedValue {
        /// Zero-based rule index.
        rule: usize,
        /// One-based JSON document, NDJSON line, or CSV record number.
        record: usize,
    },
    /// Two distinct values produced the same token in one namespace and type.
    TokenCollision {
        /// Zero-based rule index.
        rule: usize,
        /// One-based JSON document, NDJSON line, or CSV record number.
        record: usize,
    },
    /// Input or output failed.
    Io(io::ErrorKind),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicyJson => f.write_str("invalid policy JSON"),
            Self::InvalidRule { rule } => write!(f, "invalid selector or namespace in rule {rule}"),
            Self::InvalidJson { line: Some(line) } => write!(f, "invalid NDJSON at line {line}"),
            Self::InvalidJson { line: None } => f.write_str("invalid JSON document"),
            Self::InvalidCsv => f.write_str("invalid UTF-8 CSV or inconsistent record width"),
            Self::DuplicateCsvHeader => f.write_str("CSV contains duplicate column names"),
            Self::UnsupportedValue { rule, record } => {
                write!(
                    f,
                    "rule {rule} cannot transform the value at record {record}"
                )
            }
            Self::TokenCollision { rule, record } => {
                write!(f, "token collision for rule {rule} at record {record}")
            }
            Self::Io(kind) => write!(f, "fixture input or output failed ({kind:?})"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

/// Aggregate operation counts. Reports contain no key, selectors, or values.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Audit {
    /// Report format version.
    pub schema_version: u8,
    /// Number of JSON documents or data records written. CSV headers and
    /// blank NDJSON lines are excluded.
    pub processed_records: usize,
    /// Counters in policy order. An unmatched rule has zero matches.
    pub rules: Vec<RuleAudit>,
}

/// Audit counters for one rule.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct RuleAudit {
    /// The number of values or explicitly kept containers selected by the rule.
    pub matched: usize,
    /// The number of replacements applied, including replacements equal to the input.
    pub replaced: usize,
}

/// Reusable masking policy and caller-provided secret key.
///
/// Use a cryptographically random key. The same key and namespace produce the
/// same token for a repeated value of the same scalar type, across methods and
/// runs. Separate unrelated datasets with separate keys or namespaces.
pub struct Masker {
    policy: Policy,
    key: [u8; 32],
}

impl Masker {
    /// Build a masker with a 32-byte key.
    pub fn new(policy: Policy, key: [u8; 32]) -> Self {
        Self { policy, key }
    }

    /// Transform an owned JSON value, preserving object shape and array order.
    ///
    /// # Errors
    ///
    /// Returns an error if a selected value is unsupported or a token collides.
    pub fn mask_value(&self, mut value: Value) -> Result<(Value, Audit), Error> {
        let mut run = Run::new(self);
        run.visit(&mut value, &mut Vec::new(), 1)?;
        run.audit.processed_records = 1;
        Ok((value, run.audit))
    }

    /// Read, mask, and write one UTF-8 JSON document.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed JSON, unsuccessful masking, or I/O failure.
    /// Output starts only after the document has been parsed and masked.
    pub fn mask_json(&self, input: impl Read, output: impl Write) -> Result<Audit, Error> {
        let value = serde_json::from_reader(io::BufReader::new(input))
            .map_err(|error| json_error(error, None))?;
        let (masked, audit) = self.mask_value(value)?;
        let mut output = io::BufWriter::new(output);
        serde_json::to_writer(&mut output, &masked).map_err(|error| json_error(error, None))?;
        output.flush()?;
        Ok(audit)
    }

    /// Mask one UTF-8 JSON record per line, skipping blank lines.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed JSON, unsuccessful masking, or I/O failure.
    /// Earlier records may already have been written to the supplied output.
    pub fn mask_ndjson(
        &self,
        mut input: impl BufRead,
        mut output: impl Write,
    ) -> Result<Audit, Error> {
        let mut run = Run::new(self);
        let mut bytes = Vec::new();
        let mut number = 0;
        while input.read_until(b'\n', &mut bytes)? != 0 {
            number += 1;
            if !bytes.iter().all(u8::is_ascii_whitespace) {
                let mut value = serde_json::from_slice(&bytes)
                    .map_err(|error| json_error(error, Some(number)))?;
                run.visit(&mut value, &mut Vec::new(), number)?;
                serde_json::to_writer(&mut output, &value)
                    .map_err(|error| json_error(error, Some(number)))?;
                output.write_all(b"\n")?;
                run.audit.processed_records += 1;
            }
            bytes.clear();
        }
        output.flush()?;
        Ok(run.audit)
    }

    /// Mask header-based UTF-8 CSV. Cells are strings, and selectors are applied
    /// to the corresponding header as a single path segment.
    ///
    /// # Errors
    ///
    /// Returns an error for duplicate headers, inconsistent rows, invalid UTF-8,
    /// a token collision, or I/O failure. Earlier rows may already have been written.
    pub fn mask_csv(&self, input: impl Read, output: impl Write) -> Result<Audit, Error> {
        let mut run = Run::new(self);
        let mut reader = csv::Reader::from_reader(input);
        let headers = reader.headers().map_err(csv_error)?.clone();
        let mut writer = csv::Writer::from_writer(output);
        if headers.is_empty() {
            writer.flush()?;
            return Ok(run.audit);
        }
        if headers.iter().collect::<HashSet<_>>().len() != headers.len() {
            return Err(Error::DuplicateCsvHeader);
        }
        let rules: Vec<_> = headers
            .iter()
            .map(|header| self.policy.find(&[PathPart::Key(header)]))
            .collect();
        writer.write_record(&headers).map_err(csv_error)?;
        let mut row = csv::StringRecord::new();
        let mut masked = csv::StringRecord::new();
        while reader.read_record(&mut row).map_err(csv_error)? {
            let number = run.audit.processed_records + 1;
            masked.clear();
            for (value, selected) in row.iter().zip(&rules) {
                if let Some((index, action)) = selected {
                    let mut value = Value::String(value.to_owned());
                    run.apply(&mut value, *index, action, number)?;
                    masked.push_field(value.as_str().expect("CSV actions preserve strings"));
                } else {
                    masked.push_field(value);
                }
            }
            writer.write_record(&masked).map_err(csv_error)?;
            run.audit.processed_records += 1;
        }
        writer.flush()?;
        Ok(run.audit)
    }
}

fn json_error(error: serde_json::Error, line: Option<usize>) -> Error {
    error
        .io_error_kind()
        .map_or(Error::InvalidJson { line }, Error::Io)
}

fn csv_error(error: csv::Error) -> Error {
    if let csv::ErrorKind::Io(error) = error.kind() {
        Error::Io(error.kind())
    } else {
        Error::InvalidCsv
    }
}

struct Run<'a> {
    masker: &'a Masker,
    tokens: HashMap<(&'a str, Token), [u8; 32]>,
    audit: Audit,
}

impl<'a> Run<'a> {
    fn new(masker: &'a Masker) -> Self {
        Self {
            masker,
            tokens: HashMap::new(),
            audit: Audit {
                schema_version: 1,
                processed_records: 0,
                rules: vec![RuleAudit::default(); masker.policy.len()],
            },
        }
    }

    fn visit<'v>(
        &mut self,
        value: &'v mut Value,
        path: &mut Vec<PathPart<'v>>,
        record: usize,
    ) -> Result<(), Error> {
        if let Some((index, action)) = self.masker.policy.find(path) {
            return self.apply(value, index, action, record);
        }
        match value {
            Value::Object(entries) => {
                for (key, child) in entries {
                    path.push(PathPart::Key(key));
                    self.visit(child, path, record)?;
                    path.pop();
                }
            }
            Value::Array(entries) => {
                for (index, child) in entries.iter_mut().enumerate() {
                    path.push(PathPart::Index(index));
                    self.visit(child, path, record)?;
                    path.pop();
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn apply(
        &mut self,
        value: &mut Value,
        rule: usize,
        action: &'a Action,
        record: usize,
    ) -> Result<(), Error> {
        self.audit.rules[rule].matched += 1;
        if value.is_null() {
            return Ok(());
        }
        let unsupported = Error::UnsupportedValue { rule, record };
        *value = match action {
            Action::Pseudonymize { namespace } => {
                let (token, digest) =
                    Token::derive(&self.masker.key, namespace, value).ok_or(unsupported)?;
                if *self.tokens.entry((namespace, token)).or_insert(digest) != digest {
                    return Err(Error::TokenCollision { rule, record });
                }
                token.into()
            }
            Action::Redact => match value {
                Value::String(_) => Value::String(REDACTED.to_owned()),
                Value::Number(number) if number.is_f64() => {
                    Value::Number(Number::from_f64(0.0).unwrap())
                }
                Value::Number(_) => Value::Number(Number::from(0)),
                Value::Bool(_) => Value::Bool(false),
                _ => return Err(unsupported),
            },
            Action::Keep => return Ok(()),
        };
        self.audit.rules[rule].replaced += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_to_merge_distinct_inputs_on_a_token_collision() {
        let masker = Masker::new(
            Policy::new([Rule::new("", Action::pseudonymize("users"))]).unwrap(),
            [47; 32],
        );
        let mut value = Value::Number(Number::from(1));
        let (token, digest) = Token::derive(&masker.key, "users", &value).unwrap();
        let mut run = Run::new(&masker);
        let mut other = digest;
        other[31] ^= 1;
        run.tokens.insert(("users", token), other);
        assert_eq!(
            run.visit(&mut value, &mut Vec::new(), 1),
            Err(Error::TokenCollision { rule: 0, record: 1 })
        );
    }
}
