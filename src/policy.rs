use serde::{Deserialize, Serialize};

use crate::Error;

/// How a selected fixture value is processed.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", from = "ActionConfig")]
pub enum Action {
    /// Replace strings and numbers with consistent, type-preserving tokens.
    Pseudonymize {
        /// Values of the same type in this namespace share their replacement.
        namespace: String,
    },
    /// Replace a scalar with a fixed placeholder of the same type. This
    /// collapses distinctions between values.
    Redact,
    /// Keep the selected value, including descendants of a matched container.
    Keep,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ActionConfig {
    Pseudonymize { namespace: String },
    Redact {},
    Keep {},
}

impl From<ActionConfig> for Action {
    fn from(action: ActionConfig) -> Self {
        match action {
            ActionConfig::Pseudonymize { namespace } => Self::Pseudonymize { namespace },
            ActionConfig::Redact {} => Self::Redact,
            ActionConfig::Keep {} => Self::Keep,
        }
    }
}

impl Action {
    /// Create a keyed pseudonymization action.
    pub fn pseudonymize(namespace: impl Into<String>) -> Self {
        Self::Pseudonymize {
            namespace: namespace.into(),
        }
    }
}

/// A selector and its action. The first matching rule wins.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// JSON Pointer-like selector. A whole `*` segment matches any one segment.
    pub selector: String,
    /// How to process the selected value.
    pub action: Action,
}

impl Rule {
    /// Construct a rule. The selector is validated by [`Policy::new`].
    pub fn new(selector: impl Into<String>, action: Action) -> Self {
        Self {
            selector: selector.into(),
            action,
        }
    }
}

/// Compiled ordered field rules.
///
/// Escape a literal tilde, slash, or asterisk as `~0`, `~1`, or `~2`.
/// An empty selector addresses the root. Array indices are decimal strings.
pub struct Policy(Vec<CompiledRule>);

struct CompiledRule {
    selector: Vec<Segment>,
    action: Action,
}

#[derive(Debug, Eq, PartialEq)]
enum Segment {
    Any,
    Literal { name: String, index: Option<usize> },
}

pub(crate) enum PathPart<'a> {
    Key(&'a str),
    Index(usize),
}

impl Policy {
    /// Compile selectors and actions.
    ///
    /// # Errors
    ///
    /// Rejects malformed selectors and empty pseudonym namespaces.
    pub fn new(rules: impl IntoIterator<Item = Rule>) -> Result<Self, Error> {
        rules.into_iter().enumerate().map(|(rule, value)| {
            let selector = compile(&value.selector).ok_or(Error::InvalidRule { rule })?;
            if matches!(&value.action, Action::Pseudonymize { namespace } if namespace.is_empty()) {
                return Err(Error::InvalidRule { rule });
            }
            Ok(CompiledRule { selector, action: value.action })
        }).collect::<Result<_, _>>().map(Self)
    }

    /// Parse a JSON array of rules and compile it.
    ///
    /// # Errors
    ///
    /// Rejects invalid JSON or rule definitions.
    pub fn from_json(input: &str) -> Result<Self, Error> {
        Self::new(serde_json::from_str::<Vec<Rule>>(input).map_err(|_| Error::InvalidPolicyJson)?)
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn find(&self, path: &[PathPart<'_>]) -> Option<(usize, &Action)> {
        self.0.iter().enumerate().find_map(|(index, rule)| {
            (rule.selector.len() == path.len()
                && rule
                    .selector
                    .iter()
                    .zip(path)
                    .all(|(segment, name)| match (segment, name) {
                        (Segment::Any, _) => true,
                        (Segment::Literal { name, .. }, PathPart::Key(key)) => name == key,
                        (Segment::Literal { index, .. }, PathPart::Index(position)) => {
                            index == &Some(*position)
                        }
                    }))
            .then_some((index, &rule.action))
        })
    }
}

fn compile(selector: &str) -> Option<Vec<Segment>> {
    if selector.is_empty() {
        return Some(Vec::new());
    }
    selector
        .strip_prefix('/')?
        .split('/')
        .map(|part| {
            if part == "*" {
                return Some(Segment::Any);
            }
            let mut literal = String::with_capacity(part.len());
            let mut chars = part.chars();
            while let Some(ch) = chars.next() {
                literal.push(if ch == '~' {
                    match chars.next()? {
                        '0' => '~',
                        '1' => '/',
                        '2' => '*',
                        _ => return None,
                    }
                } else {
                    ch
                });
            }
            let index = literal
                .parse::<usize>()
                .ok()
                .filter(|position| position.to_string() == literal);
            Some(Segment::Literal {
                name: literal,
                index,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointer_escapes_and_wildcards_are_distinct() {
        assert_eq!(
            compile("/~2/*/a~1b~0c/"),
            Some(vec![
                Segment::Literal {
                    name: "*".into(),
                    index: None
                },
                Segment::Any,
                Segment::Literal {
                    name: "a/b~c".into(),
                    index: None
                },
                Segment::Literal {
                    name: String::new(),
                    index: None
                },
            ])
        );
        for selector in ["field", "/x~", "/~x"] {
            assert_eq!(compile(selector), None);
        }
    }
}
