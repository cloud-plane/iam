// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

//! # Per-request target (`OpenStack-Target`)
//!
//! The target a request asks to act on, parsed from the `OpenStack-Target`
//! header (vision §5.1). The header is an RFC 8941 dictionary naming exactly
//! one of a project, a domain or the system:
//!
//! ```text
//! OpenStack-Target: project="8e3f..."
//! OpenStack-Target: domain="d1"
//! OpenStack-Target: system-scope="all"
//! ```
//!
//! The target is a client assertion. It never grants anything: the roles on
//! it are resolved live for the authenticated subject.

use thiserror::Error;

/// The name of the request header.
pub const OPENSTACK_TARGET_HEADER: &str = "OpenStack-Target";

/// The target named by the `OpenStack-Target` header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RequestTarget {
    /// A domain, by id.
    Domain(String),
    /// A project, by id.
    Project(String),
    /// The system (`system-scope="all"`).
    System,
}

/// Failure to parse the `OpenStack-Target` header.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum RequestTargetError {
    /// A member was given twice.
    #[error("duplicate OpenStack-Target member `{0}`")]
    Duplicate(String),

    /// An empty id.
    #[error("OpenStack-Target `{0}` must not be empty")]
    EmptyId(&'static str),

    /// `system-scope` was given a value other than `all`.
    #[error("OpenStack-Target system-scope must be `all`")]
    InvalidSystemScope,

    /// The header is not a well-formed dictionary of strings.
    #[error("malformed OpenStack-Target header: {0}")]
    Malformed(&'static str),

    /// No target, or more than one, was named.
    #[error("OpenStack-Target must name exactly one of project, domain, system-scope")]
    NotExactlyOne,

    /// A member this implementation does not accept.
    #[error("unsupported OpenStack-Target member `{0}`")]
    UnsupportedMember(String),
}

impl RequestTarget {
    /// Parse the value of one `OpenStack-Target` header.
    ///
    /// Fails closed: unknown members (names, `resource`) and repeated members
    /// are errors, not ignored, so a client never believes a target was
    /// honoured that was not.
    ///
    /// # Errors
    /// [`RequestTargetError`] when the value is not a dictionary naming exactly
    /// one supported target.
    pub fn parse(value: &str) -> Result<Self, RequestTargetError> {
        let mut target: Option<Self> = None;
        let mut seen: Vec<String> = Vec::new();
        let mut rest = value.trim_matches(|c| c == ' ' || c == '\t');
        if rest.is_empty() {
            return Err(RequestTargetError::NotExactlyOne);
        }
        loop {
            let (key, after_key) = parse_key(rest)?;
            let after_eq = after_key
                .strip_prefix('=')
                .ok_or(RequestTargetError::Malformed("member without a value"))?;
            let (val, after_val) = parse_string(after_eq)?;
            if seen.iter().any(|k| k == key) {
                return Err(RequestTargetError::Duplicate(key.to_string()));
            }
            seen.push(key.to_string());
            let parsed = match key {
                "domain" => Self::Domain(non_empty("domain", val)?),
                "project" => Self::Project(non_empty("project", val)?),
                "system-scope" => {
                    if val == "all" {
                        Self::System
                    } else {
                        return Err(RequestTargetError::InvalidSystemScope);
                    }
                }
                other => return Err(RequestTargetError::UnsupportedMember(other.to_string())),
            };
            if target.replace(parsed).is_some() {
                return Err(RequestTargetError::NotExactlyOne);
            }
            let after_val = after_val.trim_start_matches([' ', '\t']);
            if after_val.is_empty() {
                break;
            }
            rest = after_val
                .strip_prefix(',')
                .ok_or(RequestTargetError::Malformed(
                    "expected `,` between members",
                ))?
                .trim_start_matches([' ', '\t']);
            if rest.is_empty() {
                return Err(RequestTargetError::Malformed("trailing `,`"));
            }
        }
        target.ok_or(RequestTargetError::NotExactlyOne)
    }
}

fn non_empty(name: &'static str, val: String) -> Result<String, RequestTargetError> {
    if val.is_empty() {
        Err(RequestTargetError::EmptyId(name))
    } else {
        Ok(val)
    }
}

/// An sf-key: `lcalpha / "*"` followed by `lcalpha / DIGIT / "_" / "-" / "." /
/// "*"`.
fn parse_key(input: &str) -> Result<(&str, &str), RequestTargetError> {
    let mut chars = input.char_indices();
    match chars.next() {
        Some((_, c)) if c.is_ascii_lowercase() || c == '*' => {}
        _ => return Err(RequestTargetError::Malformed("invalid member name")),
    }
    let end = chars
        .find(|(_, c)| !(c.is_ascii_lowercase() || c.is_ascii_digit() || "_-.*".contains(*c)))
        .map_or(input.len(), |(i, _)| i);
    Ok(input.split_at(end))
}

/// An sf-string: printable ASCII in double quotes, `\"` and `\\` escaped.
fn parse_string(input: &str) -> Result<(String, &str), RequestTargetError> {
    let body = input
        .strip_prefix('"')
        .ok_or(RequestTargetError::Malformed("value must be a string"))?;
    let mut out = String::new();
    let mut chars = body.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Ok((out, &body[i + 1..])),
            '\\' => match chars.next() {
                Some((_, e @ ('"' | '\\'))) => out.push(e),
                _ => return Err(RequestTargetError::Malformed("invalid escape")),
            },
            c if (' '..='~').contains(&c) => out.push(c),
            _ => return Err(RequestTargetError::Malformed("non-printable character")),
        }
    }
    Err(RequestTargetError::Malformed("unterminated string"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_valid() {
        assert_eq!(
            RequestTarget::parse(r#"project="8e3f""#),
            Ok(RequestTarget::Project("8e3f".into()))
        );
        assert_eq!(
            RequestTarget::parse(r#"  domain="d1"  "#),
            Ok(RequestTarget::Domain("d1".into()))
        );
        assert_eq!(
            RequestTarget::parse(r#"system-scope="all""#),
            Ok(RequestTarget::System)
        );
        assert_eq!(
            RequestTarget::parse(r#"project="a\"b\\c""#),
            Ok(RequestTarget::Project(r#"a"b\c"#.into()))
        );
    }

    #[test]
    fn test_parse_rejects() {
        for (input, expected) in [
            ("", RequestTargetError::NotExactlyOne),
            (
                r#"project="a", domain="b""#,
                RequestTargetError::NotExactlyOne,
            ),
            (
                r#"project="a", project="b""#,
                RequestTargetError::Duplicate("project".into()),
            ),
            (
                r#"system-scope="none""#,
                RequestTargetError::InvalidSystemScope,
            ),
            (r#"project="""#, RequestTargetError::EmptyId("project")),
            (
                r#"project-name="a""#,
                RequestTargetError::UnsupportedMember("project-name".into()),
            ),
            (
                r#"project="a", resource="x:y:z""#,
                RequestTargetError::UnsupportedMember("resource".into()),
            ),
        ] {
            assert_eq!(RequestTarget::parse(input), Err(expected), "{input}");
        }
        for input in [
            r#"Domain="a""#,
            "project=a",
            r#"project="a"#,
            r#"project="a","#,
            r#"project="a" domain="b""#,
            r#"Project="a""#,
            r#"project="a\n""#,
            "project",
            "project=\"\u{e9}\"",
        ] {
            assert!(
                matches!(
                    RequestTarget::parse(input),
                    Err(RequestTargetError::Malformed(_))
                ),
                "{input}"
            );
        }
    }
}
