//! Content checks of the config file with line numbers (BR-28 d to g). Line numbers come from
//! the byte spans of `toml_edit` (see `docs/decisions/toml-parser.md`). No reason text holds a
//! value or a key name from the file other than the four schema keys.

use std::ffi::OsStr;

use toml_edit::{ImDocument, Item, Table};

use super::pattern::{self, PatternProblem};
use super::{MAX_MATCH_LEN, MAX_RULES, Rule};
use crate::backend::{EntryName, InvalidEntryName, Source};

/// What a valid file holds.
pub(super) struct Parsed {
    pub default: Option<EntryName>,
    pub rules: Vec<Rule>,
    /// Line of each rule's `[[host]]` header, parallel to `rules` (BR-36).
    pub rule_lines: Vec<usize>,
}

/// A failed check: the reason of BR-28 g and, where there is one, its line.
#[derive(Debug)]
pub(super) struct SchemaError {
    pub line: Option<usize>,
    pub reason: String,
}

impl SchemaError {
    fn at(line: usize, reason: impl Into<String>) -> Self {
        Self {
            line: Some(line),
            reason: reason.into(),
        }
    }

    fn wrong_type(line: usize, key: &str) -> Self {
        Self::at(line, format!("'{key}' has the wrong type"))
    }
}

/// BR-28 d to f on the content of the file.
pub(super) fn parse_document(bytes: &[u8]) -> Result<Parsed, SchemaError> {
    let text = std::str::from_utf8(bytes).map_err(|e| SchemaError {
        line: Some(line_at(bytes, e.valid_up_to())),
        reason: "not valid UTF-8".to_owned(),
    })?;
    let document = ImDocument::parse(text).map_err(|e| SchemaError {
        line: e.span().map(|span| line_at(bytes, span.start)),
        reason: "not valid TOML".to_owned(),
    })?;
    check_schema(document.as_table(), text)
}

/// 1-based line of the byte at `offset`.
fn line_at(bytes: &[u8], offset: usize) -> usize {
    let end = offset.min(bytes.len());
    1 + bytes[..end].iter().filter(|b| **b == b'\n').count()
}

/// Line of the key `name` in `table`; `fallback` if the parser recorded no span.
fn key_line(table: &Table, name: &str, fallback: usize, text: &str) -> usize {
    table
        .get_key_value(name)
        .and_then(|(key, _)| key.span())
        .map_or(fallback, |span| line_at(text.as_bytes(), span.start))
}

fn check_schema(root: &Table, text: &str) -> Result<Parsed, SchemaError> {
    let mut parsed = Parsed {
        default: None,
        rules: Vec::new(),
        rule_lines: Vec::new(),
    };
    for (name, item) in root {
        let line = key_line(root, name, 1, text);
        match name {
            "default" => parsed.default = Some(entry_name(item, "default", line)?),
            "host" => (parsed.rules, parsed.rule_lines) = check_hosts(item, line, text)?,
            _ => return Err(SchemaError::at(line, "unknown key")),
        }
    }
    Ok(parsed)
}

type Hosts = (Vec<Rule>, Vec<usize>);

fn check_hosts(item: &Item, key_line: usize, text: &str) -> Result<Hosts, SchemaError> {
    let tables = item
        .as_array_of_tables()
        .ok_or_else(|| SchemaError::wrong_type(key_line, "host"))?;
    let (mut rules, mut lines) = (Vec::new(), Vec::new());
    for (index, table) in tables.iter().enumerate() {
        let header_line = table
            .span()
            .map_or(key_line, |span| line_at(text.as_bytes(), span.start));
        if index >= MAX_RULES {
            return Err(SchemaError::at(
                header_line,
                format!("more than {MAX_RULES} [[host]] rules"),
            ));
        }
        rules.push(check_rule(table, header_line, text)?);
        lines.push(header_line);
    }
    Ok((rules, lines))
}

fn check_rule(table: &Table, header_line: usize, text: &str) -> Result<Rule, SchemaError> {
    let mut pattern = None;
    let mut entry = None;
    for (name, item) in table {
        let line = key_line(table, name, header_line, text);
        match name {
            "match" => pattern = Some(match_pattern(item, line)?),
            "entry" => entry = Some(entry_name(item, "entry", line)?),
            _ => return Err(SchemaError::at(line, "unknown key")),
        }
    }
    let missing = |key: &str| SchemaError::at(header_line, format!("[[host]] without '{key}'"));
    Ok(Rule {
        pattern: pattern.ok_or_else(|| missing("match"))?,
        entry: entry.ok_or_else(|| missing("entry"))?,
    })
}

fn match_pattern(item: &Item, line: usize) -> Result<String, SchemaError> {
    let value = item
        .as_str()
        .ok_or_else(|| SchemaError::wrong_type(line, "match"))?;
    pattern::validate(value).map_err(|problem| {
        SchemaError::at(
            line,
            match problem {
                PatternProblem::Empty => "'match' is empty".to_owned(),
                PatternProblem::TooLong => format!("'match' is longer than {MAX_MATCH_LEN} bytes"),
                PatternProblem::ControlCharacter => {
                    "'match' contains a control character".to_owned()
                }
                PatternProblem::NotAnAddressRange => {
                    "'match' is not a valid address range".to_owned()
                }
                PatternProblem::InvalidPrefixLength => {
                    "'match' has an invalid prefix length".to_owned()
                }
                PatternProblem::HostBitsSet => {
                    "'match' has host bits set beyond the prefix length".to_owned()
                }
            },
        )
    })?;
    Ok(value.to_owned())
}

fn entry_name(item: &Item, key: &str, line: usize) -> Result<EntryName, SchemaError> {
    let value = item
        .as_str()
        .ok_or_else(|| SchemaError::wrong_type(line, key))?;
    EntryName::parse(OsStr::new(value)).map_err(|InvalidEntryName(source)| {
        let kind = match source {
            Source::Native => "entry name",
            Source::OnePassword => "1Password reference",
        };
        SchemaError::at(line, format!("'{key}' is not a valid {kind}"))
    })
}
