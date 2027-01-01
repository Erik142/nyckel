//! Content checks of the config file with line numbers (BR-28 d to g). Line numbers come from
//! the byte spans of `toml_edit` (see `docs/decisions/toml-parser.md`). No reason text holds a
//! value or a key name from the file other than the schema keys.

use std::ffi::OsStr;

use toml_edit::{ImDocument, Item, Table};

use super::pattern::{self, PatternProblem};
use super::{
    Entry, MAX_DESCRIPTION_LEN, MAX_ENTRY_TABLES, MAX_MATCH_LEN, MAX_RULES, Rule, Unmatched,
};
use crate::backend::{EntryName, InvalidEntryName, Source};

/// BR-67: the key gave its entry to every host without a rule. It is refused with a way out, and
/// not as an unknown key, because files of nyckel 0.4.0 and older can have it.
const DEFAULT_REMOVED: &str = "'default' was removed: use a last [[host]] rule with \
     match = \"*\", or unmatched = \"pick\"";

/// What a valid file holds.
pub(super) struct Parsed {
    pub rules: Vec<Rule>,
    /// Line of each rule's `[[host]]` header, parallel to `rules` (BR-36).
    pub rule_lines: Vec<usize>,
    pub entries: Vec<Entry>,
    pub unmatched: Unmatched,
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
        rules: Vec::new(),
        rule_lines: Vec::new(),
        entries: Vec::new(),
        unmatched: Unmatched::default(),
    };
    for (name, item) in root {
        let line = key_line(root, name, 1, text);
        match name {
            "default" => return Err(SchemaError::at(line, DEFAULT_REMOVED)),
            "unmatched" => parsed.unmatched = unmatched(item, line)?,
            "host" => (parsed.rules, parsed.rule_lines) = check_hosts(item, line, text)?,
            "entry" => parsed.entries = check_entries(item, line, text)?,
            _ => return Err(SchemaError::at(line, "unknown key")),
        }
    }
    Ok(parsed)
}

/// BR-68.
fn unmatched(item: &Item, line: usize) -> Result<Unmatched, SchemaError> {
    match item.as_str() {
        Some("ssh") => Ok(Unmatched::Ssh),
        Some("pick") => Ok(Unmatched::Pick),
        Some(_) => {
            let reason = "'unmatched' is not \"ssh\" or \"pick\"";
            Err(SchemaError::at(line, reason))
        }
        None => Err(SchemaError::wrong_type(line, "unmatched")),
    }
}

/// Line of the header of `table`; `fallback` if the parser recorded no span.
fn header_line(table: &Table, fallback: usize, text: &str) -> usize {
    table
        .span()
        .map_or(fallback, |span| line_at(text.as_bytes(), span.start))
}

type Hosts = (Vec<Rule>, Vec<usize>);

fn check_hosts(item: &Item, key_line: usize, text: &str) -> Result<Hosts, SchemaError> {
    let tables = item
        .as_array_of_tables()
        .ok_or_else(|| SchemaError::wrong_type(key_line, "host"))?;
    let (mut rules, mut lines) = (Vec::new(), Vec::new());
    for (index, table) in tables.iter().enumerate() {
        let header_line = header_line(table, key_line, text);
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

/// BR-58.
fn check_entries(item: &Item, key_line: usize, text: &str) -> Result<Vec<Entry>, SchemaError> {
    let tables = item
        .as_array_of_tables()
        .ok_or_else(|| SchemaError::wrong_type(key_line, "entry"))?;
    let mut entries: Vec<Entry> = Vec::new();
    for table in tables {
        let header_line = header_line(table, key_line, text);
        if entries.len() >= MAX_ENTRY_TABLES {
            let reason = format!("more than {MAX_ENTRY_TABLES} [[entry]] tables");
            return Err(SchemaError::at(header_line, reason));
        }
        let entry = check_entry(table, header_line, text)?;
        if entries.iter().any(|earlier| earlier.name == entry.name) {
            let line = self::key_line(table, "name", header_line, text);
            let reason = "'name' is the same as in an earlier [[entry]]";
            return Err(SchemaError::at(line, reason));
        }
        entries.push(entry);
    }
    Ok(entries)
}

fn check_entry(table: &Table, header_line: usize, text: &str) -> Result<Entry, SchemaError> {
    let (mut entry, mut description) = (None, None);
    for (name, item) in table {
        let line = key_line(table, name, header_line, text);
        match name {
            "name" => entry = Some(entry_name(item, "name", line)?),
            "description" => description = Some(description_text(item, line)?),
            _ => return Err(SchemaError::at(line, "unknown key")),
        }
    }
    let missing = || SchemaError::at(header_line, "[[entry]] without 'name'");
    Ok(Entry {
        name: entry.ok_or_else(missing)?,
        description,
    })
}

/// Control characters are allowed: the text is made safe where it is shown (FR-278).
fn description_text(item: &Item, line: usize) -> Result<String, SchemaError> {
    let value = item
        .as_str()
        .ok_or_else(|| SchemaError::wrong_type(line, "description"))?;
    match value.len() {
        0 => Err(SchemaError::at(line, "'description' is empty")),
        1..=MAX_DESCRIPTION_LEN => Ok(value.to_owned()),
        _ => {
            let reason = format!("'description' is longer than {MAX_DESCRIPTION_LEN} bytes");
            Err(SchemaError::at(line, reason))
        }
    }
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
