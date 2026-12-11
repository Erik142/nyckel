//! Config file (BR-25, BR-28, BR-29): location, read, parse, schema with line numbers, and the
//! first exact match.
//!
//! Thin version of the walking skeleton. Still to come in the config task: the file-status and
//! size checks (BR-28 b, c), UTF-8 and size reasons per table, patterns (BR-30), the default entry
//! and binding data. Line numbers come from the byte spans of `toml_edit` (see
//! `docs/decisions/toml-parser.md`).

mod binding_data;
mod load;
mod pattern;
mod schema;
#[cfg(test)]
mod tests;

use std::ffi::OsStr;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use toml_edit::{ImDocument, Item, Table};

use crate::backend::EntryName;
use crate::destination::Destination;
use crate::error::{Failure, code};

const MAX_RULES: usize = 1000;
const MAX_MATCH_LEN: usize = 255;

/// One `[[host]]` table.
#[derive(Debug, PartialEq, Eq)]
pub struct Rule {
    pattern: String,
    pub entry: EntryName,
}

/// What is known about the file after loading it.
#[derive(Debug, PartialEq, Eq)]
enum Source {
    NoLocation,
    Missing(PathBuf),
    Read(PathBuf),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Config {
    source: Source,
    rules: Vec<Rule>,
}

/// BR-25: `$XDG_CONFIG_HOME/ssh-pass/config.toml` if that variable is an absolute path, else
/// `$HOME/.config/ssh-pass/config.toml` if `HOME` is an absolute path, else no location.
pub fn location(xdg_config_home: Option<&OsStr>, home: Option<&OsStr>) -> Option<PathBuf> {
    let absolute = |value: &&OsStr| value.as_bytes().starts_with(b"/");
    let base = match xdg_config_home.filter(absolute) {
        Some(xdg) => PathBuf::from(xdg),
        None => Path::new(home.filter(absolute)?).join(".config"),
    };
    Some(base.join("ssh-pass").join("config.toml"))
}

/// The location for this process's environment.
pub fn location_from_env() -> Option<PathBuf> {
    location(
        std::env::var_os("XDG_CONFIG_HOME").as_deref(),
        std::env::var_os("HOME").as_deref(),
    )
}

/// Reads and checks the file at `location`. A missing file or no location is an empty config
/// (BR-28 a); every other problem is exit status 10 (BR-28 g).
pub fn load(location: Option<&Path>) -> Result<Config, Failure> {
    let Some(path) = location else {
        return Ok(Config::empty(Source::NoLocation));
    };
    match std::fs::read(path) {
        Ok(bytes) => parse(&bytes, path),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            Ok(Config::empty(Source::Missing(path.to_owned())))
        }
        Err(e) => Err(file_failure(path, None, &format!("cannot read: {e}"))),
    }
}

/// BR-28 d to f on the content of the file at `path`.
pub fn parse(bytes: &[u8], path: &Path) -> Result<Config, Failure> {
    let fail = |line: Option<usize>, reason: &str| file_failure(path, line, reason);
    let text = std::str::from_utf8(bytes)
        .map_err(|e| fail(Some(line_at(bytes, e.valid_up_to())), "not valid UTF-8"))?;
    let document = ImDocument::parse(text)
        .map_err(|e| fail(e.span().map(|s| line_at(bytes, s.start)), "not valid TOML"))?;
    let rules = check_schema(document.as_table(), text)
        .map_err(|SchemaError { line, reason }| fail(Some(line), &reason))?;
    Ok(Config {
        source: Source::Read(path.to_owned()),
        rules,
    })
}

impl Config {
    fn empty(source: Source) -> Self {
        Self {
            source,
            rules: Vec::new(),
        }
    }

    /// The first rule whose pattern is exactly `<user>@<hostname>` (thin: BR-29 step 1 without
    /// wildcards, no default entry).
    pub fn select(&self, destination: &Destination) -> Option<&Rule> {
        let wanted = destination.to_string();
        self.rules.iter().find(|rule| rule.pattern == wanted)
    }

    /// E-52: no entry for the destination. Exit 9.
    pub fn no_entry(&self, destination: &Destination) -> Failure {
        let tail = match &self.source {
            Source::NoLocation => ": no config file location".to_owned(),
            Source::Missing(path) => format!(" in {} (file not found)", path.display()),
            Source::Read(path) => format!(" in {}", path.display()),
        };
        Failure::new(
            code::NO_ENTRY_FOR_DESTINATION,
            format!("no entry for {destination}{tail}"),
        )
    }
}

/// BR-28 g: `<path>:<line>: <reason>` or `<path>: <reason>`. The reason never holds file content.
fn file_failure(path: &Path, line: Option<usize>, reason: &str) -> Failure {
    let message = match line {
        Some(line) => format!("{}:{line}: {reason}", path.display()),
        None => format!("{}: {reason}", path.display()),
    };
    Failure::new(code::CONFIG_ERROR, message)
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

#[derive(Debug)]
struct SchemaError {
    line: usize,
    reason: String,
}

/// BR-28 f. `text` only serves to turn spans into line numbers.
fn check_schema(root: &Table, text: &str) -> Result<Vec<Rule>, SchemaError> {
    let mut rules = Vec::new();
    for (name, item) in root {
        let line = key_line(root, name, 1, text);
        match name {
            "default" => {
                entry_name(item, "default", line)?;
            }
            "host" => rules = check_hosts(item, line, text)?,
            _ => return Err(SchemaError::new(line, "unknown key")),
        }
    }
    Ok(rules)
}

fn check_hosts(item: &Item, key_line: usize, text: &str) -> Result<Vec<Rule>, SchemaError> {
    let tables = item
        .as_array_of_tables()
        .ok_or_else(|| SchemaError::wrong_type(key_line, "host"))?;
    let mut rules = Vec::new();
    for (index, table) in tables.iter().enumerate() {
        let header_line = table
            .span()
            .map_or(key_line, |span| line_at(text.as_bytes(), span.start));
        if index >= MAX_RULES {
            return Err(SchemaError::new(
                header_line,
                "more than 1000 [[host]] rules",
            ));
        }
        rules.push(check_rule(table, header_line, text)?);
    }
    Ok(rules)
}

fn check_rule(table: &Table, header_line: usize, text: &str) -> Result<Rule, SchemaError> {
    let mut pattern = None;
    let mut entry = None;
    for (name, item) in table {
        let line = key_line(table, name, header_line, text);
        match name {
            "match" => pattern = Some(match_pattern(item, line)?),
            "entry" => entry = Some(entry_name(item, "entry", line)?),
            _ => return Err(SchemaError::new(line, "unknown key")),
        }
    }
    let missing = |key: &str| SchemaError::new(header_line, format!("[[host]] without '{key}'"));
    Ok(Rule {
        pattern: pattern.ok_or_else(|| missing("match"))?,
        entry: entry.ok_or_else(|| missing("entry"))?,
    })
}

fn match_pattern(item: &Item, line: usize) -> Result<String, SchemaError> {
    let value = item
        .as_str()
        .ok_or_else(|| SchemaError::wrong_type(line, "match"))?;
    let problem = if value.is_empty() {
        "'match' is empty"
    } else if value.len() > MAX_MATCH_LEN {
        "'match' is longer than 255 bytes"
    } else if value.chars().any(|c| c < ' ' || c == '\u{7f}') {
        "'match' contains a control character"
    } else {
        return Ok(value.to_owned());
    };
    Err(SchemaError::new(line, problem))
}

fn entry_name(item: &Item, key: &str, line: usize) -> Result<EntryName, SchemaError> {
    let value = item
        .as_str()
        .ok_or_else(|| SchemaError::wrong_type(line, key))?;
    EntryName::parse(OsStr::new(value))
        .map_err(|_| SchemaError::new(line, format!("'{key}' is not a valid entry name")))
}

impl SchemaError {
    fn new(line: usize, reason: impl Into<String>) -> Self {
        Self {
            line,
            reason: reason.into(),
        }
    }

    fn wrong_type(line: usize, key: &str) -> Self {
        Self::new(line, format!("'{key}' has the wrong type"))
    }
}
