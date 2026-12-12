//! Config file (BR-25, BR-28, BR-29): location, checked read, schema, entry selection.
//!
//! Submodules: `load` (open, file status, size; DN-15), `schema` (UTF-8, TOML, schema with line
//! numbers), `pattern` (BR-30, FR-171) and `binding_data` (BR-31, BR-34, DN-12).
#![allow(
    dead_code,
    reason = "the explain command, the host check and the binding writer use the rest later"
)]

pub mod binding_data;
mod load;
mod pattern;
mod schema;
#[cfg(test)]
mod tests;

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

#[allow(
    unused_imports,
    reason = "the explain command and the debug lines use it later"
)]
pub use pattern::needs_wildcard_warning;

use crate::backend::EntryName;
use crate::destination::Destination;
use crate::display;
use crate::error::{Failure, code};

const MAX_RULES: usize = 1000;
const MAX_MATCH_LEN: usize = 255;

/// One `[[host]]` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pattern: String,
    pub entry: EntryName,
}

impl Rule {
    /// The `match` value as written in the file.
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// BR-30.
    pub fn matches(&self, destination: &Destination) -> bool {
        pattern::matches(
            &self.pattern,
            destination.user.as_bytes(),
            destination.hostname.as_bytes(),
        )
    }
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
    default: Option<EntryName>,
    rules: Vec<Rule>,
    /// Line of each rule's `[[host]]` header, parallel to `rules`.
    rule_lines: Vec<usize>,
}

/// The outcome of BR-29.
#[derive(Debug, PartialEq, Eq)]
pub enum Selection<'a> {
    /// The first rule that matches; `index` is its position in file order.
    Rule { index: usize, rule: &'a Rule },
    /// No rule matches and the file defines `default`.
    Default(&'a EntryName),
}

impl Selection<'_> {
    pub fn entry(&self) -> &EntryName {
        match self {
            Self::Rule { rule, .. } => &rule.entry,
            Self::Default(entry) => entry,
        }
    }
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

/// Reads and checks the file at `location` (BR-28). A missing file or no location is an empty
/// config (BR-28 a); every other problem is exit status 10 (BR-28 g).
pub fn load(location: Option<&Path>) -> Result<Config, Failure> {
    let Some(path) = location else {
        return Ok(Config::empty(Source::NoLocation));
    };
    match load::read_file(path).map_err(|reason| file_failure(path, None, &reason))? {
        Some(bytes) => parse(&bytes, path),
        None => Ok(Config::empty(Source::Missing(path.to_owned()))),
    }
}

/// BR-28 d to f on the content of the file at `path`.
pub fn parse(bytes: &[u8], path: &Path) -> Result<Config, Failure> {
    let parsed = schema::parse_document(bytes)
        .map_err(|error| file_failure(path, error.line, &error.reason))?;
    Ok(Config {
        source: Source::Read(path.to_owned()),
        default: parsed.default,
        rules: parsed.rules,
        rule_lines: parsed.rule_lines,
    })
}

impl Config {
    fn empty(source: Source) -> Self {
        Self {
            source,
            default: None,
            rules: Vec::new(),
            rule_lines: Vec::new(),
        }
    }

    /// BR-29: the first matching rule, else the default entry, else nothing.
    pub fn select(&self, destination: &Destination) -> Option<Selection<'_>> {
        let first_match = self
            .rules
            .iter()
            .enumerate()
            .find(|(_, rule)| rule.matches(destination));
        match (first_match, &self.default) {
            (Some((index, rule)), _) => Some(Selection::Rule { index, rule }),
            (None, Some(entry)) => Some(Selection::Default(entry)),
            (None, None) => None,
        }
    }

    /// BR-34, generic mode: every rule in file order.
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// BR-34, mapping mode: the rules up to and including the matched rule. The default entry
    /// has no binding data (FR-143).
    pub fn rules_through(&self, selection: &Selection<'_>) -> &[Rule] {
        match selection {
            Selection::Rule { index, .. } => &self.rules[..=*index],
            Selection::Default(_) => &[],
        }
    }

    /// BR-35 a 2: what was read, for the `config:` debug line (after its prefix).
    pub fn summary(&self) -> String {
        let shown = |path: &Path| display::display_one_line(path.as_os_str());
        match &self.source {
            Source::NoLocation => "no location".to_owned(),
            Source::Missing(path) => format!("{}: not found", shown(path)),
            Source::Read(path) => {
                let default = self.default.as_ref().map_or_else(
                    || "no default".to_owned(),
                    |entry| format!("default '{entry}'"),
                );
                format!("{}: {} rules, {default}", shown(path), self.rules.len())
            }
        }
    }

    /// BR-36 `rule:` value: `<path>:<line> <pattern>` or `default`.
    pub fn rule_text(&self, selection: &Selection<'_>) -> String {
        match (selection, &self.source) {
            (Selection::Rule { index, rule }, Source::Read(path)) => format!(
                "{}:{} {}",
                display::display_one_line(path.as_os_str()),
                self.rule_lines[*index],
                display::text_one_line(rule.pattern()),
            ),
            _ => "default".to_owned(),
        }
    }

    /// BR-36 item 3: the `warning:` line of the selected rule, if FR-171 requires one.
    pub fn warning_text(&self, selection: &Selection<'_>) -> Option<String> {
        let Selection::Rule { rule, .. } = selection else {
            return None;
        };
        let pattern = rule.pattern();
        pattern::needs_wildcard_warning(pattern).then(|| {
            let host = pattern.rsplit_once('@').map_or(pattern, |(_, host)| host);
            format!(
                "warning: host pattern '{}' has a '*' that is not followed by '.', so it also \
                 matches hostnames in other domains; prefer an exact hostname or a suffix pattern \
                 that starts with '*.', such as '*.corp.example'",
                display::text_one_line(host)
            )
        })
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
