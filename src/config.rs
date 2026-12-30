//! Config file (BR-25, BR-28, BR-29, BR-52): location, checked read, schema, entry selection.
//!
//! Submodules: `load` (open, file status, size; DN-15), `schema` (UTF-8, TOML, schema with line
//! numbers), `pattern` (BR-30, FR-171) and `binding_data` (BR-31, BR-34, DN-12).

pub mod binding_data;
mod cidr;
mod load;
mod pattern;
#[cfg(test)]
mod reference_tests;
mod schema;
#[cfg(test)]
mod tests;

use std::ffi::OsStr;
use std::io::{self, ErrorKind};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::backend::{self, EntryName};
use crate::destination::Destination;
use crate::display;
use crate::error::{Failure, code};

const DIR: &str = "nyckel";
/// The directory of the config file under the old name of the project (BR-52).
const OLD_DIR: &str = "ssh-pass";
const FILE: &str = "config.toml";
const MAX_RULES: usize = 1000;
const MAX_MATCH_LEN: usize = 255;
const MAX_ENTRY_TABLES: usize = 1000;
const MAX_DESCRIPTION_LEN: usize = 255;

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

/// One `[[entry]]` table (BR-58): what the picker of `fill` shows. It binds nothing (FR-275).
#[derive(Debug, PartialEq, Eq)]
struct Entry {
    name: EntryName,
    /// As written in the file, control characters included.
    description: Option<String>,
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
    entries: Vec<Entry>,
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

/// BR-25: `$XDG_CONFIG_HOME/nyckel/config.toml` if that variable is an absolute path, else
/// `$HOME/.config/nyckel/config.toml` if `HOME` is an absolute path, else no location.
pub fn location(xdg_config_home: Option<&OsStr>, home: Option<&OsStr>) -> Option<PathBuf> {
    let absolute = |value: &&OsStr| value.as_bytes().starts_with(b"/");
    let base = match xdg_config_home.filter(absolute) {
        Some(xdg) => PathBuf::from(xdg),
        None => Path::new(home.filter(absolute)?).join(".config"),
    };
    Some(base.join(DIR).join(FILE))
}

/// The location for this process's environment, after the fallback of BR-52.
pub fn location_from_env() -> Option<PathBuf> {
    location(
        std::env::var_os("XDG_CONFIG_HOME").as_deref(),
        std::env::var_os("HOME").as_deref(),
    )
    .map(or_old_location)
}

/// BR-52: the old config file if it exists and nothing at all is at `new`, else `new`.
fn or_old_location(new: PathBuf) -> PathBuf {
    // A link to a missing target, at `new` or at its directory, must not select the old rules.
    let is_missing =
        is_not_found(new.symlink_metadata()) && !new.parent().is_some_and(is_dangling_link);
    if is_missing {
        existing_old_location(&new).unwrap_or(new)
    } else {
        new
    }
}

fn is_dangling_link(path: &Path) -> bool {
    path.is_symlink() && is_not_found(path.metadata())
}

/// The old config file in the same base directory as `new`, unless it is missing (BR-28 a). A
/// file whose status cannot be read counts as existing, so that reading it reports the problem.
fn existing_old_location(new: &Path) -> Option<PathBuf> {
    let dir = new.parent().filter(|dir| dir.ends_with(DIR))?;
    let old = dir.with_file_name(OLD_DIR).join(FILE);
    (!is_not_found(old.metadata())).then_some(old)
}

fn is_not_found<T>(result: io::Result<T>) -> bool {
    result.is_err_and(|e| e.kind() == ErrorKind::NotFound)
}

/// Reads and checks the file at `location` (BR-28). A missing file or no location is an empty
/// config (BR-28 a), except when an old config file exists (BR-52): the path or its directory then
/// is a link to a missing target. Every other problem is exit status 10 (BR-28 g).
pub fn load(location: Option<&Path>) -> Result<Config, Failure> {
    let Some(path) = location else {
        return Ok(Config::empty(Source::NoLocation));
    };
    match load::read_file(path).map_err(|reason| file_failure(path, None, &reason))? {
        Some(bytes) => parse(&bytes, path),
        None if existing_old_location(path).is_some() => {
            let not_found = io::Error::from_raw_os_error(libc::ENOENT);
            Err(file_failure(path, None, &load::cannot_read(&not_found)))
        }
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
        entries: parsed.entries,
    })
}

impl Config {
    fn empty(source: Source) -> Self {
        Self {
            source,
            default: None,
            rules: Vec::new(),
            rule_lines: Vec::new(),
            entries: Vec::new(),
        }
    }

    /// The description that an `[[entry]]` table gives `entry`; not safe to show as it is.
    pub fn description(&self, entry: &EntryName) -> Option<&str> {
        let table = self.entries.iter().find(|table| table.name == *entry)?;
        table.description.as_deref()
    }

    /// Every 1Password reference in the file, in ascending byte order and each once (BR-59).
    pub fn references(&self) -> Vec<&EntryName> {
        let of_rules = self.rules.iter().map(|rule| &rule.entry);
        let of_tables = self.entries.iter().map(|table| &table.name);
        let all = of_rules.chain(&self.default).chain(of_tables);
        let mut references: Vec<&EntryName> = all
            .filter(|entry| entry.source() == backend::Source::OnePassword)
            .collect();
        references.sort_unstable_by_key(|entry| entry.as_str());
        references.dedup();
        references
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

    /// FR-194: the file yields no rules and no default entry, so no destination can select an
    /// entry.
    pub fn selects_nothing(&self) -> bool {
        self.rules.is_empty() && self.default.is_none()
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
}

/// BR-28 g: `<path>:<line>: <reason>` or `<path>: <reason>`. The reason never holds file content.
fn file_failure(path: &Path, line: Option<usize>, reason: &str) -> Failure {
    let shown = display::display_one_line(path.as_os_str());
    let message = match line {
        Some(line) => format!("{shown}:{line}: {reason}"),
        None => format!("{shown}: {reason}"),
    };
    Failure::new(code::CONFIG_ERROR, message)
}
