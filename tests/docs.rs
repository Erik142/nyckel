//! The user documentation: the example configuration and every TOML block pass the real config
//! parser, and no page has a link to a file or heading that does not exist.
#![cfg(feature = "test-backend")]

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::{Sandbox, stderr_of, stdout_of};

const REPOSITORY: &str = "https://github.com/Erik142/nyckel/";
/// Files in `docs/` that are not pages of the site.
const NOT_PAGES: [&str; 2] = ["SUMMARY.md", "security-inspection.md"];

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .replace("\r\n", "\n")
}

fn example() -> String {
    read(&root().join("docs/config.example.toml"))
}

fn pages() -> Vec<PathBuf> {
    let files = fs::read_dir(root().join("docs")).unwrap();
    let mut pages: Vec<PathBuf> = files
        .map(|file| file.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "md"))
        .filter(|path| !NOT_PAGES.iter().any(|name| path.ends_with(name)))
        .collect();
    pages.sort();
    pages
}

/// `README.md` and the pages.
fn documents() -> Vec<PathBuf> {
    [vec![root().join("README.md")], pages()].concat()
}

/// The `rule:` pattern (or `none (pass-through)`) and the entry that `explain` reports.
fn explained(config: &str, destination: &str) -> (String, String) {
    let sandbox = Sandbox::new();
    sandbox.write_config(config);
    let store_file = sandbox.fake_store();
    let mut store = store_file.configure();
    for entry in ["network/core-switch", "network/switches", "lab/boards"] {
        store = store.entry(entry, "x");
    }
    store.entry("lab/shared", "x").save();

    let output = sandbox.run(&mut sandbox.nyckel(&["explain", destination]));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    let report = stdout_of(&output);
    let value = |key: &str| {
        let line = report.lines().find_map(|line| line.strip_prefix(key));
        line.unwrap_or_else(|| panic!("no '{key}' in {report}"))
            .to_owned()
    };
    let rule = value("rule: ");
    let place = format!("{}:", sandbox.config_path().display());
    let pattern = rule
        .strip_prefix(&place)
        .and_then(|rest| rest.split_once(' '))
        .map_or(rule.clone(), |(_, pattern)| pattern.to_owned());
    (pattern, value("entry: "))
}

fn assert_explained(config: &str, rows: &[(&str, &str, &str)]) {
    for (destination, pattern, entry) in rows {
        let expected = ((*pattern).to_owned(), (*entry).to_owned());
        assert_eq!(explained(config, destination), expected, "{destination}");
    }
}

#[test]
fn the_example_config_selects_the_entries_that_its_comments_describe() {
    let rows = [
        (
            "admin@core.switch.example.net",
            "admin@core.switch.example.net",
            "network/core-switch",
        ),
        (
            "admin@sw7.switch.example.net",
            "admin@*.switch.example.net",
            "network/switches",
        ),
        ("root@10.0.5.7", "root@10.0.5.0/24", "lab/boards"),
        ("root@2001:db8:5::7", "root@2001:db8:5::/64", "lab/boards"),
        (
            "backup@nas.example.net",
            "backup@nas.example.net",
            "op://Infra/nas/password",
        ),
        ("admin@10.0.5.7", "none (pass-through)", "none"),
    ];

    assert_explained(&example(), &rows);
}

// SC-364, FR-314
#[test]
fn the_commented_unmatched_line_of_the_example_turns_the_picker_on() {
    let (commented, active) = ("# unmatched = \"pick\"\n", "unmatched = \"pick\"\n");
    let example = example();
    assert_eq!(example.matches(commented).count(), 1, "{commented}");
    let sandbox = Sandbox::new();
    sandbox.write_config(&example.replacen(commented, active, 1));
    let store_file = sandbox.fake_store();
    let store = store_file.configure().entry("network/core-switch", "x");
    store.save();

    // A destination with a rule, so that nothing looks for a terminal.
    let args = ["-v", "explain", "admin@core.switch.example.net"];
    let output = sandbox.run(&mut sandbox.nyckel(&args));

    let stderr = stderr_of(&output);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains(" rules, unmatched: pick\n"), "{stderr}");
}

/// The contents of the fenced `toml` blocks of a page.
fn toml_blocks(text: &str) -> Vec<&str> {
    text.split("```toml\n")
        .skip(1)
        .map(|rest| rest.split_once("```").expect("closed block").0)
        .collect()
}

#[test]
fn every_toml_block_of_the_documentation_is_a_valid_config() {
    let mut checked = 0;
    for document in documents() {
        for block in toml_blocks(&read(&document)) {
            let sandbox = Sandbox::new();
            sandbox.write_config(block);

            // An invalid file is exit 10. Only a catch-all rule matches this destination, and its
            // entry is missing from the store (exit 3).
            let output = sandbox.run(&mut sandbox.nyckel(&["explain", "u@unknown.invalid"]));

            let shown = format!("{}: {block}{}", document.display(), stderr_of(&output));
            assert!(matches!(output.status.code(), Some(0 | 3)), "{shown}");
            checked += 1;
        }
    }
    assert!(checked >= 5, "only {checked} blocks found");
}

/// Heading anchors as GitHub and mdBook make them.
fn anchors(text: &str) -> Vec<String> {
    let mut in_code = false;
    let headings = text.lines().filter(|line| {
        in_code ^= line.starts_with("```");
        !in_code && line.starts_with('#')
    });
    let kept = |c: &char| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_');
    headings
        .map(|line| line.trim_start_matches('#').trim().to_lowercase())
        .map(|title| title.chars().filter(kept).collect::<String>())
        .map(|title| title.replace(' ', "-"))
        .collect()
}

/// The targets of Markdown links and of `src="..."`.
fn links(text: &str) -> Vec<&str> {
    let markdown = text
        .split("](")
        .skip(1)
        .filter_map(|rest| rest.split_once(')'));
    let html = text
        .split("src=\"")
        .skip(1)
        .filter_map(|rest| rest.split_once('"'));
    markdown.chain(html).map(|(target, _)| target).collect()
}

/// The file in this repository that `target` names, and its anchor; `None` for other sites and
/// for GitHub pages that are not files.
fn local_target<'a>(document: &Path, target: &'a str) -> Option<(PathBuf, &'a str)> {
    let (path, anchor) = target.split_once('#').unwrap_or((target, ""));
    if let Some(rest) = path.strip_prefix(REPOSITORY) {
        let file = ["blob/main/", "tree/main/"]
            .iter()
            .find_map(|prefix| rest.strip_prefix(prefix))?;
        return Some((root().join(file), anchor));
    }
    if path.contains("://") {
        return None;
    }
    let file = match path {
        "" => document.to_owned(),
        _ => document.parent().unwrap().join(path),
    };
    Some((file, anchor))
}

/// Checks the local links of `document` and returns how many there are.
fn check_links(document: &Path) -> usize {
    let text = read(document);
    let targets = links(&text).into_iter();
    let local = targets.filter_map(|target| local_target(document, target));
    local
        .inspect(|(file, anchor)| {
            let place = format!("{}: {}#{anchor}", document.display(), file.display());
            assert!(file.exists(), "{place}: no such file");
            assert!(
                anchor.is_empty() || anchors(&read(file)).iter().any(|a| a == anchor),
                "{place}: no such heading"
            );
        })
        .count()
}

#[test]
fn links_of_the_documentation_name_existing_files_and_headings() {
    let checked: usize = documents().iter().map(|d| check_links(d)).sum();

    assert!(checked >= 50, "only {checked} links found");
}

#[test]
fn every_page_is_in_the_table_of_contents() {
    let summary = read(&root().join("docs/SUMMARY.md"));
    let listed = links(&summary);

    for page in pages() {
        let name = page.file_name().unwrap().to_str().unwrap();
        assert!(listed.contains(&name), "{name} is not in SUMMARY.md");
    }
    for name in listed {
        assert!(root().join("docs").join(name).exists(), "{name} is missing");
    }
}
