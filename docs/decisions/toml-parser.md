# Decision: TOML parser for the config file (spike S1)

Status: accepted for v0.2.
Spike method: three small throwaway crates against the candidate versions (parse documents with
known defects, print the spans), `cargo tree`, `cargo +1.85.0 check --locked`, `cargo deny check`.
No network access by the product code is involved; the crates were only downloaded to build.

## Decision

Use **`toml_edit` 0.22.27** (MIT OR Apache-2.0), pinned with `=0.22.27`, with
`default-features = false, features = ["parse"]`. Read-only use: `ImDocument::parse` gives an
immutable document in which every key, value and table carries a byte span.

Direct dependencies pulled in: `indexmap`, `toml_datetime 0.6.11`, `winnow 0.7.15` (`indexmap`
brings `equivalent` and `hashbrown`). No `serde`, no writer, no proc macro.

## Why this version

BR-28 e asks for valid TOML 1.0. Every newer line (`toml` 0.9.10 and later, 1.x; `toml_edit`
0.24 and later) is tagged `spec-1.1.0` and accepts TOML 1.1 syntax. `toml_edit` 0.23.10
(`spec-1.0.0`) and `toml` 0.9.9 were tried: both accepted a newline inside an inline table
(`t = { a = 1,\n b = 2 }`), which is TOML 1.1. `toml_edit` 0.22.27 rejects it with the error
offset on line 1. It is the last 0.22 release, MSRV 1.66.

Cost: the pin is frozen. `toml_edit` 0.25 already sits in the tree for `zbus` on Linux
(`proc-macro-crate`), so `cargo deny` warns about duplicate versions of `toml_edit`,
`toml_datetime` and `winnow` (bans are `warn`, not `deny`). Revisit when the config grammar
may move to TOML 1.1: then drop the pin and use the 0.25 line that is already present.

## Criteria

| Criterion | Result |
|---|---|
| MSRV 1.85 | `cargo +1.85.0 check --locked` and `cargo +1.85.0 check --locked --all-targets --features test-backend` pass (rustc 1.85.0). |
| `cargo deny check` (cargo-deny 0.21.0) | `advisories ok, bans ok, licenses ok, sources ok`. Warnings only for duplicate crates (`toml_edit`, `toml_datetime`, `winnow`, plus `syn` which is not ours). |
| No network crate (NFR-10) | `cargo tree -p toml_edit@0.22.27 -e normal --target all`: `indexmap` (`equivalent`, `hashbrown`), `toml_datetime`, `winnow`. The whole `cargo tree -e normal --target all` of the project contains no package named like `socket`, `mio`, `tokio`, `hyper`, `reqwest`, `rustls`, `openssl` or `curl`. |
| TOML 1.0 validation | Strict: a newline in an inline table, a `\e` escape and a seconds-less datetime are errors (spike run; the inline-table case is kept as `toml_1_1_syntax_is_not_valid_toml` in `src/config/tests.rs`). |
| Line for "not valid TOML" | `TomlError::span()` is the byte range of the error; line = 1 + count of LF before `span.start`. |
| Line for "unknown key", "wrong type", bad values | `Table::get_key_value(name)` returns the `Key`; `Key::span()` is the byte range of the key text. |
| Line for the `[[host]]` header | `ArrayOfTables::iter()` yields `Table`s; `Table::span()` starts at the `[[` of the header (checked: `[[host]]` at bytes 0..8, 27..35, ...). Used for `[[host]] without 'match'` and for the 1001st rule. |
| Line for invalid UTF-8 | Not the parser's job: `str::from_utf8` reports `valid_up_to()`, which is turned into a line the same way. |
| Document order | `Table` iteration follows key order in the file, so "the first error decides" matches the file order within one table. |

All of BR-28 g's line rows are covered by unit tests in `src/config/tests.rs`.

## Alternatives rejected

- `toml` 1.2.3 / 0.9.12 (serde based, `DeTable` with spans): MSRV fine, spans fine, but TOML 1.1
  and it needs the serde-free `parse` feature plus a second walk anyway.
- `toml_edit` 0.25.21 / 0.23.10 / 0.24.x: spans identical, TOML 1.1 (see above).
- `basic-toml`: TOML 0.5 only, no spans.
- A hand-written parser: against the standard (parsing is a common utility).
- Recovering lines from byte offsets after `toml::from_str`: not needed, `toml_edit` gives them
  directly (this was the fallback of risk V2-R1).

## Known limit

`host = [{ match = "a", entry = "b" }]` (an inline array of tables) is `'host' has the wrong
type`; BR-28 f says "an array of tables" and the config task decides whether to accept it.
