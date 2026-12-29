# Contributing

Bug reports and pull requests are welcome. For a larger change, open an
[issue](https://github.com/Erik142/ssh-pass/issues) first, so that we agree on the behaviour before you write
the code.

## Pull requests

1. Make a branch from `main`.
2. Change the code, the tests and the documentation together.
3. Run the checks of [Building and testing](building.md#test).
4. Open a pull request to `main`. The check `gate` must pass. It covers formatting, clippy, the tests on macOS and
   Linux, the native password stores, logins to real servers, the oldest supported Rust and the dependencies.

Rules for the code:

- A password never goes into an argument, the environment, a file, a log or an error message.
- When a check cannot be completed, ssh-pass refuses. It does not fall back to a weaker way.
- No test may reach a real keychain, the real `op` or the network. Use the sandbox in `tests/common`.
- A new dependency needs a reason, and crates that open network connections are refused.
- In tests and documentation use reserved names, such as `example.net`, and made-up entry names.

## Commit messages

Write [Conventional Commits](https://www.conventionalcommits.org), because the version of the next release comes
from them:

| Commits since the last release | Next version |
|---|---|
| `!` after the type, or a `BREAKING CHANGE:` footer | major |
| `feat:` | minor |
| anything else, such as `fix:`, `docs:` or `ci:` | patch |

## Specification

The behaviour is specified in [REQS.md](https://github.com/Erik142/ssh-pass/blob/main/REQS.md) and
[reqs/](https://github.com/Erik142/ssh-pass/tree/main/reqs). IDs in the code and in the tests, such as `BR-30` or
`SC-141`, point there. The reasons for some choices are in
[docs/decisions/](https://github.com/Erik142/ssh-pass/tree/main/docs/decisions).

The sections "Mapping mode" and "Generic mode" of [Usage](usage.md) are the exact text of BR-37. Change the
specification, `tests/readme_binding.rs` and the page together; the test compares them.

## Releases

The workflow `build.yml` runs the checks and builds the binaries.

- On a pull request and on a push to `main` it keeps the binaries as artifacts of the run.
- Started by hand on `main` it also runs the tests with OpenSSH 8.4, then creates the tag `vX.Y.Z` and the GitHub
  release with the binaries and `SHA256SUMS`.

The workflow `docs.yml` builds this site. It publishes the site on a push to `main`.

## Licence

ssh-pass is licensed under either of the
[Apache License 2.0](https://github.com/Erik142/ssh-pass/blob/main/LICENSE-APACHE) or the
[MIT license](https://github.com/Erik142/ssh-pass/blob/main/LICENSE-MIT), at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work by you,
as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
