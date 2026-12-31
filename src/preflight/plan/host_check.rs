//! Whether the host check runs at each password prompt (BR-36 item 6).

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostCheck {
    /// A rule matched: BR-32 decides each release.
    EachPrompt,
    /// Plain wrapper mode with `--pass`: the requester is the wrapper itself.
    PassOption,
}

impl fmt::Display for HostCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EachPrompt => "each password prompt",
            Self::PassOption => "none (--pass)",
        })
    }
}
