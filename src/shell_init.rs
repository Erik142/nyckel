//! The shell code of `nyckel --eval` (FR-247, BR-49). The text is fixed by the spec, byte for
//! byte. It names `nyckel` without a path.

use std::ffi::OsStr;

const FISH: &str = r#"function ssh; nyckel --ssh $argv; end
function scp; command scp -S nyckel $argv; end
function sftp; command sftp -S nyckel $argv; end
if not set -q RSYNC_RSH
    set -gx RSYNC_RSH "nyckel --ssh"
end
"#;

/// `if not set -q`: `set -q X; or ...` would leave status 1 behind.
const FISH_GIT: &str = r#"if not set -q GIT_SSH_COMMAND; and not set -q GIT_SSH
    set -gx GIT_SSH_COMMAND "nyckel --ssh"
    set -gx GIT_SSH_VARIANT ssh
end
"#;

/// bash and zsh. `function name` keeps an existing alias from expanding in the definition.
const SH: &str = r#"function ssh { nyckel --ssh "$@"; }
function scp { command scp -S nyckel "$@"; }
function sftp { command sftp -S nyckel "$@"; }
[ -n "${RSYNC_RSH+x}" ] || export RSYNC_RSH='nyckel --ssh'
"#;

const SH_GIT: &str = r#"if [ -z "${GIT_SSH_COMMAND+x}" ] && [ -z "${GIT_SSH+x}" ]; then
    export GIT_SSH_COMMAND='nyckel --ssh'
    export GIT_SSH_VARIANT=ssh
fi
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shell {
    Fish,
    Bash,
    Zsh,
}

impl Shell {
    pub fn parse(word: &OsStr) -> Option<Self> {
        match word.to_str()? {
            "fish" => Some(Self::Fish),
            "bash" => Some(Self::Bash),
            "zsh" => Some(Self::Zsh),
            _ => None,
        }
    }

    /// The setup code; without `git`, no line about git.
    pub fn code(self, git: bool) -> String {
        let (base, git_part) = match self {
            Self::Fish => (FISH, FISH_GIT),
            Self::Bash | Self::Zsh => (SH, SH_GIT),
        };
        let git_part = if git { git_part } else { "" };
        format!("{base}{git_part}")
    }
}
