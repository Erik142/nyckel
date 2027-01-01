//! Support for the end-to-end suite: real OpenSSH client and servers (the four sshd of
//! `e2e/run.sh`), nyckel with the fake backend.
//!
//! The suite refuses to pass without its environment (`E2eEnv::require`): CI sets the
//! variables, so a missing one is a broken job, not a reason to skip.
#![allow(
    dead_code,
    reason = "each test crate uses a different subset of the shared support"
)]

pub mod log;
mod op_scenario;
mod pick_scenarios;
pub mod prompts;
mod range_scenarios;
mod world;

use std::env;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

pub use world::World;

pub const ENABLE_VAR: &str = "NYCKEL_E2E";

/// What a missing environment looks like to the person reading the failure.
pub const HOW_TO_RUN: &str = "set NYCKEL_E2E=1, start the servers with `e2e/run.sh up` and \
     load their variables with `eval \"$(e2e/run.sh env)\"` (see scripts/e2e-local.sh)";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Server {
    Pw,
    Ki,
    Jump,
    /// Asks for a key, a password and a verification code.
    Code,
}

impl Server {
    pub const ALL: [Server; 4] = [Server::Pw, Server::Ki, Server::Jump, Server::Code];

    pub fn port(self) -> u16 {
        match self {
            Self::Pw => 2201,
            Self::Ki => 2202,
            Self::Jump => 2203,
            Self::Code => 2204,
        }
    }

    /// `sshd-pw`, `sshd-ki`, `sshd-jump`, `sshd-code`: names the log file and the recorded fixtures.
    pub fn name(self) -> &'static str {
        match self {
            Self::Pw => "sshd-pw",
            Self::Ki => "sshd-ki",
            Self::Jump => "sshd-jump",
            Self::Code => "sshd-code",
        }
    }
}

/// The client under test (`NYCKEL_E2E_CLIENT`); the binary itself is found through `PATH`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Client {
    /// The distribution's OpenSSH (every pull request).
    Distro,
    /// OpenSSH 8.4p1 built from source (nightly, before a release).
    OpenSsh84,
}

impl Client {
    fn parse(value: Option<&str>) -> Result<Self, String> {
        match value {
            None | Some("distro") => Ok(Self::Distro),
            Some("openssh-8.4p1") => Ok(Self::OpenSsh84),
            Some(other) => Err(format!(
                "NYCKEL_E2E_CLIENT={other:?} is not one of `distro`, `openssh-8.4p1`"
            )),
        }
    }
}

#[derive(Clone, Debug)]
pub struct E2eEnv {
    pub log_dir: PathBuf,
    pub ssh_config: PathBuf,
    pub client: Client,
    /// The private keys for the server `Code`.
    pub key_dir: PathBuf,
    /// Where SC-85 writes the recorded prompt fixtures; none: they are checked, not written.
    pub record_dir: Option<PathBuf>,
}

impl E2eEnv {
    /// The environment of this process. Panics, naming what is missing, when the suite is run
    /// without it; also panics when a server is down or the client is not the one declared.
    pub fn require() -> Self {
        let env = Self::from_lookup(|name| env::var(name).ok()).unwrap_or_else(|why| {
            panic!("E2E environment is not configured: {why}. To run it, {HOW_TO_RUN}")
        });
        for server in Server::ALL {
            assert_listening(server);
        }
        env.check_client_version();
        env
    }

    /// Reads the variables through `lookup`; the checks that touch the machine are in `require`.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        if lookup(ENABLE_VAR).as_deref() != Some("1") {
            return Err(format!("{ENABLE_VAR}=1 is not set"));
        }
        let path = |name: &str| {
            lookup(name)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .ok_or_else(|| format!("{name} is not set"))
        };
        Ok(Self {
            log_dir: path("E2E_LOG_DIR")?,
            ssh_config: path("E2E_SSH_CONFIG")?,
            client: Client::parse(lookup("NYCKEL_E2E_CLIENT").as_deref())?,
            key_dir: path("E2E_KEY_DIR")?,
            record_dir: path("NYCKEL_E2E_RECORD_DIR").ok(),
        })
    }

    fn check_client_version(&self) {
        let banner = client_banner();
        if self.client == Client::OpenSsh84 {
            assert!(
                banner.starts_with("OpenSSH_8.4p1"),
                "NYCKEL_E2E_CLIENT=openssh-8.4p1 but `ssh -V` says {banner:?}; put the 8.4p1 \
                 build first in PATH"
            );
        }
    }
}

fn assert_listening(server: Server) {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, server.port()));
    TcpStream::connect_timeout(&addr, Duration::from_secs(3)).unwrap_or_else(|e| {
        panic!(
            "{} is not reachable on {addr}: {e}. Start it with `e2e/run.sh up`",
            server.name()
        )
    });
}

/// The first executable `name` on the caller's `PATH`: where the client under test is found.
/// A plain lookup, nothing is started. The harness links the result into each world's own `bin/`
/// instead of putting its directory on a test `PATH`, because that directory may also hold a
/// real `op` (`/opt/homebrew/bin` on the development Mac; NFR-12, NFR-20).
pub fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

/// First line of `ssh -V` (it goes to stderr), for example `OpenSSH_9.6p1 Ubuntu-3ubuntu13`.
/// Started by absolute path with a cleared environment: no `PATH` at all.
pub fn client_banner() -> String {
    let ssh = find_in_path("ssh").unwrap_or_else(|| panic!("no `ssh` on PATH"));
    let mut cmd = Command::new(ssh);
    crate::common::op_guard::clear_env(&mut cmd).arg("-V");
    let output = crate::common::run(&mut cmd);
    let text = String::from_utf8_lossy(&output.stderr).into_owned();
    text.lines().next().unwrap_or_default().to_owned()
}

/// `8.4p1` from `OpenSSH_8.4p1, OpenSSL 1.1.1w`; none when the banner is not OpenSSH's.
pub fn version_of(banner: &str) -> Option<String> {
    let rest = banner.strip_prefix("OpenSSH_")?;
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '.'))
        .unwrap_or(rest.len());
    (end > 0).then(|| rest[..end].to_owned())
}

/// SC-143 row 3 needs the resolver entry of the E2E environment (`e2e/run.sh`, V2-11).
pub fn require_resolvable(name: &str) {
    use std::net::ToSocketAddrs;
    assert!(
        (name, 22)
            .to_socket_addrs()
            .is_ok_and(|mut a| a.next().is_some()),
        "{name} does not resolve: the E2E environment must map it to 127.0.0.1 (resolver entry \
         of e2e/run.sh)"
    );
}
