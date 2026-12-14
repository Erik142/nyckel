//! How long a killed `op` child may take to end before it is left unreaped (BR-46 e). Shared by
//! the signal handler (`op_child`, which polls with `nanosleep`) and by the kill on the normal
//! path (`backend::onepassword::child`), so that the two cannot drift apart.

use std::time::Duration;

pub const REAP_WAIT: Duration = Duration::from_millis(2000);
pub const POLL_STEP: Duration = Duration::from_millis(10);
