//! Process identity primitives (start time, executable path, boot ID); implemented by a later task.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
