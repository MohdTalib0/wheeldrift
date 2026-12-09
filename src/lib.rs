//! wheeldrift: report what a new Python wheel can do that the previous one could not.
//!
//! wheeldrift reads wheels as untrusted zip archives. It never installs, imports or
//! executes their contents. It reports changes; it does not prove a wheel is safe.

pub mod classify;
pub mod diff;
pub mod metadata;
pub mod provenance;
pub mod pycap;
pub mod wheel;
