//! Policy for qlayer-mcp and qlayer-agent.
//!
//! Everything here is deterministic and runs outside the language model: the closed set of
//! capabilities, the operator-owned policy file, the local approval store and the testnet
//! transaction guard. Model output, tool arguments, receipts and reports are data; none of
//! them can widen what this crate allows.
pub mod approval;
pub mod audit;
pub mod capability;
pub mod config;
pub mod error;
pub mod json;
pub mod txguard;

pub use capability::{Caller, Capability, Level, authorize, resolve_tool};
pub use config::{Policy, PolicySource, locate};
pub use error::{Denial, ErrorCode};
