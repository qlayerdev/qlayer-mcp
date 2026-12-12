//! qlayer-mcp services: verification, registry reads, exposure observation, Oak artifacts,
//! RecordGuard checks of Raeto's public records.
//!
//! `qlayer-mcp` exposes the read-only tools over MCP stdio; every call goes through
//! [`qlayer_agent_policy::authorize`] before dispatch. `qlayer-agent` is the program a
//! person runs at a local terminal to review and approve a staged attestation; it is the
//! only path to a persistent key, and it signs through the existing `qlayer sign`.
pub mod chain;
pub mod host;
pub mod imports;
pub mod input;
pub mod mcp;
pub mod oak;
pub mod provider;
pub mod qwatch;
pub mod raeto;
pub mod report;
pub mod service;
pub mod verify;

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
