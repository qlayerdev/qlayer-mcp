//! `qlayer-mcp [--policy <file>]`: the read-only QLAYER MCP server on stdio.
//!
//! The policy comes from `--policy`, else `$QLAYER_AGENT_POLICY`, else
//! `~/.qlayer-agent/policy.json` if it exists, else the built-in read-only policy (testnet
//! reads, no import folder, no signing). Logs go to stderr; stdout carries only MCP messages.
use qlayer_agent::mcp::Server;
use qlayer_agent::service::Service;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "usage: qlayer-mcp [--policy <policy.json>]

Read-only post-quantum verification MCP server (stdio). Without --policy it uses
$QLAYER_AGENT_POLICY, else ~/.qlayer-agent/policy.json if it exists, else a built-in
read-only policy for Robinhood Chain testnet. `qlayer-agent init` writes a policy file.";

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let explicit = match args.as_slice() {
        [] => None,
        [flag, p] if flag == "--policy" => Some(PathBuf::from(p)),
        [flag] if flag == "--version" || flag == "-V" => {
            println!("qlayer-mcp {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        [flag] if flag == "--help" || flag == "-h" => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let (policy, source) = match qlayer_agent_policy::locate(explicit) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("qlayer-mcp: {e}");
            return ExitCode::from(2);
        }
    };
    eprintln!(
        "qlayer-mcp {}: policy {source}, revision {}",
        env!("CARGO_PKG_VERSION"),
        policy.revision
    );
    let service = match Service::new(policy) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("qlayer-mcp: {e}");
            return ExitCode::from(2);
        }
    };
    match Server::new(service).run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("qlayer-mcp: {e}");
            ExitCode::FAILURE
        }
    }
}
