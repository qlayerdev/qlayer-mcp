//! QWATCH: an independent, read-only key-exposure observation for one public address
//! (partial 07).
//!
//! The question is narrow: has this account's secp256k1 public key appeared on this chain?
//! An account that has sent a transaction, or signed an EIP-7702 delegation, has published
//! a signature from which the public key can be recovered. The vocabulary is the one Oak's
//! `oak_quantum_check` documents (`key_visible`, `no_signature_seen`, `unknown`) so the
//! two can be compared, and it is just as limited: `no_signature_seen` is not proof that
//! the key was never exposed, and nothing here is a quantum-safety rating.
use alloy::eips::BlockId;
use alloy::primitives::Address;
use alloy::providers::{Provider, ProviderBuilder};
use qlayer_agent_policy::Policy;
use qlayer_agent_policy::error::{Denial, ErrorCode, deny};
use serde_json::{Value, json};
use std::time::Duration;

/// EIP-7702 delegation designator: 0xef0100 || address.
const EIP7702_PREFIX: [u8; 3] = [0xef, 0x01, 0x00];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exposure {
    KeyVisible,
    NoSignatureSeen,
    Unknown,
}

impl Exposure {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KeyVisible => "key_visible",
            Self::NoSignatureSeen => "no_signature_seen",
            Self::Unknown => "unknown",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        [Self::KeyVisible, Self::NoSignatureSeen, Self::Unknown]
            .into_iter()
            .find(|e| e.as_str() == s)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeKind {
    None,
    Delegation,
    Contract,
}

/// The rule, as a pure function of what was read.
pub fn classify(nonce: u64, code: &[u8]) -> (Exposure, CodeKind) {
    let kind = if code.is_empty() {
        CodeKind::None
    } else if code.len() == 23 && code[..3] == EIP7702_PREFIX {
        CodeKind::Delegation
    } else {
        CodeKind::Contract
    };
    let exposure = match kind {
        CodeKind::Contract => Exposure::Unknown,
        CodeKind::Delegation => Exposure::KeyVisible,
        CodeKind::None if nonce > 0 => Exposure::KeyVisible,
        CodeKind::None => Exposure::NoSignatureSeen,
    };
    (exposure, kind)
}

pub const NOT_CHECKED: &[&str] = &[
    "signatures on other chains (the same key is often used on many EVM chains)",
    "off-chain signatures: EIP-712 permits, personal_sign messages, login signatures",
    "transactions not yet included in a block",
    "whether the key was generated or stored safely",
];

pub fn meaning(e: Exposure) -> &'static str {
    match e {
        Exposure::KeyVisible => {
            "The account's secp256k1 public key can be recovered from a signature on this chain. A sufficiently capable quantum computer could derive the private key from it; that is a future risk, not a present compromise."
        }
        Exposure::NoSignatureSeen => {
            "No signature from this account was observed on this chain. That is not proof the public key was never exposed elsewhere."
        }
        Exposure::Unknown => {
            "A contract account has no key of its own; the exposure of whoever controls it is not assessed here."
        }
    }
}

pub fn advice(e: Exposure) -> Vec<&'static str> {
    match e {
        Exposure::KeyVisible => vec![
            "Do not treat this account as long-term post-quantum safe storage.",
            "Plan migration of long-held value to a fresh account whose key has not signed, or to a contract account with a reviewed recovery path.",
            "For application-level authentication, bind a post-quantum key (QID) and sign evidence with it; this does not change how Robinhood Chain authorizes transactions.",
        ],
        Exposure::NoSignatureSeen => vec![
            "Check the same address on other chains and for off-chain signatures before relying on this.",
            "Once the account sends a transaction its public key becomes visible.",
        ],
        Exposure::Unknown => vec!["Assess the keys that control the contract."],
    }
}

pub async fn assess(
    policy: &Policy,
    chain_id: u64,
    address: &str,
    timeout: Duration,
) -> Result<Value, Denial> {
    let Some(net) = policy.network(chain_id) else {
        return deny(
            ErrorCode::PolicyDenied,
            format!("chain {chain_id} is not a network in the operator policy"),
        );
    };
    let addr: Address = address
        .parse()
        .map_err(|_| Denial::new(ErrorCode::InvalidInput, "not an address"))?;
    let url = net
        .rpc_url
        .parse()
        .map_err(|_| Denial::new(ErrorCode::Unavailable, "configured RPC URL does not parse"))?;
    let unavailable =
        |what: &str, e: String| Denial::new(ErrorCode::Unavailable, format!("{what}: {e}"));
    let provider = ProviderBuilder::new()
        .disable_recommended_fillers()
        .connect_http(url);
    let work = async {
        let actual = provider
            .get_chain_id()
            .await
            .map_err(|e| unavailable("eth_chainId", e.to_string()))?;
        if actual != chain_id {
            return deny(
                ErrorCode::Unavailable,
                format!("endpoint is on chain {actual}, expected {chain_id}"),
            );
        }
        let block = provider
            .get_block_by_number(alloy::eips::BlockNumberOrTag::Latest)
            .await
            .map_err(|e| unavailable("eth_getBlockByNumber", e.to_string()))?
            .ok_or_else(|| Denial::new(ErrorCode::Unavailable, "no latest block"))?;
        let at = BlockId::number(block.header.number);
        let nonce = provider
            .get_transaction_count(addr)
            .block_id(at)
            .await
            .map_err(|e| unavailable("eth_getTransactionCount", e.to_string()))?;
        let code = provider
            .get_code_at(addr)
            .block_id(at)
            .await
            .map_err(|e| unavailable("eth_getCode", e.to_string()))?;
        Ok((block.header.number, block.header.hash, nonce, code))
    };
    let (number, hash, nonce, code) = tokio::time::timeout(timeout, work)
        .await
        .map_err(|_| Denial::new(ErrorCode::Unavailable, "chain read timed out"))??;
    let (exposure, kind) = classify(nonce, &code);
    Ok(json!({
        "address": address.to_ascii_lowercase(),
        "status": exposure.as_str(),
        "meaning": meaning(exposure),
        "observed": {
            "outgoingTransactionCount": nonce,
            "accountCode": match kind {
                CodeKind::None => "none",
                CodeKind::Delegation => "eip-7702-delegation",
                CodeKind::Contract => "contract",
            },
        },
        "checked": [
            "outgoing transaction count (account nonce) at the block read",
            "account code, including the EIP-7702 delegation prefix",
        ],
        "notChecked": NOT_CHECKED,
        "advice": advice(exposure),
        "evidenceLabel": "observed",
        "context": {
            "chainId": chain_id,
            "block": number,
            "blockHash": hash.to_string(),
            "rpcHost": crate::chain::host_of(&net.rpc_url),
        },
        "limitations": [
            "This is an exposure observation, not a quantum-safety rating. No account on Robinhood Chain is post-quantum secure today: transactions are authorized with secp256k1 ECDSA.",
        ],
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule() {
        assert_eq!(classify(0, &[]).0, Exposure::NoSignatureSeen);
        assert_eq!(classify(3, &[]).0, Exposure::KeyVisible);
        let mut d = vec![0xef, 0x01, 0x00];
        d.extend([0x11; 20]);
        assert_eq!(
            classify(0, &d),
            (Exposure::KeyVisible, CodeKind::Delegation)
        );
        assert_eq!(
            classify(9, &[0x60, 0x80]),
            (Exposure::Unknown, CodeKind::Contract)
        );
        // A contract whose code merely starts with the prefix but has another length.
        assert_eq!(classify(0, &[0xef, 0x01, 0x00, 0x01]).1, CodeKind::Contract);
    }
}
