//! Testnet registry transaction guard (partial 06).
//!
//! A proposed transaction is accepted only if every field matches the operator policy: an
//! allowed chain (never mainnet), an allowlisted registry address, one of the four
//! registry functions this guard can decode, exact ABI length, well-formed arguments, zero
//! native value and bounded gas and fee. Anything else is refused before it could reach a
//! wallet: approvals, transfers, multicall, arbitrary calls and unknown selectors are not
//! in the decodable set, so they cannot be allowlisted.
use crate::config::{ChainWritesSection, MAINNET_CHAIN_ID};
use crate::error::{Denial, ErrorCode, deny};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum KnownFunction {
    CreateIdentity,
    RegisterKey,
    RevokeKey,
    AnchorProof,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arg {
    Bytes32,
    Uint64,
}

impl KnownFunction {
    pub const ALL: [KnownFunction; 4] = [
        Self::CreateIdentity,
        Self::RegisterKey,
        Self::RevokeKey,
        Self::AnchorProof,
    ];

    /// Signatures of the deployed registries (registries/*.json, read 2026-12-09).
    pub fn signature(self) -> &'static str {
        match self {
            Self::CreateIdentity => "createIdentity(bytes32)",
            Self::RegisterKey => "registerKey(bytes32,bytes32,bytes32)",
            Self::RevokeKey => "revokeKey(bytes32,uint64)",
            Self::AnchorProof => "anchorProof(bytes32,bytes32,uint64)",
        }
    }

    fn args(self) -> &'static [Arg] {
        match self {
            Self::CreateIdentity => &[Arg::Bytes32],
            Self::RegisterKey => &[Arg::Bytes32, Arg::Bytes32, Arg::Bytes32],
            Self::RevokeKey => &[Arg::Bytes32, Arg::Uint64],
            Self::AnchorProof => &[Arg::Bytes32, Arg::Bytes32, Arg::Uint64],
        }
    }

    pub fn parse(signature: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.signature() == signature)
    }

    pub fn selector(self) -> [u8; 4] {
        let h = qlayer_proof::keccak256_hex(self.signature().as_bytes());
        let b = hex::decode(&h[2..10]).expect("hex");
        [b[0], b[1], b[2], b[3]]
    }
}

/// A transaction as a wallet would be asked to send it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProposedTx {
    pub chain_id: u64,
    pub to: String,
    /// Decimal wei.
    pub value: String,
    /// 0x-prefixed calldata.
    pub data: String,
    pub gas: u64,
    pub max_fee_per_gas: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DecodedCall {
    pub function: &'static str,
    /// Arguments in order: bytes32 as 0x hex, uint64 as decimal.
    pub args: Vec<String>,
}

pub fn check(policy: &ChainWritesSection, tx: &ProposedTx) -> Result<DecodedCall, Denial> {
    let refuse = |m: String| Err(Denial::new(ErrorCode::PolicyDenied, m));
    if !policy.enabled {
        return refuse("registry writes are disabled in the operator policy".into());
    }
    if tx.chain_id == MAINNET_CHAIN_ID || !policy.allowed_chain_ids.contains(&tx.chain_id) {
        return refuse(format!("chain {} is not an allowed testnet", tx.chain_id));
    }
    let to = tx.to.to_ascii_lowercase();
    if !policy.allowed_contracts.contains(&to) {
        return refuse(format!("{} is not an allowlisted registry", tx.to));
    }
    if tx.value != "0" {
        return refuse("native value must be exactly 0".into());
    }
    let Some(hex_data) = tx.data.strip_prefix("0x") else {
        return deny(ErrorCode::InvalidInput, "calldata must be 0x hex");
    };
    let data = hex::decode(hex_data)
        .map_err(|_| Denial::new(ErrorCode::InvalidInput, "calldata is not hex"))?;
    if data.len() < 4 {
        return refuse("calldata has no selector".into());
    }
    let function = KnownFunction::ALL
        .into_iter()
        .find(|f| f.selector() == data[..4])
        .filter(|f| policy.allowed_functions.iter().any(|s| s == f.signature()));
    let Some(function) = function else {
        return refuse(format!(
            "selector 0x{} is not an allowlisted registry function",
            hex::encode(&data[..4])
        ));
    };
    let args = function.args();
    if data.len() != 4 + 32 * args.len() {
        return refuse(format!(
            "{} takes exactly {} words",
            function.signature(),
            args.len()
        ));
    }
    let mut decoded = Vec::with_capacity(args.len());
    for (i, kind) in args.iter().enumerate() {
        let word = &data[4 + 32 * i..4 + 32 * (i + 1)];
        match kind {
            Arg::Bytes32 => decoded.push(format!("0x{}", hex::encode(word))),
            Arg::Uint64 => {
                if word[..24].iter().any(|b| *b != 0) {
                    return refuse(format!("argument {i} is not a uint64"));
                }
                let mut n = [0u8; 8];
                n.copy_from_slice(&word[24..]);
                decoded.push(u64::from_be_bytes(n).to_string());
            }
        }
    }
    if tx.gas == 0 || tx.gas > policy.max_gas {
        return refuse(format!("gas {} is outside 1..={}", tx.gas, policy.max_gas));
    }
    if tx.max_fee_per_gas == 0 || tx.max_fee_per_gas > policy.max_fee_per_gas_wei {
        return refuse(format!(
            "maxFeePerGas {} is outside 1..={}",
            tx.max_fee_per_gas, policy.max_fee_per_gas_wei
        ));
    }
    Ok(DecodedCall {
        function: function.signature(),
        args: decoded,
    })
}

/// Checks that the decoded call is exactly the one that was reviewed.
pub fn expect(call: &DecodedCall, function: KnownFunction, args: &[&str]) -> Result<(), Denial> {
    let same = call.function == function.signature()
        && call.args.len() == args.len()
        && call
            .args
            .iter()
            .zip(args)
            .all(|(a, b)| a.eq_ignore_ascii_case(b));
    if same {
        Ok(())
    } else {
        deny(
            ErrorCode::AuthMismatch,
            "the transaction does not match the reviewed call",
        )
    }
}
