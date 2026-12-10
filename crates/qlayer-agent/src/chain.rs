//! Registry reads through `qlayer-chain` (read side only: it has no signer).
//!
//! Only networks in the operator policy are reachable, each at its pinned endpoint. Every
//! connection re-checks the chain id, the deployed code and the registry wiring; every
//! answer carries the block it was read at.
use qlayer_agent_policy::Policy;
use qlayer_agent_policy::error::{Denial, ErrorCode, deny};
use qlayer_chain::{B256, ChainReader, ClaimSubject, Deployment, Finality, Head, ProofClaim, View};
use qlayer_proof::Envelope;
use qlayer_types::AlgorithmId;
use serde_json::{Value, json};
use std::time::Duration;

pub struct Session {
    pub reader: ChainReader,
    pub head: Head,
    pub rpc_host: String,
}

impl Session {
    pub fn view(&self) -> View<'_> {
        self.reader.at(&self.head)
    }

    pub fn context(&self) -> Value {
        json!({
            "chainId": self.reader.deployment().chain_id(),
            "network": self.reader.deployment().network(),
            "identityKeyRegistry": self.reader.deployment().identity_key_registry().to_string().to_lowercase(),
            "proofRegistry": self.reader.deployment().proof_registry().to_string().to_lowercase(),
            "block": self.head.number,
            "blockHash": self.head.hash.to_string(),
            "blockTimestamp": self.head.timestamp,
            "finality": "latest",
            "rpcHost": self.rpc_host,
        })
    }
}

fn unavailable(e: impl std::fmt::Display) -> Denial {
    Denial::new(ErrorCode::Unavailable, format!("chain: {e}"))
}

/// The QLAYER registries on Robinhood Chain testnet, as qlayer-contracts deployed them (the
/// same record the `qlayer` CLI builds in). Used when the policy names no record for 46630.
pub const TESTNET_RECORD: &[u8] = include_bytes!("../../../deployments/testnet.json");
pub const TESTNET_CHAIN_ID: u64 = 46630;

pub fn host_of(url: &str) -> String {
    url.split("://")
        .nth(1)
        .unwrap_or("")
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .to_string()
}

pub async fn open(policy: &Policy, chain_id: u64, timeout: Duration) -> Result<Session, Denial> {
    let Some(net) = policy.network(chain_id) else {
        return deny(
            ErrorCode::PolicyDenied,
            format!("chain {chain_id} is not a network in the operator policy"),
        );
    };
    let deployment = match &net.deployment {
        Some(path) => Deployment::load(path).map_err(unavailable)?,
        None if chain_id == TESTNET_CHAIN_ID => {
            Deployment::parse(TESTNET_RECORD).map_err(unavailable)?
        }
        None => {
            return deny(
                ErrorCode::Unavailable,
                format!("no QLAYER registry deployment is configured for chain {chain_id}"),
            );
        }
    };
    if deployment.chain_id() != chain_id {
        return deny(
            ErrorCode::Unavailable,
            "deployment record is for another chain",
        );
    }
    let work = async {
        let reader = ChainReader::connect(&net.rpc_url, deployment).await?;
        let head = reader.head(Finality::Latest).await?;
        Ok::<_, qlayer_chain::ChainError>((reader, head))
    };
    let (reader, head) = tokio::time::timeout(timeout, work)
        .await
        .map_err(|_| unavailable("timed out"))?
        .map_err(unavailable)?;
    Ok(Session {
        reader,
        head,
        rpc_host: host_of(&net.rpc_url),
    })
}

pub fn word(s: &str) -> Result<B256, Denial> {
    s.parse::<B256>()
        .map_err(|_| Denial::new(ErrorCode::InvalidInput, "expected 0x + 64 hex digits"))
}

pub fn claim_of(
    env: &Envelope,
    algorithm: AlgorithmId,
    commitment: &str,
) -> Result<ProofClaim, Denial> {
    Ok(ProofClaim {
        chain_id: env.domain.chain_id,
        proof_registry: env
            .domain
            .proof_registry
            .as_deref()
            .map(|r| {
                r.parse().map_err(|_| {
                    Denial::new(ErrorCode::InvalidInput, "proofRegistry is not an address")
                })
            })
            .transpose()?,
        subject: match env.subject.kind.as_str() {
            "qid" => ClaimSubject::Qid(word(&env.subject.id)?),
            _ => ClaimSubject::Key,
        },
        key_id: word(&env.key.id)?,
        key_version: env.key.version,
        algorithm,
        commitment: word(commitment)?,
    })
}

pub async fn identity(s: &Session, qid: B256) -> Result<Value, Denial> {
    let v = s.view();
    let id = v.identity(qid).await.map_err(unavailable)?;
    Ok(json!({
        "qid": qid.to_string(),
        "exists": id.is_some(),
        "identity": id,
        "context": s.context(),
    }))
}

/// Up to 64 key versions; a longer history is reported as truncated.
pub async fn key_history(s: &Session, qid: B256) -> Result<Value, Denial> {
    let v = s.view();
    let Some(id) = v.identity(qid).await.map_err(unavailable)? else {
        return Ok(
            json!({"qid": qid.to_string(), "exists": false, "keys": [], "context": s.context()}),
        );
    };
    let mut keys = vec![];
    for version in 1..=id.key_count.min(64) {
        keys.push(v.key(qid, version).await.map_err(unavailable)?);
    }
    Ok(json!({
        "qid": qid.to_string(),
        "exists": true,
        "controller": id.controller.to_string().to_lowercase(),
        "activeVersion": id.active_version,
        "keyCount": id.key_count,
        "truncated": id.key_count > 64,
        "keys": keys,
        "recordedBlockNote": "`registered` and `revoked` are Solidity block.number values; on Robinhood Chain that is the parent chain's block number, not comparable with context.block",
        "context": s.context(),
    }))
}

pub async fn anchor(s: &Session, commitment: B256) -> Result<Value, Denial> {
    let v = s.view();
    let a = v.anchor(commitment).await.map_err(unavailable)?;
    Ok(json!({
        "commitment": commitment.to_string(),
        "anchored": a.is_some(),
        "anchor": a,
        "meaning": "An anchor records that the identity's controller published this commitment. It is not onchain verification of the post-quantum signature.",
        "context": s.context(),
    }))
}
