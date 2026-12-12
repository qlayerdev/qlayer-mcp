//! RecordGuard reads: Raeto's public records on Robinhood Chain mainnet and Raeto's public
//! trust answers. The checks themselves are in `qlayer-raeto`; this module only reads.
//!
//! * Chain: only the operator policy's endpoint for chain 4663, with its chain id checked.
//!   Every entry and count is read at one block (the finalized block when the endpoint has
//!   one), and that block is read again at the end to catch a reorganization. Only the
//!   reputation registry and the anchor transactions the statements name are read.
//! * HTTPS: only `https://api.raeto.cc`, two fixed paths, no redirects, no credentials,
//!   bounded size and time. No Raeto API key exists anywhere in this program.
use alloy::primitives::{Address, U256};
use alloy::providers::{Provider, ProviderBuilder, RootProvider};
use qlayer_agent_policy::Policy;
use qlayer_agent_policy::error::{Denial, ErrorCode, deny};
use qlayer_raeto::record::{self, AnchorTx, Head, Read, Snapshot, WriterRead};
use qlayer_raeto::{API_ORIGIN, CHAIN_ID, FROM_BLOCK, REPUTATION_REGISTRY, WRITERS};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

/// Largest trust answer accepted.
pub const MAX_ANSWER_BYTES: usize = 256 * 1024;
/// Wall-clock budget for one record read, whatever the per-call timeout.
pub const RECORD_BUDGET: Duration = Duration::from_secs(240);
/// Largest `eth_getLogs` block range tried first; it shrinks when the node refuses.
const LOG_STEP: u64 = 2_000_000;
const MIN_LOG_STEP: u64 = 1_000;
const MAX_LOG_REQUESTS: usize = 400;

fn unavailable(m: impl Into<String>) -> Denial {
    Denial::new(ErrorCode::Unavailable, m)
}

fn hex(n: u64) -> String {
    format!("0x{n:x}")
}

fn hex_u64(v: &Value) -> Option<u64> {
    u64::from_str_radix(v.as_str()?.strip_prefix("0x")?, 16).ok()
}

struct Rpc {
    provider: RootProvider,
    timeout: Duration,
    deadline: Instant,
}

impl Rpc {
    async fn call(&self, method: &'static str, params: Value) -> Result<Value, String> {
        if Instant::now() > self.deadline {
            return Err("the read budget for this call is spent".into());
        }
        tokio::time::timeout(
            self.timeout,
            self.provider.raw_request::<_, Value>(method.into(), params),
        )
        .await
        .map_err(|_| format!("{method} timed out"))?
        .map_err(|e| format!("{method}: {e}"))
    }

    async fn block(&self, tag: &str) -> Result<Option<Head>, String> {
        let b = self
            .call("eth_getBlockByNumber", json!([tag, false]))
            .await?;
        if b.is_null() {
            return Ok(None);
        }
        Ok(Some(Head {
            number: hex_u64(&b["number"]).ok_or("block without a number")?,
            hash: b["hash"]
                .as_str()
                .ok_or("block without a hash")?
                .to_lowercase(),
            timestamp: hex_u64(&b["timestamp"]).ok_or("block without a timestamp")?,
            tag: tag.to_string(),
        }))
    }

    /// Every log for one writer, in ranges that shrink when the node refuses (the reference
    /// verifier reads the same way).
    async fn logs(&self, agent_id: U256, writer: Address, to: u64) -> Result<Vec<Value>, String> {
        self.logs_range(agent_id, writer, FROM_BLOCK, to).await
    }

    async fn logs_range(
        &self,
        agent_id: U256,
        writer: Address,
        from: u64,
        to: u64,
    ) -> Result<Vec<Value>, String> {
        let topics: Vec<String> = record::log_topics(agent_id, writer)
            .iter()
            .map(|t| t.to_string())
            .collect();
        let (mut out, mut from, mut step, mut requests) = (vec![], from, LOG_STEP, 0);
        while from <= to {
            requests += 1;
            if requests > MAX_LOG_REQUESTS {
                return Err("the node refused too many log ranges".into());
            }
            let end = to.min(from + step - 1);
            let params = json!([{"address": REPUTATION_REGISTRY, "fromBlock": hex(from), "toBlock": hex(end), "topics": topics}]);
            match self.call("eth_getLogs", params).await {
                Ok(Value::Array(l)) => {
                    out.extend(l);
                    if out.len() > record::MAX_ENTRIES_PER_WRITER {
                        return Ok(out);
                    }
                    from = end + 1;
                }
                Ok(other) => return Err(format!("eth_getLogs returned {}", kind(&other))),
                Err(e) if step <= MIN_LOG_STEP => return Err(e),
                Err(_) => step /= 4,
            }
        }
        Ok(out)
    }

    async fn last_index(&self, agent_id: U256, writer: Address, at: u64) -> Result<u64, String> {
        let data = format!(
            "0x{}",
            ::hex::encode(record::last_index_call(agent_id, writer))
        );
        let ret = self
            .call(
                "eth_call",
                json!([{"to": REPUTATION_REGISTRY, "data": data}, hex(at)]),
            )
            .await?;
        ret.as_str()
            .and_then(|s| ::hex::decode(s.strip_prefix("0x")?).ok())
            .and_then(|b| record::decode_last_index(&b))
            .ok_or_else(|| "getLastIndex returned no uint64".into())
    }
}

fn kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Object(_) => "an object",
        _ => "something else",
    }
}

/// Reads everything [`record::verify`] needs for one agent.
pub async fn snapshot(
    policy: &Policy,
    agent_id: &str,
    timeout: Duration,
) -> Result<Snapshot, Denial> {
    let id = record::parse_agent_id(agent_id).ok_or_else(|| {
        Denial::new(
            ErrorCode::InvalidInput,
            "agentId must be a decimal ERC-8004 id",
        )
    })?;
    let Some(net) = policy.network(CHAIN_ID) else {
        return deny(
            ErrorCode::PolicyDenied,
            "Robinhood Chain mainnet (4663) is not a network in the operator policy; Raeto's records live there",
        );
    };
    let url = net
        .rpc_url
        .parse()
        .map_err(|_| unavailable("the configured RPC URL does not parse"))?;
    let rpc = Rpc {
        provider: ProviderBuilder::new()
            .disable_recommended_fillers()
            .connect_http(url),
        timeout,
        deadline: Instant::now() + RECORD_BUDGET,
    };
    let chain = rpc
        .call("eth_chainId", json!([]))
        .await
        .map_err(unavailable)?;
    if hex_u64(&chain) != Some(CHAIN_ID) {
        return deny(
            ErrorCode::Unavailable,
            format!("the endpoint is on chain {chain}, not 4663"),
        );
    }
    let head = match rpc.block("finalized").await {
        Ok(Some(h)) => h,
        _ => rpc
            .block("latest")
            .await
            .map_err(unavailable)?
            .ok_or_else(|| unavailable("no latest block"))?,
    };
    let mut writers = vec![];
    for w in WRITERS {
        let addr: Address = w.parse().expect("pinned writer is an address");
        let logs = match rpc.logs(id, addr, head.number).await {
            Ok(l) => Read::Ok(l),
            Err(e) => Read::Error(e),
        };
        // Public nodes keep only recent state, so the count may have to be read at a later
        // block; the entries in between are then read too, so the count still matches.
        let (last_index, count_block, newer_logs) = match rpc
            .last_index(id, addr, head.number)
            .await
        {
            Ok(n) => (Read::Ok(n), None, None),
            Err(first) => match rpc.block("latest").await {
                Ok(Some(latest)) if latest.number > head.number => {
                    let count = match rpc.last_index(id, addr, latest.number).await {
                        Ok(n) => Read::Ok(n),
                        Err(e) => Read::Error(format!("{first}; at block {}: {e}", latest.number)),
                    };
                    let newer = match rpc
                        .logs_range(id, addr, head.number + 1, latest.number)
                        .await
                    {
                        Ok(l) => Read::Ok(l),
                        Err(e) => Read::Error(e),
                    };
                    (count, Some(latest.number), Some(newer))
                }
                _ => (Read::Error(first), None, None),
            },
        };
        writers.push(WriterRead {
            writer: w.to_string(),
            logs,
            last_index,
            count_block,
            newer_logs,
        });
    }
    let mut snap = Snapshot {
        schema: record::SNAPSHOT_SCHEMA.into(),
        chain_id: CHAIN_ID,
        agent_id: agent_id.to_string(),
        rpc_host: crate::chain::host_of(&net.rpc_url),
        head,
        head_recheck: Read::Error("not read yet".into()),
        writers,
        anchors: Default::default(),
    };
    for tx in record::anchor_txs(&snap) {
        let valid = tx.len() == 66
            && tx.starts_with("0x")
            && tx[2..].bytes().all(|b| b.is_ascii_hexdigit());
        let read = if !valid {
            Read::Error("not a transaction hash".into())
        } else {
            match (
                rpc.call("eth_getTransactionByHash", json!([tx])).await,
                rpc.call("eth_getTransactionReceipt", json!([tx])).await,
            ) {
                (Ok(t), Ok(r)) => Read::Ok(AnchorTx {
                    tx: (!t.is_null()).then_some(t),
                    receipt: (!r.is_null()).then_some(r),
                }),
                (Err(e), _) | (_, Err(e)) => Read::Error(e),
            }
        };
        snap.anchors.insert(tx, read);
    }
    snap.head_recheck = match rpc.block(&hex(snap.head.number)).await {
        Ok(Some(h)) => Read::Ok(h.hash),
        Ok(None) => Read::Error("the block is gone".into()),
        Err(e) => Read::Error(e),
    };
    Ok(snap)
}

/// GETs one fixed path on Raeto's API.
async fn get(path: &str, timeout: Duration) -> Result<Value, String> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .timeout(timeout)
        .user_agent(concat!("qlayer-mcp/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("https client: {e}"))?;
    let mut resp = client
        .get(format!("{API_ORIGIN}{path}"))
        .send()
        .await
        .map_err(|e| format!("GET {path}: {e}"))?;
    if resp.status() != reqwest::StatusCode::OK {
        return Err(format!("GET {path}: HTTP {}", resp.status()));
    }
    let mut body = vec![];
    while let Some(chunk) = resp.chunk().await.map_err(|e| format!("GET {path}: {e}"))? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_ANSWER_BYTES {
            return Err(format!("GET {path}: larger than {MAX_ANSWER_BYTES} bytes"));
        }
    }
    qlayer_agent_policy::json::parse(&body, MAX_ANSWER_BYTES, 32)
        .map_err(|e| format!("GET {path}: {e}"))
}

/// The trust answer for one agent and the attester document, as Raeto served them.
pub async fn trust(
    agent_id: &str,
    timeout: Duration,
) -> Result<(Value, Result<Value, String>), Denial> {
    record::parse_agent_id(agent_id).ok_or_else(|| {
        Denial::new(
            ErrorCode::InvalidInput,
            "agentId must be a decimal ERC-8004 id",
        )
    })?;
    let answer = get(&format!("/v1/trust/{agent_id}"), timeout)
        .await
        .map_err(unavailable)?;
    let attester = get("/v1/trust/attester", timeout).await;
    Ok((answer, attester))
}
