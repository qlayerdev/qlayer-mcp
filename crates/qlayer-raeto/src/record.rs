//! An agent's Raeto account record (`raeto-account/v1`), checked from what the chain returned.
//!
//! Reading happens elsewhere and in two rounds, recorded in a [`Snapshot`] of raw RPC answers:
//! first every `NewFeedback` entry Raeto's writers posted for the agent and the registry's own
//! count of them, all pinned to one block; then the anchor transactions the statements name
//! ([`anchor_txs`] lists them). [`verify`] turns a snapshot into a report.
//!
//! Five checks follow Raeto's reference verifier (`verify-account-statement.mjs`, pinned in
//! [`crate::REFERENCE_VERIFIER_SHA256`]) rule for rule, so the two can be compared:
//! `found`, `files`, `chain`, `anchors`, `corrections`. Two more are QLAYER's own:
//! `profile` applies rules the specification states but the reference verifier does not
//! check (exact registry, writer and version strings, the 8,192-byte limit, value 0 where
//! the profile requires it), and `sourceFinality` says whether every read came from one
//! finalized block that did not change while reading.
use crate::canonical::{DecodeError, decode_feedback_uri};
use crate::{
    ANCHOR_WALLET, CHAIN_ID, Check, IDENTITY_REGISTRY, Overall, PROFILE, REFERENCE_VERIFIER_SHA256,
    REFERENCE_VERIFIER_URL, REPUTATION_REGISTRY, SPEC_RETRIEVED, SPEC_SHA256, SPEC_URL, Status,
    anchor, lc, overall,
};
use alloy::primitives::{Address, B256, U256, keccak256};
use alloy::sol;
use alloy::sol_types::{SolCall, SolEvent};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

sol! {
    /// ERC-8004 reputation registry, as the reference verifier declares it.
    event NewFeedback(uint256 indexed agentId, address indexed clientAddress, uint64 feedbackIndex, int128 value, uint8 valueDecimals, string indexed indexedTag1, string tag1, string tag2, string endpoint, string feedbackURI, bytes32 feedbackHash);
    function getLastIndex(uint256 agentId, address clientAddress) external view returns (uint64);
}

pub const TAG_STATEMENT: &str = "account.statement";
pub const TAG_CORRECTION: &str = "account.correction";
pub const SNAPSHOT_SCHEMA: &str = "qlayer-raeto-snapshot/v1";
pub const REPORT_SCHEMA: &str = "qlayer-raeto-record-verification/v1";
/// Readers accept up to 16 anchor references per statement (profile §7).
pub const MAX_ANCHORS_PER_STATEMENT: usize = 16;
/// Anchors one verification will look up; a longer record is reported as incomplete.
pub const MAX_ANCHOR_LOOKUPS: usize = 1024;
/// Entries one verification will read per writer.
pub const MAX_ENTRIES_PER_WRITER: usize = 4096;

/// One RPC answer, or why it could not be had.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Read<T> {
    Ok(T),
    Error(String),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Head {
    pub number: u64,
    pub hash: String,
    pub timestamp: u64,
    /// The block tag the head was read with: `finalized`, or `latest` when the endpoint has
    /// no finalized block.
    pub tag: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WriterRead {
    pub writer: String,
    /// `eth_getLogs` results for this writer's `NewFeedback` entries for the agent.
    pub logs: Read<Vec<Value>>,
    /// `getLastIndex(agentId, writer)`, at the head block or at `count_block`.
    pub last_index: Read<u64>,
    /// Set when the endpoint serves no state at the head block (public nodes prune it): the
    /// later block the count was read at instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count_block: Option<u64>,
    /// With `count_block`: the entries posted after the head block up to `count_block`. They
    /// are counted so the registry's number can be matched, but not checked: they are not
    /// final yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub newer_logs: Option<Read<Vec<Value>>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnchorTx {
    /// `eth_getTransactionByHash`; `None` when the node does not know it.
    pub tx: Option<Value>,
    /// `eth_getTransactionReceipt`.
    pub receipt: Option<Value>,
}

/// Everything one verification read, exactly as the RPC returned it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Snapshot {
    pub schema: String,
    pub chain_id: u64,
    pub agent_id: String,
    pub rpc_host: String,
    pub head: Head,
    /// The hash of `head.number`, read again after every other read.
    pub head_recheck: Read<String>,
    pub writers: Vec<WriterRead>,
    /// Keyed by lower-case transaction hash.
    #[serde(default)]
    pub anchors: BTreeMap<String, Read<AnchorTx>>,
}

/// One registry entry, decoded from its log.
#[derive(Clone, Debug)]
pub struct Entry {
    pub writer: String,
    pub index: u64,
    pub value: i128,
    pub decimals: u8,
    pub tag1: String,
    pub tag2: String,
    pub endpoint: String,
    pub uri: String,
    pub hash: B256,
    pub tx: String,
    pub block: u64,
    pub block_hash: String,
    pub log_index: u64,
}

#[derive(Clone, Debug)]
struct Stmt {
    entry: Entry,
    file: Value,
}

impl Stmt {
    fn account(&self) -> &Value {
        &self.file["account"]
    }
    fn seq(&self) -> Option<u64> {
        self.account()["seq"].as_u64()
    }
}

/// A decimal agent id, as the tools accept it: 1 to 78 digits, no sign, no leading zero.
pub fn parse_agent_id(s: &str) -> Option<U256> {
    if s.is_empty() || s.len() > 78 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse::<U256>().ok()
}

fn hex_u64(v: &Value) -> Option<u64> {
    let s = v.as_str()?.strip_prefix("0x")?;
    if s.is_empty() || s.len() > 16 {
        return None;
    }
    u64::from_str_radix(s, 16).ok()
}

fn word(v: &Value) -> Option<B256> {
    let s = v.as_str()?;
    if s.len() != 66 {
        return None;
    }
    s.parse().ok()
}

fn bytes(v: &Value) -> Option<Vec<u8>> {
    hex::decode(v.as_str()?.strip_prefix("0x")?).ok()
}

/// The `eth_getLogs` topics that select one writer's entries for one agent.
pub fn log_topics(agent_id: U256, writer: Address) -> [B256; 3] {
    [
        NewFeedback::SIGNATURE_HASH,
        B256::from(agent_id),
        writer.into_word(),
    ]
}

/// The `eth_call` data for `getLastIndex(agentId, writer)`.
pub fn last_index_call(agent_id: U256, writer: Address) -> Vec<u8> {
    getLastIndexCall {
        agentId: agent_id,
        clientAddress: writer,
    }
    .abi_encode()
}

pub fn decode_last_index(ret: &[u8]) -> Option<u64> {
    getLastIndexCall::abi_decode_returns(ret).ok()
}

/// Decodes one log, refusing anything that is not the registry's `NewFeedback` for this
/// agent and writer.
pub fn decode_log(log: &Value, agent_id: U256, writer: Address) -> Result<Entry, String> {
    let addr = log["address"].as_str().unwrap_or_default();
    if lc(addr) != REPUTATION_REGISTRY {
        return Err(format!("log from {addr}, not the reputation registry"));
    }
    if log["removed"].as_bool() == Some(true) {
        return Err("log marked removed (reorganized away)".into());
    }
    let topics: Vec<B256> = log["topics"]
        .as_array()
        .ok_or("log without topics")?
        .iter()
        .map(|t| word(t).ok_or("topic is not 32 bytes"))
        .collect::<Result<_, _>>()?;
    let want = log_topics(agent_id, writer);
    if topics.len() != 4 || topics[..3] != want {
        return Err("log is not a NewFeedback entry for this agent and writer".into());
    }
    let data = bytes(&log["data"]).ok_or("log data is not hex")?;
    let ev = NewFeedback::decode_raw_log(topics.iter().copied(), &data)
        .map_err(|e| format!("log does not decode as NewFeedback: {e}"))?;
    if ev.indexedTag1 != keccak256(ev.tag1.as_bytes()) {
        return Err("indexed tag1 does not match tag1".into());
    }
    let tx = log["transactionHash"]
        .as_str()
        .filter(|s| s.len() == 66)
        .ok_or("log without a transaction hash")?;
    Ok(Entry {
        writer: lc(&writer.to_string()),
        index: ev.feedbackIndex,
        value: ev.value,
        decimals: ev.valueDecimals,
        tag1: ev.tag1,
        tag2: ev.tag2,
        endpoint: ev.endpoint,
        uri: ev.feedbackURI,
        hash: ev.feedbackHash,
        tx: lc(tx),
        block: hex_u64(&log["blockNumber"]).ok_or("log without a block number")?,
        block_hash: lc(log["blockHash"].as_str().unwrap_or_default()),
        log_index: hex_u64(&log["logIndex"]).ok_or("log without a log index")?,
    })
}

/// JavaScript's `String(x)`, for the comparisons the reference verifier makes that way.
fn js_string(v: Option<&Value>) -> String {
    match v {
        None => "undefined".into(),
        Some(Value::Null) => "null".into(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Array(_)) => "[array]".into(),
        Some(Value::Object(_)) => "[object Object]".into(),
    }
}

fn get<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
    v.as_object().and_then(|m| m.get(k))
}

struct Analysis {
    found: Check,
    no_record: bool,
    files: Check,
    profile: Check,
    statements: Vec<Stmt>,
    corrections: Vec<Stmt>,
    /// Decoded statement files whose `genesis.anchored` is false.
    unanchored_genesis: bool,
}

fn analyze(snap: &Snapshot) -> Analysis {
    let agent_id = parse_agent_id(&snap.agent_id).unwrap_or_default();
    let mut entries = vec![];
    let mut found_problems = vec![];
    let mut found_unavailable = vec![];
    let mut found_detail = vec![];
    let mut counted_total = 0u64;
    for w in &snap.writers {
        let Ok(writer) = w.writer.parse::<Address>() else {
            found_unavailable.push(format!("{}: not an address", w.writer));
            continue;
        };
        let logs = match &w.logs {
            Read::Ok(l) => l,
            Read::Error(e) => {
                found_unavailable.push(format!("{}: logs could not be read ({e})", w.writer));
                continue;
            }
        };
        if logs.len() > MAX_ENTRIES_PER_WRITER {
            found_unavailable.push(format!(
                "{}: more than {MAX_ENTRIES_PER_WRITER} entries; not read in one call",
                w.writer
            ));
            continue;
        }
        let mut ours = 0u64;
        for l in logs {
            match decode_log(l, agent_id, writer) {
                Ok(e) => {
                    ours += 1;
                    entries.push(e);
                }
                Err(e) => found_unavailable.push(format!("{}: the RPC returned {e}", w.writer)),
            }
        }
        // Entries after the head block, when the count had to be read later.
        let mut newer = 0u64;
        let mut newer_ok = true;
        if let Some(block) = w.count_block {
            match &w.newer_logs {
                Some(Read::Ok(l)) => {
                    for log in l {
                        match decode_log(log, agent_id, writer) {
                            Ok(e) if e.block > snap.head.number && e.block <= block => newer += 1,
                            Ok(_) => {
                                newer_ok = false;
                                found_unavailable.push(format!(
                                    "{}: a newer entry outside blocks {}..={block}",
                                    w.writer,
                                    snap.head.number + 1
                                ));
                            }
                            Err(e) => {
                                newer_ok = false;
                                found_unavailable
                                    .push(format!("{}: the RPC returned {e}", w.writer));
                            }
                        }
                    }
                }
                Some(Read::Error(e)) => {
                    newer_ok = false;
                    found_unavailable.push(format!(
                        "{}: entries after block {} could not be read ({e})",
                        w.writer, snap.head.number
                    ));
                }
                None => {
                    newer_ok = false;
                    found_unavailable.push(format!(
                        "{}: count read at block {block} without the entries since block {}",
                        w.writer, snap.head.number
                    ));
                }
            }
        }
        let at = match w.count_block {
            Some(b) => format!(
                " at block {b} (this endpoint serves no state at block {})",
                snap.head.number
            ),
            None => String::new(),
        };
        match &w.last_index {
            Read::Ok(_) if !newer_ok => {}
            Read::Ok(counted) => {
                counted_total += counted;
                if *counted != ours + newer {
                    found_problems.push(format!(
                        "{}: the registry counts {counted} entries{at}, {} read back",
                        w.writer,
                        ours + newer
                    ));
                } else if ours > 0 {
                    found_detail.push(format!(
                        "{}: {ours} entries, all the registry counts{at}{}",
                        w.writer,
                        if newer > 0 {
                            format!(
                                ", plus {newer} posted after block {} and not checked until final",
                                snap.head.number
                            )
                        } else {
                            String::new()
                        }
                    ));
                }
            }
            Read::Error(e) => found_unavailable.push(format!(
                "{}: the registry count could not be read ({e})",
                w.writer
            )),
        }
    }
    let no_record = entries.is_empty()
        && counted_total == 0
        && found_unavailable.is_empty()
        && found_problems.is_empty();
    // An answer the RPC got wrong makes any count comparison meaningless: unavailable, not
    // a claim that the record is incomplete.
    let found = if !found_unavailable.is_empty() {
        Check::new(Status::Unavailable, found_unavailable.join("; "))
    } else if !found_problems.is_empty() {
        Check::new(Status::Fail, found_problems.join("; "))
    } else if entries.is_empty() {
        Check::new(
            Status::Fail,
            "no account statements from Raeto's writers for this agent",
        )
    } else {
        Check::new(Status::Pass, found_detail.join("; "))
    };

    // files: the reference verifier's rules, in its order (block, then registry index).
    entries.sort_by(|a, b| a.block.cmp(&b.block).then(a.index.cmp(&b.index)));
    let mut bad = vec![];
    let mut prof = vec![];
    let mut statements = vec![];
    let mut corrections = vec![];
    let mut unanchored_genesis = false;
    let chain = CHAIN_ID.to_string();
    for e in &entries {
        let d = match decode_feedback_uri(&e.uri) {
            Ok(d) => d,
            Err(err) => {
                bad.push(format!("{}: the file does not decode strictly", e.tx));
                if matches!(err, DecodeError::TooLarge(_)) {
                    prof.push(format!("{}: {err}", e.tx));
                }
                continue;
            }
        };
        if d.hash != e.hash {
            bad.push(format!(
                "{}: the file hashes to {}, the entry says {}",
                e.tx, d.hash, e.hash
            ));
            continue;
        }
        let f = &d.file;
        let a = get(f, "account").cloned().unwrap_or(json!({}));
        if js_string(get(f, "agentId")) != snap.agent_id {
            bad.push(format!(
                "{}: the file names agent {}",
                e.tx,
                js_string(get(f, "agentId"))
            ));
        }
        let client = js_string(get(f, "clientAddress"));
        let client = if get(f, "clientAddress").is_some_and(|v| !v.is_null()) {
            client
        } else {
            String::new()
        };
        if lc(client.rsplit(':').next().unwrap_or_default()) != e.writer {
            bad.push(format!("{}: the file names writer {client}", e.tx));
        }
        let registry = if get(f, "agentRegistry").is_some_and(|v| !v.is_null()) {
            js_string(get(f, "agentRegistry"))
        } else {
            String::new()
        };
        if registry.split(':').nth(1) != Some(chain.as_str()) {
            bad.push(format!("{}: the file names chain {registry}", e.tx));
        }
        if get(f, "tag1").and_then(Value::as_str) != Some(e.tag1.as_str())
            || get(f, "tag2").and_then(Value::as_str) != Some(e.tag2.as_str())
        {
            bad.push(format!("{}: the file's tags differ from the entry's", e.tx));
        }
        let value = js_string(get(f, "value"));
        if e.value.to_string() != value
            || get(&a, "moved").is_some_and(|m| js_string(Some(m)) != value)
        {
            bad.push(format!(
                "{}: value {} does not match the money moved in the file",
                e.tx, e.value
            ));
        }

        // profile: what the specification states beyond the reference verifier.
        let mut p = |m: String| prof.push(format!("{}: {m}", e.tx));
        if a["v"] != PROFILE {
            p(format!("account.v is {}, not {PROFILE}", a["v"]));
        }
        let want_registry = format!("eip155:{CHAIN_ID}:{IDENTITY_REGISTRY}");
        if lc(&registry) != want_registry {
            p(format!(
                "agentRegistry is {registry}, not the identity registry"
            ));
        }
        if lc(&client) != format!("eip155:{CHAIN_ID}:{}", e.writer) {
            p(format!("clientAddress is {client}"));
        }
        if a["chain"] != format!("eip155:{CHAIN_ID}") {
            p("account.chain is not eip155:4663".into());
        }
        if f["valueDecimals"] != 6 || e.decimals != 6 {
            p("valueDecimals is not 6".into());
        }
        if !e.endpoint.is_empty() {
            p("the entry's endpoint is not empty".into());
        }
        if ![TAG_STATEMENT, TAG_CORRECTION].contains(&e.tag1.as_str()) {
            p(format!("tag1 {} is not part of the profile", e.tag1));
        }
        if !["genesis", "period", "paused", "closed"].contains(&e.tag2.as_str()) {
            p(format!("tag2 {} is not a kind the profile defines", e.tag2));
        }
        if a["kind"] != e.tag2.as_str() {
            p("account.kind differs from tag2".into());
        }
        let zero_kind = matches!(e.tag2.as_str(), "genesis" | "paused")
            || (e.tag2 == "closed" && a["closed"]["reason"] == "stopped");
        if zero_kind && e.value != 0 {
            p(format!(
                "a {} statement has value {}, not 0",
                e.tag2, e.value
            ));
        }
        if e.tag1 == TAG_STATEMENT && a["seq"].as_u64().is_none_or(|s| s == 0) {
            p("account.seq is not a positive integer".into());
        }
        let (from, to) = (a["window"]["from"].as_u64(), a["window"]["to"].as_u64());
        if e.tag1 == TAG_STATEMENT && !matches!((from, to), (Some(x), Some(y)) if x <= y) {
            p("account.window is not { from <= to } in unix seconds".into());
        }
        if a["receipts"]["anchors"]
            .as_array()
            .is_some_and(|x| x.len() > MAX_ANCHORS_PER_STATEMENT)
        {
            p(format!(
                "more than {MAX_ANCHORS_PER_STATEMENT} anchor references"
            ));
        }
        if e.tag2 == "genesis" {
            if a["genesis"]["anchored"] == false {
                unanchored_genesis = true;
            } else {
                p("a genesis must say genesis.anchored false".into());
            }
        }

        let s = Stmt {
            entry: e.clone(),
            file: d.file,
        };
        match e.tag1.as_str() {
            TAG_STATEMENT => statements.push(s),
            TAG_CORRECTION => corrections.push(s),
            _ => {}
        }
    }
    let files = if found.status == Status::Unavailable && entries.is_empty() {
        Check::new(Status::Unavailable, "no entries could be read")
    } else if !bad.is_empty() {
        Check::new(Status::Fail, bad.join("; "))
    } else if entries.is_empty() {
        Check::new(Status::NotApplicable, "no entries")
    } else {
        Check::new(
            Status::Pass,
            format!(
                "{} statements and {} corrections decode, hash and match their entries",
                statements.len(),
                corrections.len()
            ),
        )
    };
    let profile = if !prof.is_empty() {
        Check::new(Status::Fail, prof.join("; "))
    } else if entries.is_empty() {
        Check::new(files.status, files.detail.clone())
    } else {
        Check::new(
            Status::Pass,
            "every decoded file follows raeto-account/v1: version, registry, writer, chain, decimals, empty endpoint, kinds, value 0 where required, 8,192-byte limit",
        )
    };
    Analysis {
        found,
        no_record,
        files,
        profile,
        statements,
        corrections,
        unanchored_genesis,
    }
}

fn sorted_statements(a: &Analysis) -> Vec<Stmt> {
    let mut sts = a.statements.clone();
    sts.sort_by_key(|s| s.seq().unwrap_or(u64::MAX));
    sts
}

/// The anchor transactions the record's statements name, lower-case, at most
/// [`MAX_ANCHOR_LOOKUPS`]. Read these into [`Snapshot::anchors`] before [`verify`].
pub fn anchor_txs(snap: &Snapshot) -> Vec<String> {
    let a = analyze(snap);
    let mut out: Vec<String> = vec![];
    for s in sorted_statements(&a) {
        for r in s.account()["receipts"]["anchors"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let tx = lc(&js_string(get(r, "tx")));
            if !out.contains(&tx) {
                out.push(tx);
            }
        }
    }
    out.truncate(MAX_ANCHOR_LOOKUPS);
    out
}

fn chain_check(sts: &[Stmt]) -> Check {
    let mut gaps = vec![];
    for (i, s) in sts.iter().enumerate() {
        let a = s.account();
        let seq = js_string(get(a, "seq"));
        if a["seq"].as_u64() != Some(i as u64 + 1) {
            gaps.push(format!("expected seq {}, found {seq}", i + 1));
        }
        if i == 0 && (a["kind"] != "genesis" || !a["prev"].is_null()) {
            gaps.push("seq 1 is not a genesis with no previous statement".into());
        }
        if i > 0 {
            let p = &sts[i - 1];
            let pa = p.account();
            let pseq = js_string(get(pa, "seq"));
            if lc(&js_string(get(a, "prev"))) != p.entry.hash.to_string() {
                gaps.push(format!(
                    "seq {seq} names previous {}, seq {pseq} hashes to {}",
                    js_string(get(a, "prev")),
                    p.entry.hash
                ));
            }
            if pa["window"]["to"] != a["window"]["from"] {
                gaps.push(format!(
                    "seq {seq} starts at {}, seq {pseq} ended at {}",
                    a["window"]["from"], pa["window"]["to"]
                ));
            }
            if pa["kind"] == "closed" {
                gaps.push(format!("seq {seq} comes after a closed statement"));
            }
        }
    }
    if !gaps.is_empty() {
        Check::new(Status::Fail, gaps.join("; "))
    } else if sts.is_empty() {
        Check::new(Status::Fail, "no statements")
    } else {
        let closed = sts.last().is_some_and(|s| s.account()["kind"] == "closed");
        Check::new(
            Status::Pass,
            format!(
                "{} statements in order, each naming the one before, windows back to back{}",
                sts.len(),
                if closed { "; the record is closed" } else { "" }
            ),
        )
    }
}

fn anchors_check(sts: &[Stmt], snap: &Snapshot) -> Check {
    // The reference verifier keys anchors by transaction, the latest statement winning.
    let mut want: BTreeMap<String, (Value, String)> = BTreeMap::new();
    for s in sts {
        let seq = js_string(get(s.account(), "seq"));
        for r in s.account()["receipts"]["anchors"]
            .as_array()
            .into_iter()
            .flatten()
        {
            want.insert(lc(&js_string(get(r, "tx"))), (r.clone(), seq.clone()));
        }
    }
    if want.len() > MAX_ANCHOR_LOOKUPS {
        return Check::new(
            Status::Unavailable,
            format!(
                "the record names {} anchors; one call looks up at most {MAX_ANCHOR_LOOKUPS}",
                want.len()
            ),
        );
    }
    let mut bad = vec![];
    let mut unavailable = vec![];
    for (tx, (r, seq)) in &want {
        let read = match snap.anchors.get(tx) {
            Some(Read::Ok(x)) => x,
            Some(Read::Error(e)) => {
                unavailable.push(format!("seq {seq}: anchor {tx} could not be read ({e})"));
                continue;
            }
            None => {
                unavailable.push(format!("seq {seq}: anchor {tx} was not read"));
                continue;
            }
        };
        let (Some(t), Some(rc)) = (&read.tx, &read.receipt) else {
            bad.push(format!("seq {seq}: anchor {tx} not found"));
            continue;
        };
        if hex_u64(&rc["status"]) != Some(1) {
            bad.push(format!("seq {seq}: anchor {tx} failed"));
            continue;
        }
        let from = lc(t["from"].as_str().unwrap_or_default());
        if from != ANCHOR_WALLET {
            bad.push(format!(
                "seq {seq}: anchor {tx} came from {from}, not Raeto's anchor wallet"
            ));
            continue;
        }
        let Some(p) = bytes(&t["input"]).as_deref().and_then(anchor::parse) else {
            bad.push(format!("seq {seq}: {tx} is not a receipts anchor"));
            continue;
        };
        let root = p.root.to_string();
        if r["epoch"].as_u64() != Some(p.epoch) || lc(&js_string(get(r, "root"))) != root {
            bad.push(format!(
                "seq {seq}: {tx} anchors hour {} root {root}, the statement says hour {} root {}",
                p.epoch,
                js_string(get(r, "epoch")),
                js_string(get(r, "root"))
            ));
        }
    }
    if !bad.is_empty() {
        Check::new(Status::Fail, bad.join("; "))
    } else if !unavailable.is_empty() {
        Check::new(Status::Unavailable, unavailable.join("; "))
    } else if want.is_empty() {
        Check::new(
            Status::Pass,
            "no anchors named (a genesis, or quiet windows)",
        )
    } else {
        Check::new(
            Status::Pass,
            format!(
                "{} receipts roots named by the statements are anchored on Robinhood Chain",
                want.len()
            ),
        )
    }
}

fn corrections_check(sts: &[Stmt], corrections: &[Stmt]) -> Check {
    let mut bad = vec![];
    for c in corrections {
        let k = &c.account()["corrects"];
        let hash = lc(&js_string(get(k, "hash")));
        let target = sts.iter().find(|s| s.entry.hash.to_string() == hash);
        if target.is_none_or(|s| s.account()["seq"] != k["seq"]) {
            bad.push(format!(
                "{}: corrects seq {} {}, which is not in the record",
                c.entry.tx,
                js_string(get(k, "seq")),
                js_string(get(k, "hash"))
            ));
        }
    }
    if !bad.is_empty() {
        Check::new(Status::Fail, bad.join("; "))
    } else if corrections.is_empty() {
        Check::new(Status::Pass, "none")
    } else {
        Check::new(
            Status::Pass,
            format!(
                "{} corrections point to statements in the record",
                corrections.len()
            ),
        )
    }
}

fn finality_check(snap: &Snapshot) -> Check {
    match &snap.head_recheck {
        Read::Error(e) => Check::new(
            Status::Unavailable,
            format!("block {} could not be read again ({e})", snap.head.number),
        ),
        Read::Ok(h) if lc(h) != lc(&snap.head.hash) => Check::new(
            Status::Fail,
            format!(
                "block {} changed while reading ({} then {h}): read again",
                snap.head.number, snap.head.hash
            ),
        ),
        Read::Ok(_) if snap.head.tag != "finalized" => Check::new(
            Status::Unavailable,
            format!(
                "read at the {} block {}; the endpoint offered no finalized block",
                snap.head.tag, snap.head.number
            ),
        ),
        Read::Ok(_) => {
            let later: Vec<String> = snap
                .writers
                .iter()
                .filter_map(|w| w.count_block.map(|b| format!("{} at block {b}", w.writer)))
                .collect();
            Check::new(
                Status::Pass,
                format!(
                    "every checked entry read at finalized block {} ({}), unchanged after reading{}",
                    snap.head.number,
                    snap.head.hash,
                    if later.is_empty() {
                        "; the registry count at the same block".to_string()
                    } else {
                        format!(
                            "; the registry count read later, where the endpoint keeps state: {}",
                            later.join(", ")
                        )
                    }
                ),
            )
        }
    }
}

pub const LIMITATIONS: &[&str] = &[
    "This checks that the record is complete, unaltered and anchored, as Raeto's reference verifier does. The figures are Raeto's statement of what it saw; QLAYER did not check them against receipts.",
    "Receipt inclusion and completeness were not checked: that needs the owner's receipts export, which stays private.",
    "The genesis statement's lifetime totals are an unanchored claim by Raeto (genesis.anchored is false); they are not verified figures.",
    "Raeto's writers and anchor wallet are the trust roots, pinned from Raeto's documentation and API on 2026-12-12. A current writer list is not proof of who was authorized in the past.",
    "Statements are authorized by Raeto's classical (secp256k1 ECDSA) wallet; nothing here is post-quantum authentication of the record.",
    "This is QLAYER's independent check, not Raeto's issuer signature, and not a solvency, credit or trust assessment.",
];

/// The report for one snapshot. `verifier` names the program and version that ran.
pub fn verify(snap: &Snapshot, verifier: &str) -> Value {
    let a = analyze(snap);
    let sts = sorted_statements(&a);
    let mut corrs = a.corrections.clone();
    corrs.sort_by(|x, y| {
        x.entry
            .block
            .cmp(&y.entry.block)
            .then(x.entry.index.cmp(&y.entry.index))
    });
    let read_ok = a.found.status != Status::Unavailable || !sts.is_empty();
    let (chain, anchors, corrections) = if a.no_record {
        let na = || Check::new(Status::NotApplicable, "no record");
        (na(), na(), na())
    } else if !read_ok {
        let un = || Check::new(Status::Unavailable, "the entries could not be read");
        (un(), un(), un())
    } else {
        (
            chain_check(&sts),
            anchors_check(&sts, snap),
            corrections_check(&sts, &corrs),
        )
    };
    let finality = finality_check(snap);
    let in_scope = [
        &a.found,
        &a.files,
        &a.profile,
        &chain,
        &anchors,
        &corrections,
        &finality,
    ];
    let verdict = if a.no_record {
        Overall::NoRecord
    } else {
        overall(in_scope)
    };
    let genesis = if a.unanchored_genesis {
        Check::new(
            Status::NotChecked,
            "the genesis lifetime totals are an unanchored claim (genesis.anchored is false); not verifiable from the chain",
        )
    } else {
        Check::new(Status::NotApplicable, "no genesis statement decoded")
    };
    let latest = sts.last().map(|s| {
        json!({"seq": s.account()["seq"], "kind": s.account()["kind"], "window": s.account()["window"],
               "feedbackHash": s.entry.hash.to_string(), "tx": s.entry.tx})
    });
    json!({
        "schema": REPORT_SCHEMA,
        "subject": {
            "profile": PROFILE,
            "chainId": CHAIN_ID,
            "agentId": snap.agent_id,
            "reputationRegistry": REPUTATION_REGISTRY,
            "identityRegistry": IDENTITY_REGISTRY,
            "writers": snap.writers.iter().map(|w| lc(&w.writer)).collect::<Vec<_>>(),
            "anchorWallet": ANCHOR_WALLET,
        },
        "source": {
            "chainId": snap.chain_id,
            "rpcHost": snap.rpc_host,
            "block": snap.head.number,
            "blockHash": lc(&snap.head.hash),
            "blockTimestamp": snap.head.timestamp,
            "blockTag": snap.head.tag,
        },
        "verifier": {
            "name": verifier,
            "spec": SPEC_URL,
            "specSha256": SPEC_SHA256,
            "specRetrieved": SPEC_RETRIEVED,
            "referenceVerifier": REFERENCE_VERIFIER_URL,
            "referenceVerifierSha256": REFERENCE_VERIFIER_SHA256,
            "comparableWithReference": ["found", "files", "chain", "anchors", "corrections"],
        },
        "checks": {
            "found": a.found,
            "files": a.files,
            "profile": a.profile,
            "chain": chain,
            "anchors": anchors,
            "corrections": corrections,
            "sourceFinality": finality,
            "genesisTotals": genesis,
            "figures": Check::new(Status::NotChecked, "the figures are Raeto's statement; checking them needs the owner's receipts export"),
            "receiptInclusion": Check::new(Status::NotChecked, "needs the owner's receipts export"),
            "receiptCompleteness": Check::new(Status::NotChecked, "needs the owner's receipts export; inclusion would not prove completeness either"),
        },
        "overall": verdict,
        "statements": sts.iter().map(|s| json!({
            "seq": s.account()["seq"],
            "kind": s.account()["kind"],
            "windowFrom": s.account()["window"]["from"],
            "windowTo": s.account()["window"]["to"],
            "value": s.entry.value.to_string(),
            "feedbackHash": s.entry.hash.to_string(),
            "writer": s.entry.writer,
            "tx": s.entry.tx,
            "block": s.entry.block,
            "blockHash": s.entry.block_hash,
            "logIndex": s.entry.log_index,
        })).collect::<Vec<_>>(),
        "corrections": corrs.iter().map(|c| json!({
            "corrects": {"seq": c.account()["corrects"]["seq"], "hash": c.account()["corrects"]["hash"]},
            "feedbackHash": c.entry.hash.to_string(),
            "tx": c.entry.tx,
            "block": c.entry.block,
            "logIndex": c.entry.log_index,
        })).collect::<Vec<_>>(),
        "latest": latest,
        "limitations": LIMITATIONS,
    })
}

/// The latest statement's feedbackHash and seq, when the record verified for its scope.
pub fn statement_hashes(report: &Value) -> Vec<(u64, String)> {
    report["statements"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| Some((s["seq"].as_u64()?, s["feedbackHash"].as_str()?.to_string())))
        .collect()
}
