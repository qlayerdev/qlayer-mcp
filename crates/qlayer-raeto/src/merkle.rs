//! Receipt hashing and Merkle inclusion as the profile states them (§7).
//!
//! What is specified, and implemented here:
//! * a receipt's `h` is keccak256 of the canonical JSON of the receipt without `h`;
//! * the leaves of an hour are keccak256(h);
//! * pairs are hashed sorted, compatible with OpenZeppelin `MerkleProof`, so an inclusion
//!   proof verifies by folding sorted pairs from the leaf up.
//!
//! What is not specified, and so not implemented: how a tree with an odd number of nodes is
//! built (the root of a whole hour cannot be recomputed from its leaves without it), the
//! layout of an owner's export (`GET /v1/receipts/export`) and how a proof is carried in it.
//! Until a genuine export is available, nothing here is exposed as a tool: these functions
//! are tested on synthetic data only.
use crate::canonical::{CanonicalError, canonical};
use alloy::primitives::{B256, keccak256};
use serde_json::Value;

/// keccak256 of the canonical JSON of the receipt without its `h` field.
pub fn receipt_hash(receipt: &Value) -> Result<B256, CanonicalError> {
    let mut r = receipt.clone();
    if let Some(m) = r.as_object_mut() {
        m.remove("h");
    }
    Ok(keccak256(canonical(&r)?))
}

/// The leaf of a receipt in its hour's tree.
pub fn leaf(h: B256) -> B256 {
    keccak256(h)
}

/// keccak256 of the two nodes, smaller first (OpenZeppelin `Hashes.commutativeKeccak256`).
pub fn pair(a: B256, b: B256) -> B256 {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(lo.as_slice());
    buf[32..].copy_from_slice(hi.as_slice());
    keccak256(buf)
}

/// OpenZeppelin `MerkleProof.processProof`.
pub fn process_proof(leaf: B256, proof: &[B256]) -> B256 {
    proof
        .iter()
        .fold(leaf, |node, sibling| pair(node, *sibling))
}

pub fn verify_proof(leaf: B256, proof: &[B256], root: B256) -> bool {
    process_proof(leaf, proof) == root
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn inclusion_and_tampering() {
        // A synthetic four-leaf tree; every pair is hashed sorted, so sibling order is free.
        let hs: Vec<B256> = (1u8..=4).map(B256::repeat_byte).collect();
        let l: Vec<B256> = hs.iter().map(|h| leaf(*h)).collect();
        let (n01, n23) = (pair(l[0], l[1]), pair(l[2], l[3]));
        let root = pair(n01, n23);
        assert!(verify_proof(l[2], &[l[3], n01], root));
        assert_eq!(pair(l[2], l[3]), pair(l[3], l[2]));
        assert!(verify_proof(l[0], &[l[1], n23], root));
        // A changed leaf, sibling or root fails; a receipt hash used as a leaf fails.
        assert!(!verify_proof(
            leaf(B256::repeat_byte(9)),
            &[l[3], n01],
            root
        ));
        assert!(!verify_proof(l[2], &[l[2], n01], root));
        assert!(!verify_proof(l[2], &[l[3], n01], n01));
        assert!(!verify_proof(hs[2], &[l[3], n01], root));
    }

    #[test]
    fn receipt_hash_ignores_h_only() {
        let r = json!({"seq": 7, "amount": "1000", "prev": "0xab", "h": "0x00"});
        let without = json!({"amount": "1000", "prev": "0xab", "seq": 7});
        assert_eq!(
            receipt_hash(&r).unwrap(),
            keccak256(canonical(&without).unwrap())
        );
        let changed = json!({"seq": 7, "amount": "1001", "prev": "0xab", "h": "0x00"});
        assert_ne!(receipt_hash(&r).unwrap(), receipt_hash(&changed).unwrap());
        assert!(receipt_hash(&json!({"amount": 1.5})).is_err());
    }
}
