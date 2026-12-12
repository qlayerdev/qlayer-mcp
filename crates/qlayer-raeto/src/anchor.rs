//! Raeto's hourly receipts anchors (profile §7).
//!
//! Every UTC hour with receipts, Raeto posts a transaction from its anchor wallet to itself
//! whose data is exactly 88 bytes:
//! `"RAETO-RCPT-1"` (12) | epoch uint64 | count uint32 | root bytes32 | prevRoot bytes32,
//! with epoch = floor(unix seconds / 3600).
use alloy::primitives::B256;

pub const MAGIC: &[u8; 12] = b"RAETO-RCPT-1";
pub const LEN: usize = 88;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub epoch: u64,
    pub count: u32,
    pub root: B256,
    pub prev_root: B256,
}

/// Parses anchor transaction data, or `None` if it is not an anchor.
pub fn parse(data: &[u8]) -> Option<Anchor> {
    if data.len() != LEN || &data[..12] != MAGIC {
        return None;
    }
    Some(Anchor {
        epoch: u64::from_be_bytes(data[12..20].try_into().ok()?),
        count: u32::from_be_bytes(data[20..24].try_into().ok()?),
        root: B256::from_slice(&data[24..56]),
        prev_root: B256::from_slice(&data[56..88]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn encode(a: &Anchor) -> Vec<u8> {
        let mut d = MAGIC.to_vec();
        d.extend(a.epoch.to_be_bytes());
        d.extend(a.count.to_be_bytes());
        d.extend(a.root.as_slice());
        d.extend(a.prev_root.as_slice());
        d
    }

    #[test]
    fn round_trip_and_refusals() {
        let a = Anchor {
            epoch: 498_515,
            count: 42,
            root: B256::repeat_byte(0x1c),
            prev_root: B256::repeat_byte(0x0b),
        };
        let d = encode(&a);
        assert_eq!(parse(&d), Some(a));
        assert_eq!(parse(&d[..87]), None);
        let mut longer = d.clone();
        longer.push(0);
        assert_eq!(parse(&longer), None);
        let mut wrong = d;
        wrong[0] = b'X';
        assert_eq!(parse(&wrong), None);
    }
}
