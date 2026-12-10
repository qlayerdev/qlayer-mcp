//! The native provider, reached only through `qlayer-crypto-worker`.
//!
//! The read service uses a narrow wrapper: capabilities, verification, and the fixed
//! benchmark and tamper suites on throw-away in-memory keys. It has no keystore operation,
//! so it cannot open a stored key; it does not know where the keystore is.
use qlayer_crypto::client::WorkerClient;
use qlayer_crypto::{Capabilities, CryptoError, CryptoProvider, VerificationOutcome};
use qlayer_proof::{SigOutcome, SignatureVerifier};
use qlayer_types::AlgorithmId;
use serde_json::{Value, json};
use std::path::Path;
use std::time::{Duration, Instant};

pub struct ReadProvider {
    worker: WorkerClient,
}

impl ReadProvider {
    pub fn start(path: &Path, timeout: Duration) -> Result<Self, CryptoError> {
        let mut worker = WorkerClient::spawn(path)?;
        worker.timeout = timeout;
        Ok(Self { worker })
    }

    pub fn capabilities(&mut self) -> Result<Capabilities, CryptoError> {
        self.worker.capabilities()
    }

    pub fn verify(&mut self, alg: AlgorithmId, pk: &[u8], msg: &[u8], sig: &[u8]) -> SigOutcome {
        match self.worker.verify(alg, pk, msg, sig) {
            Ok(VerificationOutcome::Valid) => SigOutcome::Valid,
            Ok(VerificationOutcome::Invalid) => SigOutcome::Invalid,
            Err(CryptoError::KeyMismatch) => SigOutcome::KeyMismatch,
            Err(CryptoError::Malformed(_)) | Err(CryptoError::Unsupported) => SigOutcome::Malformed,
            Err(_) => SigOutcome::Unavailable,
        }
    }

    /// Fixed suite `sign-verify-v1`: keygen, sign and verify timings on this machine.
    pub fn bench(&mut self, iterations: usize) -> Result<Value, CryptoError> {
        let msg = vec![0x5au8; 512];
        let mut rows = vec![];
        for alg in AlgorithmId::ALL {
            let (mut kg, mut sg, mut vf) = (vec![], vec![], vec![]);
            let (mut pk_len, mut sig_len) = (0, 0);
            for _ in 0..iterations {
                let t = Instant::now();
                let k = self.worker.generate_key_pair(alg)?;
                kg.push(t.elapsed());
                let pk = self.worker.public_key(k)?;
                let t = Instant::now();
                let s = self.worker.sign(k, &msg)?;
                sg.push(t.elapsed());
                let t = Instant::now();
                let v = self.worker.verify(alg, &pk, &msg, &s)?;
                vf.push(t.elapsed());
                self.worker.destroy_key(k)?;
                if v != VerificationOutcome::Valid {
                    return Err(CryptoError::Internal(
                        "benchmark signature did not verify".into(),
                    ));
                }
                (pk_len, sig_len) = (pk.len(), s.len());
            }
            let stat = |v: &mut Vec<Duration>| {
                v.sort();
                let ms = |d: Duration| (d.as_secs_f64() * 1e6).round() / 1e3;
                json!({"medianMs": ms(v[v.len() / 2]), "maxMs": ms(v[v.len() - 1])})
            };
            rows.push(json!({
                "algorithm": alg.as_str(),
                "keygen": stat(&mut kg), "sign": stat(&mut sg), "verify": stat(&mut vf),
                "publicKeyBytes": pk_len, "signatureContainerBytes": sig_len,
            }));
        }
        Ok(json!({"iterations": iterations, "messageBytes": msg.len(), "results": rows}))
    }

    /// Fixed suite `tamper-v1`: an owned fixture is signed with a throw-away key, then the
    /// message, the signature and the key are each changed and must be rejected.
    pub fn tamper(&mut self) -> Result<Value, CryptoError> {
        let fixture = b"QLAYER tamper fixture v1: owned test bytes, not a claim".to_vec();
        let mut rows = vec![];
        for alg in AlgorithmId::ALL {
            let k = self.worker.generate_key_pair(alg)?;
            let pk = self.worker.public_key(k)?;
            let sig = self.worker.sign(k, &fixture)?;
            let other = self.worker.generate_key_pair(alg)?;
            let other_pk = self.worker.public_key(other)?;
            self.worker.destroy_key(k)?;
            self.worker.destroy_key(other)?;
            let mut msg2 = fixture.clone();
            msg2[0] ^= 1;
            let mut sig2 = sig.clone();
            let last = sig2.len() - 1;
            sig2[last] ^= 1;
            let outcome = |o: SigOutcome| format!("{o:?}").to_lowercase();
            let genuine = self.verify(alg, &pk, &fixture, &sig);
            let msg_changed = self.verify(alg, &pk, &msg2, &sig);
            let sig_changed = self.verify(alg, &pk, &fixture, &sig2);
            let wrong_key = self.verify(alg, &other_pk, &fixture, &sig);
            let rejected = |o: SigOutcome| {
                matches!(
                    o,
                    SigOutcome::Invalid | SigOutcome::Malformed | SigOutcome::KeyMismatch
                )
            };
            let pass = genuine == SigOutcome::Valid
                && rejected(msg_changed)
                && rejected(sig_changed)
                && rejected(wrong_key);
            rows.push(json!({
                "algorithm": alg.as_str(),
                "genuine": outcome(genuine),
                "messageChanged": outcome(msg_changed),
                "signatureChanged": outcome(sig_changed),
                "wrongKey": outcome(wrong_key),
                "pass": pass,
            }));
        }
        Ok(json!({"fixtureBytes": fixture.len(), "results": rows}))
    }
}

impl SignatureVerifier for ReadProvider {
    fn verify(&mut self, alg: AlgorithmId, pk: &[u8], msg: &[u8], sig: &[u8]) -> SigOutcome {
        ReadProvider::verify(self, alg, pk, msg, sig)
    }
}

/// A verifier for when the worker could not be started: every signature is unavailable.
pub struct Unavailable;
impl SignatureVerifier for Unavailable {
    fn verify(&mut self, _: AlgorithmId, _: &[u8], _: &[u8], _: &[u8]) -> SigOutcome {
        SigOutcome::Unavailable
    }
}
