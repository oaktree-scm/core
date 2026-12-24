use ed25519_dalek::{Signature as EdSignature, Signer as _, SigningKey as EdSigningKey, Verifier as _, VerifyingKey as EdVerifyingKey};
use ml_dsa::{B32, EncodedSignature, EncodedVerifyingKey, Keypair as _, MlDsa65, Signature as PqSignature, SigningKey as PqSigningKey, VerifyingKey as PqVerifyingKey};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use zeroize::{ZeroizeOnDrop, Zeroizing};
use crate::hash::{HashDomain, constant_time_eq, hash_chunks};
use crate::{CryptoError, fill_random};

const TRANSCRIPT_PREFIX: &[u8] = b"OAKTREE-HYBRID-PQ-SIG-V1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HybridPublicKey {
    #[serde(with = "crate::encoding::key_id")]
    #[schemars(with = "String")]
    pub key_id: [u8; 16],
    #[serde(with = "crate::encoding")]
    #[schemars(with = "String")]
    pub ed25519: [u8; 32],
    #[serde(with = "crate::encoding")]
    #[schemars(with = "String")]
    pub ml_dsa_65: Vec<u8>,
}

impl HybridPublicKey {
    pub fn compute_key_id(ed25519: &[u8; 32], ml_dsa_65: &[u8]) -> [u8; 16] {
        let digest = hash_chunks(HashDomain::KeyId, &[ed25519.as_slice(), ml_dsa_65]);
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest.as_bytes()[..16]);
        out
    }

    pub fn key_id_hex(&self) -> String {
        hex::encode(self.key_id)
    }

    pub fn verify(
        &self,
        domain_tag: &[u8],
        message: &[u8],
        signature: &HybridSignature,
    ) -> Result<(), CryptoError> {
        let expected_id = Self::compute_key_id(&self.ed25519, &self.ml_dsa_65);
        let id_ok = constant_time_eq(&self.key_id, &expected_id)
            && constant_time_eq(&self.key_id, &signature.key_id);

        let transcript = build_transcript(&self.key_id, domain_tag, message);

        let ed_ok = match (
            EdVerifyingKey::from_bytes(&self.ed25519),
            <[u8; 64]>::try_from(signature.ed25519_sig.as_slice()),
        ) {
            (Ok(vk), Ok(sig_arr)) => {
                let sig = EdSignature::from_bytes(&sig_arr);
                vk.verify_strict(&transcript, &sig).is_ok()
            }
            _ => false,
        };

        let pq_ok = verify_ml_dsa(&self.ml_dsa_65, &transcript, &signature.ml_dsa_65_sig);

        if id_ok && ed_ok && pq_ok {
            Ok(())
        } else if !id_ok {
            Err(CryptoError::KeyIdMismatch)
        } else {
            Err(CryptoError::SignatureVerificationFailed)
        }
    }
}

fn verify_ml_dsa(pk_bytes: &[u8], transcript: &[u8], sig_bytes: &[u8]) -> bool {
    let Ok(enc_vk) = EncodedVerifyingKey::<MlDsa65>::try_from(pk_bytes) else {
        return false;
    };
    let vk = PqVerifyingKey::<MlDsa65>::decode(&enc_vk);
    let Ok(enc_sig) = EncodedSignature::<MlDsa65>::try_from(sig_bytes) else {
        return false;
    };
    let Some(sig) = PqSignature::<MlDsa65>::decode(&enc_sig) else {
        return false;
    };
    vk.verify(transcript, &sig).is_ok()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HybridSignature {
    #[serde(with = "crate::encoding::key_id")]
    #[schemars(with = "String")]
    pub key_id: [u8; 16],
    #[serde(with = "crate::encoding")]
    #[schemars(with = "String")]
    pub ed25519_sig: Vec<u8>,
    #[serde(with = "crate::encoding")]
    #[schemars(with = "String")]
    pub ml_dsa_65_sig: Vec<u8>,
}

#[derive(ZeroizeOnDrop)]
pub struct HybridKeypair {
    ed25519_seed: [u8; 32],
    ml_dsa_seed: [u8; 32],
    #[zeroize(skip)]
    public: OnceLock<HybridPublicKey>,
}

impl HybridKeypair {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut ed25519_seed = [0u8; 32];
        let mut ml_dsa_seed = [0u8; 32];
        fill_random(&mut ed25519_seed)?;
        fill_random(&mut ml_dsa_seed)?;
        Ok(Self {
            ed25519_seed,
            ml_dsa_seed,
            public: OnceLock::new(),
        })
    }

    pub fn from_seed_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != 64 {
            return Err(CryptoError::InvalidSecretKey);
        }
        let mut ed25519_seed = [0u8; 32];
        let mut ml_dsa_seed = [0u8; 32];
        ed25519_seed.copy_from_slice(&bytes[..32]);
        ml_dsa_seed.copy_from_slice(&bytes[32..64]);
        Ok(Self {
            ed25519_seed,
            ml_dsa_seed,
            public: OnceLock::new(),
        })
    }

    pub fn from_hex(text: &str) -> Result<Self, CryptoError> {
        let seed = hex::decode(text.trim()).map_err(|_| CryptoError::InvalidSecretKey)?;
        Self::from_seed_bytes(&Zeroizing::new(seed))
    }

    pub fn to_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(self.export_seed_bytes()))
    }

    pub fn export_seed_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&self.ed25519_seed);
        out[32..64].copy_from_slice(&self.ml_dsa_seed);
        out
    }

    pub fn public_key(&self) -> HybridPublicKey {
        self.public.get_or_init(|| self.derive_public_key()).clone()
    }

    fn derive_public_key(&self) -> HybridPublicKey {
        let ed_sk = EdSigningKey::from_bytes(&self.ed25519_seed);
        let ed_pk = ed_sk.verifying_key().to_bytes();
        let pq_seed = B32::from(self.ml_dsa_seed);
        let pq_sk = PqSigningKey::<MlDsa65>::from_seed(&pq_seed);
        let pq_pk_enc = pq_sk.verifying_key().encode();
        let pq_pk = pq_pk_enc.as_slice().to_vec();
        let key_id = HybridPublicKey::compute_key_id(&ed_pk, &pq_pk);
        HybridPublicKey {
            key_id,
            ed25519: ed_pk,
            ml_dsa_65: pq_pk,
        }
    }

    pub fn sign(&self, domain_tag: &[u8], message: &[u8]) -> HybridSignature {
        let pubkey = self.public_key();
        let transcript = build_transcript(&pubkey.key_id, domain_tag, message);
        let ed_sk = EdSigningKey::from_bytes(&self.ed25519_seed);
        let ed_sig = ed_sk.sign(&transcript).to_bytes().to_vec();

        let pq_seed = B32::from(self.ml_dsa_seed);
        let pq_sk = PqSigningKey::<MlDsa65>::from_seed(&pq_seed);
        let pq_sig = pq_sk.sign(&transcript).encode();

        HybridSignature {
            key_id: pubkey.key_id,
            ed25519_sig: ed_sig,
            ml_dsa_65_sig: pq_sig.as_slice().to_vec(),
        }
    }
}

fn build_transcript(key_id: &[u8; 16], domain_tag: &[u8], message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        TRANSCRIPT_PREFIX.len() + 16 + 8 + domain_tag.len() + 8 + message.len(),
    );
    out.extend_from_slice(TRANSCRIPT_PREFIX);
    out.extend_from_slice(key_id);
    out.extend_from_slice(&(domain_tag.len() as u64).to_le_bytes());
    out.extend_from_slice(domain_tag);
    out.extend_from_slice(&(message.len() as u64).to_le_bytes());
    out.extend_from_slice(message);
    out
}
