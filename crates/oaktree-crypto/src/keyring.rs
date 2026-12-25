use crate::{
    CryptoError, HybridKemKeypair, HybridKemPublicKey, HybridKeypair, HybridPublicKey,
    HybridSignature, Jwk, JwkSet, JwtSigner, ObjectId,
    aead_open_dek, aead_seal_dek, fill_random, keyed_mac,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, RwLock};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const SEAL_CONTEXT: &str = "oaktree.keyring.v1";

#[derive(ZeroizeOnDrop)]
pub struct RootKey([u8; 32]);

impl RootKey {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut raw = [0u8; 32];
        fill_random(&mut raw)?;
        Ok(Self(raw))
    }

    pub fn from_hex(text: &str) -> Result<Self, CryptoError> {
        let mut raw = [0u8; 32];
        hex::decode_to_slice(text.trim(), &mut raw).map_err(|_| CryptoError::InvalidSecretKey)?;
        Ok(Self(raw))
    }

    pub fn fingerprint(&self, data: &[u8]) -> ObjectId {
        ObjectId::from_bytes(keyed_mac(&self.0, data))
    }

    pub fn to_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(self.0))
    }
}

pub struct KeySet {
    pub id: u64,
    pub created_at_ns: i64,
    pub distrusted: bool,
    pub signer: HybridKeypair,
    pub tokens: JwtSigner,
    pub vault: HybridKemKeypair,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct Secrets {
    signer: Vec<u8>,
    tokens: Vec<u8>,
    vault_x25519: [u8; 32],
    vault_ml_kem: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SealedKeySet {
    pub id: u64,
    pub created_at_ns: i64,
    pub signer: HybridPublicKey,
    pub vault: HybridKemPublicKey,
    pub tokens: Jwk,
    pub distrusted: bool,
    nonce: [u8; 12],
    #[serde(with = "crate::encoding")]
    #[schemars(with = "String")]
    secrets: Vec<u8>,
}

fn context(id: u64, created_at_ns: i64) -> Vec<u8> {
    format!("{SEAL_CONTEXT}:{id}:{created_at_ns}").into_bytes()
}

impl KeySet {
    pub fn generate(id: u64, now_ns: i64) -> Result<Self, CryptoError> {
        Ok(Self {
            id,
            created_at_ns: now_ns,
            distrusted: false,
            signer: HybridKeypair::generate()?,
            tokens: JwtSigner::generate()?,
            vault: HybridKemKeypair::generate()?,
        })
    }

    pub fn seal(&self, root: &RootKey) -> Result<SealedKeySet, CryptoError> {
        let (vault_x25519, vault_ml_kem) = self.vault.export_secret_parts();
        let secrets = Secrets {
            signer: self.signer.export_seed_bytes().to_vec(),
            tokens: self.tokens.as_pkcs8().to_vec(),
            vault_x25519,
            vault_ml_kem,
        };
        let plain =
            Zeroizing::new(serde_json::to_vec(&secrets).map_err(|_| CryptoError::InvalidSecretKey)?);
        let (nonce, sealed) =
            aead_seal_dek(&root.0, &context(self.id, self.created_at_ns), &plain)?;
        Ok(SealedKeySet {
            id: self.id,
            created_at_ns: self.created_at_ns,
            signer: self.signer.public_key(),
            vault: self.vault.public_key().clone(),
            tokens: self.tokens.jwk(),
            distrusted: self.distrusted,
            nonce,
            secrets: sealed,
        })
    }
}

impl SealedKeySet {
    pub fn open(&self, root: &RootKey) -> Result<KeySet, CryptoError> {
        let aad = context(self.id, self.created_at_ns);
        let plain = Zeroizing::new(aead_open_dek(&root.0, &self.nonce, &aad, &self.secrets)?);
        let secrets: Secrets =
            serde_json::from_slice(&plain).map_err(|_| CryptoError::InvalidSecretKey)?;
        Ok(KeySet {
            id: self.id,
            created_at_ns: self.created_at_ns,
            distrusted: self.distrusted,
            signer: HybridKeypair::from_seed_bytes(&secrets.signer)?,
            tokens: JwtSigner::from_pkcs8(&secrets.tokens)?,
            vault: HybridKemKeypair::from_secret_parts(
                secrets.vault_x25519,
                secrets.vault_ml_kem.clone(),
            )?,
        })
    }
}

pub struct KeyRing {
    sets: RwLock<Arc<[Arc<KeySet>]>>,
}

impl KeyRing {
    pub fn new(sets: Vec<Arc<KeySet>>) -> Result<Self, CryptoError> {
        let ring = Self {
            sets: RwLock::new(Arc::from([])),
        };
        ring.replace(sets)?;
        Ok(ring)
    }

    pub fn replace(&self, mut sets: Vec<Arc<KeySet>>) -> Result<(), CryptoError> {
        sets.sort_by_key(|set| std::cmp::Reverse(set.id));
        if sets.first().is_none_or(|newest| newest.distrusted) {
            return Err(CryptoError::InvalidSecretKey);
        }
        *self.sets.write().unwrap_or_else(|e| e.into_inner()) = Arc::from(sets);
        Ok(())
    }

    pub fn sets(&self) -> Arc<[Arc<KeySet>]> {
        Arc::clone(&self.sets.read().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn trusted(&self) -> impl Iterator<Item = Arc<KeySet>> {
        let sets = self.sets();
        (0..sets.len())
            .map(move |index| Arc::clone(&sets[index]))
            .filter(|set| !set.distrusted)
    }

    pub fn current(&self) -> Arc<KeySet> {
        Arc::clone(&self.sets()[0])
    }

    pub fn public_key(&self) -> HybridPublicKey {
        self.current().signer.public_key()
    }

    pub fn trusted_signer(&self, key_id: &[u8; 16]) -> Option<Arc<KeySet>> {
        self.trusted().find(|set| set.signer.public_key().key_id == *key_id)
    }

    pub fn public_key_by_id(&self, key_id: &[u8; 16]) -> Option<HybridPublicKey> {
        self.trusted_signer(key_id).map(|set| set.signer.public_key())
    }

    pub fn sign(&self, domain: &[u8], message: &[u8]) -> HybridSignature {
        self.current().signer.sign(domain, message)
    }

    pub fn verify(
        &self,
        domain: &[u8],
        message: &[u8],
        signature: &HybridSignature,
    ) -> Result<(), CryptoError> {
        self.public_key_by_id(&signature.key_id)
            .ok_or(CryptoError::SignatureVerificationFailed)?
            .verify(domain, message, signature)
    }

    pub fn vault_by_id(&self, key_id: &[u8; 16]) -> Option<Arc<KeySet>> {
        self.sets()
            .iter()
            .find(|set| set.vault.public_key().key_id == *key_id)
            .cloned()
    }

    pub fn token_keys(&self) -> JwkSet {
        JwkSet {
            keys: self.trusted().map(|set| set.tokens.jwk()).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sealed_key_set_opens_only_with_its_root_key() -> Result<(), CryptoError> {
        let root = RootKey::generate()?;
        let set = KeySet::generate(7, 1)?;
        let sealed = set.seal(&root)?;
        let opened = sealed.open(&RootKey::from_hex(&root.to_hex())?)?;
        assert_eq!(opened.signer.public_key(), set.signer.public_key());
        assert_eq!(opened.vault.public_key(), set.vault.public_key());
        assert_eq!(opened.tokens.jwk(), set.tokens.jwk());
        assert!(sealed.open(&RootKey::generate()?).is_err());
        let moved = SealedKeySet { id: 8, ..sealed };
        assert!(moved.open(&root).is_err());
        Ok(())
    }

    #[test]
    fn older_signatures_stay_valid_after_a_rotation() -> Result<(), CryptoError> {
        let ring = KeyRing::new(vec![Arc::new(KeySet::generate(1, 0)?)])?;
        let old = ring.sign(b"test", b"message");
        let mut sets = ring.sets().to_vec();
        sets.push(Arc::new(KeySet::generate(2, 1)?));
        ring.replace(sets)?;
        assert_eq!(ring.current().id, 2);
        ring.verify(b"test", b"message", &old)?;
        ring.verify(b"test", b"message", &ring.sign(b"test", b"message"))?;
        ring.replace(vec![ring.current()])?;
        assert!(ring.verify(b"test", b"message", &old).is_err());
        Ok(())
    }
}
