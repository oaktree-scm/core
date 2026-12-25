use aws_lc_rs::signature::{KeyPair as _, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey};
use ed25519_dalek::{Signature as EdSignature, Signer as _, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};
use zeroize::Zeroizing;
use crate::hash::{HashDomain, constant_time_eq, hash_chunks};
use crate::{CryptoError, fill_random};

const ML_DSA_65_KEY: usize = 1952;
const TRANSCRIPT_PREFIX: &[u8] = b"OAKTREE-HYBRID-PQ-SIG-V1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HybridPublicKey {
    #[serde(with = "crate::encoding::key_id")]
    #[schemars(with = "String")]
    pub key_id: [u8; 16],
    #[serde(with = "crate::encoding")]
    #[schemars(with = "String")]
    pub ed25519: [u8; 32],
    #[serde(serialize_with = "crate::encoding::serialize", deserialize_with = "ml_dsa_65_key")]
    #[schemars(with = "String")]
    pub ml_dsa_65: Vec<u8>,
}

fn ml_dsa_65_key<'de, D: Deserializer<'de>>(input: D) -> Result<Vec<u8>, D::Error> {
    let key: Box<[u8; ML_DSA_65_KEY]> = crate::encoding::deserialize(input)?;
    Ok(key.to_vec())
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

        let pq_ok = UnparsedPublicKey::new(&ML_DSA_65, &self.ml_dsa_65)
            .verify(&transcript, &signature.ml_dsa_65_sig)
            .is_ok();

        if id_ok && ed_ok && pq_ok {
            Ok(())
        } else if !id_ok {
            Err(CryptoError::KeyIdMismatch)
        } else {
            Err(CryptoError::SignatureVerificationFailed)
        }
    }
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

pub struct HybridKeypair {
    seed: Zeroizing<[u8; 64]>,
    ed25519: EdSigningKey,
    ml_dsa: PqdsaKeyPair,
    public: HybridPublicKey,
}

impl HybridKeypair {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut seed = Zeroizing::new([0u8; 64]);
        fill_random(seed.as_mut_slice())?;
        Self::from_seed(seed)
    }

    pub fn from_seed_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let seed = <[u8; 64]>::try_from(bytes).map_err(|_| CryptoError::InvalidSecretKey)?;
        Self::from_seed(Zeroizing::new(seed))
    }

    fn from_seed(seed: Zeroizing<[u8; 64]>) -> Result<Self, CryptoError> {
        let (own, ml_dsa_seed) =
            seed.split_first_chunk::<32>().ok_or(CryptoError::InvalidSecretKey)?;
        let ed25519 = EdSigningKey::from_bytes(own);
        let ml_dsa = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, ml_dsa_seed)
            .map_err(|_| CryptoError::InvalidSecretKey)?;
        let ed25519_public = ed25519.verifying_key().to_bytes();
        let ml_dsa_public = ml_dsa.public_key().as_ref().to_vec();
        Ok(Self {
            public: HybridPublicKey {
                key_id: HybridPublicKey::compute_key_id(&ed25519_public, &ml_dsa_public),
                ed25519: ed25519_public,
                ml_dsa_65: ml_dsa_public,
            },
            seed,
            ed25519,
            ml_dsa,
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
        *self.seed
    }

    pub fn public_key(&self) -> HybridPublicKey {
        self.public.clone()
    }

    pub fn sign(&self, domain_tag: &[u8], message: &[u8]) -> HybridSignature {
        let transcript = build_transcript(&self.public.key_id, domain_tag, message);
        let mut ml_dsa_65_sig = vec![0; ML_DSA_65_SIGNING.signature_len()];
        let signed = self.ml_dsa.sign(&transcript, &mut ml_dsa_65_sig).unwrap_or(0);
        ml_dsa_65_sig.truncate(signed);
        HybridSignature {
            key_id: self.public.key_id,
            ed25519_sig: self.ed25519.sign(&transcript).to_bytes().to_vec(),
            ml_dsa_65_sig,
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

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{
        B32, EncodedSignature, EncodedVerifyingKey, Keypair as _, MlDsa65, Signature, SigningKey,
        Verifier as _, VerifyingKey,
    };

    #[test]
    fn another_implementation_of_the_standard_agrees() -> Result<(), CryptoError> {
        for start in 0..8u8 {
            let seed: Vec<u8> = (0..64).map(|at| start.wrapping_mul(31).wrapping_add(at)).collect();
            let own = HybridKeypair::from_seed_bytes(&seed)?;
            let pq_seed =
                B32::try_from(&seed[32..]).map_err(|_| CryptoError::InvalidSecretKey)?;
            let other = SigningKey::<MlDsa65>::from_seed(&pq_seed);
            assert_eq!(other.verifying_key().encode().as_slice(), own.public.ml_dsa_65);

            let transcript = build_transcript(&own.public.key_id, b"test", &seed);
            let mut signature = own.sign(b"test", &seed);
            let encoded = EncodedSignature::<MlDsa65>::try_from(&signature.ml_dsa_65_sig[..])
                .map_err(|_| CryptoError::InvalidSignature)?;
            let decoded =
                Signature::<MlDsa65>::decode(&encoded).ok_or(CryptoError::InvalidSignature)?;
            let public = EncodedVerifyingKey::<MlDsa65>::try_from(&own.public.ml_dsa_65[..])
                .map_err(|_| CryptoError::InvalidPublicKey)?;
            assert!(VerifyingKey::<MlDsa65>::decode(&public).verify(&transcript, &decoded).is_ok());

            signature.ml_dsa_65_sig = other.sign(&transcript).encode().as_slice().to_vec();
            own.public.verify(b"test", &seed, &signature)?;
        }
        Ok(())
    }

    #[test]
    fn both_halves_have_to_be_right() -> Result<(), CryptoError> {
        let own = HybridKeypair::generate()?;
        let whole = own.sign(b"test", b"message");
        own.public.verify(b"test", b"message", &whole)?;
        for change in [
            |signature: &mut HybridSignature| signature.ml_dsa_65_sig[100] ^= 1,
            |signature: &mut HybridSignature| signature.ml_dsa_65_sig.clear(),
            |signature: &mut HybridSignature| signature.ed25519_sig[10] ^= 1,
            |signature: &mut HybridSignature| signature.ed25519_sig.clear(),
            |signature: &mut HybridSignature| signature.key_id[0] ^= 1,
        ] {
            let mut damaged = whole.clone();
            change(&mut damaged);
            assert!(own.public.verify(b"test", b"message", &damaged).is_err());
        }
        assert!(own.public.verify(b"other", b"message", &whole).is_err());
        Ok(())
    }
}
