use aws_lc_rs::kem::{Ciphertext as KemCiphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::SimpleHkdf;
use serde::{Deserialize, Serialize};
use sha3::Sha3_256;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use schemars::JsonSchema;
use zeroize::{Zeroize, ZeroizeOnDrop};
use crate::hash::{HashDomain, constant_time_eq, hash_chunks, hash_domain};
use crate::{CryptoError, fill_random};

const KEM_INFO_PREFIX: &[u8] = b"OAKTREE-HYBRID-PQ-KEM-V1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HybridKemPublicKey {
    #[serde(with = "crate::encoding::key_id")]
    #[schemars(with = "String")]
    pub key_id: [u8; 16],
    #[serde(with = "crate::encoding")]
    #[schemars(with = "String")]
    pub x25519_pub: [u8; 32],
    #[serde(with = "crate::encoding")]
    #[schemars(with = "String")]
    pub ml_kem_768_ek: Vec<u8>,
}

impl HybridKemPublicKey {
    pub fn compute_key_id(x25519_pub: &[u8; 32], ml_kem_768_ek: &[u8]) -> [u8; 16] {
        let digest = hash_chunks(HashDomain::KeyId, &[x25519_pub.as_slice(), ml_kem_768_ek]);
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest.as_bytes()[..16]);
        id
    }

    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<SealedEnvelope, CryptoError> {
        let mut eph_bytes = [0u8; 32];
        fill_random(&mut eph_bytes)?;
        let eph_sk = X25519Secret::from(eph_bytes);
        eph_bytes.zeroize();
        let eph_pk = X25519Public::from(&eph_sk);
        let recipient_x = X25519Public::from(self.x25519_pub);
        let x_shared = eph_sk.diffie_hellman(&recipient_x);
        if constant_time_eq(x_shared.as_bytes(), &[0u8; 32]) {
            return Err(CryptoError::KemFailure);
        }

        let ek = EncapsulationKey::new(&ML_KEM_768, &self.ml_kem_768_ek)
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let (kem_ct, kem_ss) = ek.encapsulate().map_err(|_| CryptoError::KemFailure)?;
        let kem_ct_bytes = kem_ct.as_ref().to_vec();

        let (key_bytes, nonce_bytes) = derive_aead_material(
            x_shared.as_bytes(),
            kem_ss.as_ref(),
            eph_pk.as_bytes(),
            &self.x25519_pub,
            &kem_ct_bytes,
            &self.ml_kem_768_ek,
            aad,
        )?;

        let cipher = ChaCha20Poly1305::new(&Key::from(key_bytes));
        let ciphertext = cipher
            .encrypt(
                &Nonce::from(nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::AeadFailure)?;

        Ok(SealedEnvelope {
            recipient_key_id: self.key_id,
            ephemeral_x25519: *eph_pk.as_bytes(),
            ml_kem_768_ct: kem_ct_bytes,
            ciphertext,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SealedEnvelope {
    #[serde(with = "crate::encoding::key_id")]
    #[schemars(with = "String")]
    pub recipient_key_id: [u8; 16],
    #[serde(with = "crate::encoding")]
    #[schemars(with = "String")]
    pub ephemeral_x25519: [u8; 32],
    #[serde(with = "crate::encoding")]
    #[schemars(with = "String")]
    pub ml_kem_768_ct: Vec<u8>,
    #[serde(with = "crate::encoding")]
    #[schemars(with = "String")]
    pub ciphertext: Vec<u8>,
}

#[derive(ZeroizeOnDrop)]
pub struct HybridKemKeypair {
    x25519_secret: [u8; 32],
    ml_kem_dk_bytes: Vec<u8>,
    #[zeroize(skip)]
    public: HybridKemPublicKey,
}

impl HybridKemKeypair {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut x25519_secret = [0u8; 32];
        fill_random(&mut x25519_secret)?;
        let x_sk = X25519Secret::from(x25519_secret);
        let x_pk = X25519Public::from(&x_sk);

        let dk = DecapsulationKey::generate(&ML_KEM_768).map_err(|_| CryptoError::Entropy)?;
        let ek = dk.encapsulation_key().map_err(|_| CryptoError::KemFailure)?;
        let ek_bytes = ek.key_bytes().map_err(|_| CryptoError::KemFailure)?;
        let dk_bytes = dk.key_bytes().map_err(|_| CryptoError::KemFailure)?;
        let ml_kem_768_ek = ek_bytes.as_ref().to_vec();
        let ml_kem_dk_bytes = dk_bytes.as_ref().to_vec();
        let x25519_pub = *x_pk.as_bytes();
        let key_id = HybridKemPublicKey::compute_key_id(&x25519_pub, &ml_kem_768_ek);

        Ok(Self {
            x25519_secret,
            ml_kem_dk_bytes,
            public: HybridKemPublicKey {
                key_id,
                x25519_pub,
                ml_kem_768_ek,
            },
        })
    }

    pub fn from_secret_parts(x25519_secret: [u8; 32], ml_kem_dk_bytes: Vec<u8>) -> Result<Self, CryptoError> {
        let x_sk = X25519Secret::from(x25519_secret);
        let x_pk = X25519Public::from(&x_sk);
        let _dk = DecapsulationKey::new(&ML_KEM_768, &ml_kem_dk_bytes)
            .map_err(|_| CryptoError::InvalidSecretKey)?;
        if ml_kem_dk_bytes.len() < 2336 {
            return Err(CryptoError::InvalidSecretKey);
        }
        let ml_kem_768_ek = ml_kem_dk_bytes[1152..2336].to_vec();
        let _ek = EncapsulationKey::new(&ML_KEM_768, &ml_kem_768_ek)
            .map_err(|_| CryptoError::InvalidSecretKey)?;
        let x25519_pub = *x_pk.as_bytes();
        let key_id = HybridKemPublicKey::compute_key_id(&x25519_pub, &ml_kem_768_ek);
        Ok(Self {
            x25519_secret,
            ml_kem_dk_bytes,
            public: HybridKemPublicKey {
                key_id,
                x25519_pub,
                ml_kem_768_ek,
            },
        })
    }

    pub fn export_secret_parts(&self) -> ([u8; 32], Vec<u8>) {
        (self.x25519_secret, self.ml_kem_dk_bytes.clone())
    }

    pub fn public_key(&self) -> &HybridKemPublicKey {
        &self.public
    }

    pub fn open(&self, aad: &[u8], envelope: &SealedEnvelope) -> Result<Vec<u8>, CryptoError> {
        if !constant_time_eq(&self.public.key_id, &envelope.recipient_key_id) {
            return Err(CryptoError::KeyIdMismatch);
        }
        let x_sk = X25519Secret::from(self.x25519_secret);
        let eph_pk = X25519Public::from(envelope.ephemeral_x25519);
        let x_shared = x_sk.diffie_hellman(&eph_pk);
        if constant_time_eq(x_shared.as_bytes(), &[0u8; 32]) {
            return Err(CryptoError::KemFailure);
        }

        let dk = DecapsulationKey::new(&ML_KEM_768, &self.ml_kem_dk_bytes)
            .map_err(|_| CryptoError::InvalidSecretKey)?;
        let ct = KemCiphertext::from(envelope.ml_kem_768_ct.as_slice());
        let kem_ss = dk.decapsulate(ct).map_err(|_| CryptoError::KemFailure)?;

        let (mut key_bytes, nonce_bytes) = derive_aead_material(
            x_shared.as_bytes(),
            kem_ss.as_ref(),
            &envelope.ephemeral_x25519,
            &self.public.x25519_pub,
            &envelope.ml_kem_768_ct,
            &self.public.ml_kem_768_ek,
            aad,
        )?;

        let cipher = ChaCha20Poly1305::new(&Key::from(key_bytes));
        key_bytes.zeroize();
        cipher
            .decrypt(
                &Nonce::from(nonce_bytes),
                Payload {
                    msg: &envelope.ciphertext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::AeadFailure)
    }
}

pub fn aead_seal_dek(
    dek: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; 12], Vec<u8>), CryptoError> {
    let mut nonce = [0u8; 12];
    fill_random(&mut nonce)?;
    let cipher = ChaCha20Poly1305::new(&Key::from(*dek));
    let ct = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadFailure)?;
    Ok((nonce, ct))
}

pub fn aead_open_dek(
    dek: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new(&Key::from(*dek));
    cipher
        .decrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadFailure)
}

fn derive_aead_material(
    x_ss: &[u8; 32],
    kem_ss: &[u8],
    eph_pk: &[u8; 32],
    recip_x_pk: &[u8; 32],
    kem_ct: &[u8],
    recip_ek: &[u8],
    aad: &[u8],
) -> Result<([u8; 32], [u8; 12]), CryptoError> {
    let mut ikm = Vec::with_capacity(32 + kem_ss.len());
    ikm.extend_from_slice(x_ss);
    ikm.extend_from_slice(kem_ss);
    let hk = SimpleHkdf::<Sha3_256>::new(None, &ikm);
    ikm.zeroize();

    let ek_digest = hash_domain(HashDomain::KeyId, recip_ek);
    let ct_digest = hash_domain(HashDomain::Chunk, kem_ct);
    let aad_digest = hash_domain(HashDomain::Chunk, aad);

    let mut info = Vec::with_capacity(KEM_INFO_PREFIX.len() + 32 * 5);
    info.extend_from_slice(KEM_INFO_PREFIX);
    info.extend_from_slice(eph_pk);
    info.extend_from_slice(recip_x_pk);
    info.extend_from_slice(ct_digest.as_bytes());
    info.extend_from_slice(ek_digest.as_bytes());
    info.extend_from_slice(aad_digest.as_bytes());

    let mut okm = [0u8; 44];
    hk.expand(&info, &mut okm).map_err(|_| CryptoError::KemFailure)?;
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    key.copy_from_slice(&okm[..32]);
    nonce.copy_from_slice(&okm[32..44]);
    okm.zeroize();
    Ok((key, nonce))
}
