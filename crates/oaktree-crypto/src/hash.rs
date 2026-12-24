use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::ConstantTimeEq;
use crate::CryptoError;

pub const PARALLEL_HASH_THRESHOLD: usize = 131_072;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(transparent)]
pub struct ObjectId([u8; 32]);

impl ObjectId {
    pub const ZERO: Self = Self([0u8; 32]);

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; 32] = slice.try_into().map_err(|_| CryptoError::InvalidObjectId)?;
        Ok(Self(arr))
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn short_hex(&self) -> String {
        hex::encode(&self.0[..8])
    }

    pub fn ct_eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl fmt::Debug for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ObjectId({})", self.to_hex())
    }
}

impl fmt::Display for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for ObjectId {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let raw = hex::decode(s).map_err(|_| CryptoError::InvalidObjectId)?;
        Self::from_slice(&raw)
    }
}

impl JsonSchema for ObjectId {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("ObjectId")
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({ "type": "string", "pattern": "^[0-9a-f]{64}$" })
    }
}

impl Serialize for ObjectId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for ObjectId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_str(&s).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashDomain {
    Chunk,
    Blob,
    Tree,
    Changeset,
    Derived,
    Token,
    Audit,
    Webhook,
    KeyId,
    ActionCache,
    InterfaceSig,
    OciManifest,
    Artifact,
    Experiment,
    Deployment,
    Telemetry,
}

impl HashDomain {
    pub const fn context(self) -> &'static str {
        match self {
            Self::Chunk => "oaktree.chunk.v1 2026-12",
            Self::Blob => "oaktree.blob.v1 2026-12",
            Self::Tree => "oaktree.tree.v1 2026-12",
            Self::Changeset => "oaktree.changeset.v1 2026-12",
            Self::Derived => "oaktree.derived.v1 2026-12",
            Self::Token => "oaktree.token.v1 2026-12",
            Self::Audit => "oaktree.audit.v1 2026-12",
            Self::Webhook => "oaktree.webhook.v1 2026-12",
            Self::KeyId => "oaktree.keyid.v1 2026-12",
            Self::ActionCache => "oaktree.action_cache.v1 2026-12",
            Self::InterfaceSig => "oaktree.interface_sig.v1 2026-12",
            Self::OciManifest => "oaktree.oci_manifest.v1 2026-12",
            Self::Artifact => "oaktree.artifact.v1 2026-12",
            Self::Experiment => "oaktree.experiment.v1 2026-12",
            Self::Deployment => "oaktree.deployment.v1 2026-12",
            Self::Telemetry => "oaktree.telemetry.v1 2026-12",
        }
    }
}

pub fn hash_domain(domain: HashDomain, data: &[u8]) -> ObjectId {
    let mut hasher = blake3::Hasher::new_derive_key(domain.context());
    if data.len() >= PARALLEL_HASH_THRESHOLD {
        hasher.update_rayon(data);
    } else {
        hasher.update(data);
    }
    ObjectId::from_bytes(*hasher.finalize().as_bytes())
}

pub fn hash_chunks(domain: HashDomain, parts: &[&[u8]]) -> ObjectId {
    let mut hasher = blake3::Hasher::new_derive_key(domain.context());
    for part in parts {
        let len_bytes = (part.len() as u64).to_le_bytes();
        hasher.update(&len_bytes);
        if part.len() >= PARALLEL_HASH_THRESHOLD {
            hasher.update_rayon(part);
        } else {
            hasher.update(part);
        }
    }
    ObjectId::from_bytes(*hasher.finalize().as_bytes())
}

pub fn keyed_mac(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    *blake3::keyed_hash(key, data).as_bytes()
}

pub fn keyed_mac_chunks(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(key);
    for part in parts {
        hasher.update(part);
    }
    *hasher.finalize().as_bytes()
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

pub fn sha256(data: &[u8]) -> Vec<u8> {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data).as_ref().to_vec()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256(data))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ContentDigests {
    pub blake3: String,
    pub sha256: String,
}

pub struct ContentHasher {
    blake3: blake3::Hasher,
    sha256: aws_lc_rs::digest::Context,
}

impl Default for ContentHasher {
    fn default() -> Self {
        Self {
            blake3: blake3::Hasher::new(),
            sha256: aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256),
        }
    }
}

impl ContentHasher {
    pub fn update(&mut self, data: &[u8]) {
        if data.len() >= PARALLEL_HASH_THRESHOLD {
            self.blake3.update_rayon(data);
        } else {
            self.blake3.update(data);
        }
        self.sha256.update(data);
    }

    pub fn finish(self) -> ContentDigests {
        ContentDigests {
            blake3: self.blake3.finalize().to_hex().to_string(),
            sha256: hex::encode(self.sha256.finish().as_ref()),
        }
    }
}

pub fn blake3_raw(data: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    if data.len() >= PARALLEL_HASH_THRESHOLD {
        hasher.update_rayon(data);
    } else {
        hasher.update(data);
    }
    *hasher.finalize().as_bytes()
}
