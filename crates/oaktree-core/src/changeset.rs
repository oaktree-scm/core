use std::collections::BTreeMap;
use oaktree_crypto::{
    HashDomain, HybridKeypair, HybridPublicKey, HybridSignature, ObjectId, hash_domain,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;
use crate::CoreError;
use crate::codec::{CanonicalReader, CanonicalWriter};
use crate::path::{MAX_PATH_BYTES, RepoPath};
use crate::sanitize::{validate_clean_text, validate_identifier};

pub const CHANGESET_SIGN_DOMAIN: &[u8] = b"oaktree.changeset.sig.v1";
pub const CHANGESET_COSIG_DOMAIN: &[u8] = b"oaktree.changeset.cosig.v1";
pub const LAND_RECEIPT_DOMAIN: &[u8] = b"oaktree.land.receipt.v2";
pub const CONTRIBUTORS_META_KEY: &str = "oak.contributors.v1";

const CHANGESET_VERSION: u8 = 2;
const MAX_PARENTS: usize = 64;
const MAX_AUTHOR_BYTES: usize = 1024;
const MAX_MESSAGE_BYTES: usize = 1_048_576;
const MAX_METADATA_ENTRIES: usize = 1024;
const MAX_MUTATIONS: usize = 500_000;
const MAX_SIG_BYTES: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
pub enum FileMode {
    Regular,
    Executable,
    Symlink,
}

impl FileMode {
    pub const fn to_tag(self) -> u8 {
        match self {
            Self::Regular => 1,
            Self::Executable => 2,
            Self::Symlink => 3,
        }
    }

    pub fn from_tag(tag: u8) -> Result<Self, CoreError> {
        match tag {
            1 => Ok(Self::Regular),
            2 => Ok(Self::Executable),
            3 => Ok(Self::Symlink),
            _ => Err(CoreError::Decode(format!("invalid file mode tag: {tag}"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum FileMutation {
    Upsert {
        blob_id: ObjectId,
        mode: FileMode,
        size: u64,
    },
    Copy {
        source: RepoPath,
        blob_id: ObjectId,
        mode: FileMode,
        size: u64,
    },
    Delete,
}

impl FileMutation {
    pub fn file_entry(&self) -> Option<(ObjectId, FileMode, u64)> {
        match self {
            Self::Upsert {
                blob_id,
                mode,
                size,
            }
            | Self::Copy {
                blob_id,
                mode,
                size,
                ..
            } => Some((*blob_id, *mode, *size)),
            Self::Delete => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum ContributorRole {
    HumanAuthor,
    HumanSupervisor,
    OrchestratorAgent,
    ImplementerAgent,
    TestAgent,
    SecurityVerifierAgent,
    PerformanceAgent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Contribution {
    pub contributor_id: String,
    pub root_sponsor: String,
    pub role: ContributorRole,
    pub model_id: Option<String>,
    pub harness_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ContributorAttestation {
    #[serde(flatten)]
    pub contribution: Contribution,
    pub signature: HybridSignature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Changeset {
    pub parents: SmallVec<[ObjectId; 2]>,
    #[schemars(description = "How many changes the longest line of history below this one holds")]
    pub depth: u64,
    pub author: String,
    #[serde(with = "oaktree_crypto::encoding::key_id")]
    #[schemars(with = "String")]
    pub author_key_id: [u8; 16],
    pub timestamp_ns: i64,
    pub message: String,
    pub metadata: BTreeMap<String, String>,
    pub mutations: BTreeMap<RepoPath, FileMutation>,
    pub signature: Option<HybridSignature>,
}

impl Changeset {
    pub fn validate_hygiene(&self) -> Result<(), CoreError> {
        for (what, count, most) in [
            ("parents", self.parents.len(), MAX_PARENTS),
            ("notes", self.metadata.len(), MAX_METADATA_ENTRIES),
            ("files", self.mutations.len(), MAX_MUTATIONS),
        ] {
            if count > most {
                return Err(CoreError::TooLarge(format!(
                    "one change may have at most {most} {what}, not {count}; split it up"
                )));
            }
        }
        let _ = validate_identifier(&self.author, MAX_AUTHOR_BYTES)?;
        let _ = validate_clean_text(&self.message, MAX_MESSAGE_BYTES)?;
        for (k, v) in &self.metadata {
            let _ = validate_clean_text(k, MAX_AUTHOR_BYTES)?;
            let _ = validate_clean_text(v, 65_536)?;
        }
        Ok(())
    }

    pub fn signing_payload(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_capacity(256 + self.mutations.len() * 64);
        self.write_unsigned_fields(&mut w);
        w.into_vec()
    }

    fn cosigned_work(&self) -> CanonicalWriter {
        let mut w = CanonicalWriter::with_capacity(256 + self.mutations.len() * 64);
        w.write_u8(CHANGESET_VERSION);
        w.write_str(&self.author);
        w.write_str(&self.message);
        self.write_mutations(&mut w);
        w
    }

    fn cosigned_message(&self, contribution: &Contribution) -> Result<Vec<u8>, CoreError> {
        let mut w = CanonicalWriter::with_capacity(256);
        w.write_fixed(hash_domain(HashDomain::Changeset, &self.cosigned_work().into_vec()).as_bytes());
        let said = serde_json::to_string(contribution)
            .map_err(|e| CoreError::Decode(format!("contributor encode failed: {e}")))?;
        w.write_str(&said);
        Ok(w.into_vec())
    }

    pub fn cosign(
        &mut self,
        contribution: Contribution,
        signer: &HybridKeypair,
    ) -> Result<(), CoreError> {
        for name in [&contribution.contributor_id, &contribution.root_sponsor] {
            let _ = validate_identifier(name, MAX_AUTHOR_BYTES)?;
        }
        let signature = signer.sign(CHANGESET_COSIG_DOMAIN, &self.cosigned_message(&contribution)?);
        let mut list = self.decode_contributors()?;
        list.retain(|held| held.contribution.contributor_id != contribution.contributor_id);
        list.push(ContributorAttestation {
            contribution,
            signature,
        });
        let encoded = serde_json::to_string(&list)
            .map_err(|e| CoreError::Decode(format!("contributor encode failed: {e}")))?;
        self.metadata.insert(CONTRIBUTORS_META_KEY.to_string(), encoded);
        Ok(())
    }

    pub fn drop_cosignatures_unless_same_work(&mut self, original: &Self) {
        if self.cosigned_work().into_vec() != original.cosigned_work().into_vec() {
            self.metadata.remove(CONTRIBUTORS_META_KEY);
        }
    }

    pub fn decode_contributors(&self) -> Result<Vec<ContributorAttestation>, CoreError> {
        match self.metadata.get(CONTRIBUTORS_META_KEY) {
            None => Ok(Vec::new()),
            Some(raw) => serde_json::from_str(raw)
                .map_err(|e| CoreError::Decode(format!("invalid contributor metadata: {e}"))),
        }
    }

    pub fn verify_contributor_entry(
        &self,
        entry: &ContributorAttestation,
        public_key: &HybridPublicKey,
    ) -> Result<(), CoreError> {
        let msg = self.cosigned_message(&entry.contribution)?;
        public_key.verify(CHANGESET_COSIG_DOMAIN, &msg, &entry.signature)?;
        Ok(())
    }

    pub fn sign(&mut self, keypair: &HybridKeypair) {
        self.author_key_id = keypair.public_key().key_id;
        let payload = self.signing_payload();
        self.signature = Some(keypair.sign(CHANGESET_SIGN_DOMAIN, &payload));
    }

    pub fn verify_signature(&self, public_key: &HybridPublicKey) -> Result<(), CoreError> {
        let Some(sig) = &self.signature else {
            return Err(CoreError::MissingSignature);
        };
        if !oaktree_crypto::constant_time_eq(&self.author_key_id, &public_key.key_id) {
            return Err(CoreError::Crypto(oaktree_crypto::CryptoError::KeyIdMismatch));
        }
        let payload = self.signing_payload();
        public_key.verify(CHANGESET_SIGN_DOMAIN, &payload, sig)?;
        Ok(())
    }

    pub fn encode_canonical(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_capacity(512 + self.mutations.len() * 64);
        self.write_unsigned_fields(&mut w);
        match &self.signature {
            Some(sig) => {
                w.write_u8(1);
                w.write_fixed(&sig.key_id);
                w.write_bytes(&sig.ed25519_sig);
                w.write_bytes(&sig.ml_dsa_65_sig);
            }
            None => {
                w.write_u8(0);
            }
        }
        w.into_vec()
    }

    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, CoreError> {
        let mut r = CanonicalReader::new(bytes)?;
        let version = r.read_u8()?;
        if version != CHANGESET_VERSION {
            return Err(CoreError::Decode(format!(
                "unsupported changeset version: {version}"
            )));
        }
        let depth = r.read_u64()?;
        let parent_count = r.read_count(MAX_PARENTS)?;
        let mut parents = SmallVec::with_capacity(parent_count);
        for _ in 0..parent_count {
            parents.push(ObjectId::from_bytes(r.read_fixed::<32>()?));
        }
        let author = r.read_string(MAX_AUTHOR_BYTES)?;
        let author_key_id = r.read_fixed::<16>()?;
        let timestamp_ns = r.read_i64()?;
        let message = r.read_string(MAX_MESSAGE_BYTES)?;

        let meta_count = r.read_count(MAX_METADATA_ENTRIES)?;
        let mut metadata = BTreeMap::new();
        for _ in 0..meta_count {
            let k = r.read_string(MAX_AUTHOR_BYTES)?;
            let v = r.read_string(65_536)?;
            metadata.insert(k, v);
        }

        let mut_count = r.read_count(MAX_MUTATIONS)?;
        let mut mutations = BTreeMap::new();
        for _ in 0..mut_count {
            let path = RepoPath::new(r.read_string(MAX_PATH_BYTES)?)?;
            let kind = r.read_u8()?;
            let mutation = match kind {
                1 => {
                    let blob_id = ObjectId::from_bytes(r.read_fixed::<32>()?);
                    let mode = FileMode::from_tag(r.read_u8()?)?;
                    let size = r.read_u64()?;
                    FileMutation::Upsert {
                        blob_id,
                        mode,
                        size,
                    }
                }
                2 => {
                    let source = RepoPath::new(r.read_string(MAX_PATH_BYTES)?)?;
                    let blob_id = ObjectId::from_bytes(r.read_fixed::<32>()?);
                    let mode = FileMode::from_tag(r.read_u8()?)?;
                    let size = r.read_u64()?;
                    FileMutation::Copy {
                        source,
                        blob_id,
                        mode,
                        size,
                    }
                }
                3 => FileMutation::Delete,
                _ => return Err(CoreError::Decode(format!("unknown mutation tag: {kind}"))),
            };
            mutations.insert(path, mutation);
        }

        let has_sig = r.read_u8()?;
        let signature = match has_sig {
            0 => None,
            1 => {
                let key_id = r.read_fixed::<16>()?;
                let ed25519_sig = r.read_bytes(128)?.to_vec();
                let ml_dsa_65_sig = r.read_bytes(MAX_SIG_BYTES)?.to_vec();
                Some(HybridSignature {
                    key_id,
                    ed25519_sig,
                    ml_dsa_65_sig,
                })
            }
            _ => return Err(CoreError::Decode("invalid signature presence byte".to_string())),
        };
        r.ensure_finished()?;

        let cs = Self {
            parents,
            depth,
            author,
            author_key_id,
            timestamp_ns,
            message,
            metadata,
            mutations,
            signature,
        };
        cs.validate_hygiene()?;
        Ok(cs)
    }

    pub fn changeset_id(&self) -> ObjectId {
        hash_domain(HashDomain::Changeset, &self.encode_canonical())
    }

    fn write_position(&self, w: &mut CanonicalWriter) {
        w.write_u8(CHANGESET_VERSION);
        w.write_u64(self.depth);
        w.write_u32(self.parents.len() as u32);
        for parent in &self.parents {
            w.write_fixed(parent.as_bytes());
        }
    }

    fn write_unsigned_fields(&self, w: &mut CanonicalWriter) {
        self.write_position(w);
        w.write_str(&self.author);
        w.write_fixed(&self.author_key_id);
        w.write_i64(self.timestamp_ns);
        w.write_str(&self.message);

        w.write_u32(self.metadata.len() as u32);
        for (k, v) in &self.metadata {
            w.write_str(k);
            w.write_str(v);
        }
        self.write_mutations(w);
    }

    fn write_mutations(&self, w: &mut CanonicalWriter) {
        w.write_u32(self.mutations.len() as u32);
        for (path, mutation) in &self.mutations {
            w.write_str(path.as_str());
            match mutation {
                FileMutation::Upsert {
                    blob_id,
                    mode,
                    size,
                } => {
                    w.write_u8(1);
                    w.write_fixed(blob_id.as_bytes());
                    w.write_u8(mode.to_tag());
                    w.write_u64(*size);
                }
                FileMutation::Copy {
                    source,
                    blob_id,
                    mode,
                    size,
                } => {
                    w.write_u8(2);
                    w.write_str(source.as_str());
                    w.write_fixed(blob_id.as_bytes());
                    w.write_u8(mode.to_tag());
                    w.write_u64(*size);
                }
                FileMutation::Delete => {
                    w.write_u8(3);
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Position {
    pub id: ObjectId,
    pub parents: Vec<ObjectId>,
    pub depth: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LandedChangeset {
    pub submitted_id: ObjectId,
    pub landed_id: ObjectId,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LandReceipt {
    pub repo_ns: String,
    pub target_ref: String,
    pub landed_changeset_id: ObjectId,
    pub landed_stack: Vec<LandedChangeset>,
    pub tree_manifest_id: ObjectId,
    pub oplog_seq: u64,
    pub auto_rebased: bool,
    pub batch_size: usize,
    pub server_signature: HybridSignature,
}

impl LandReceipt {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(160 + self.landed_stack.len() * 64);
        for text in [&self.repo_ns, &self.target_ref] {
            out.extend_from_slice(text.as_bytes());
            out.push(0);
        }
        out.extend_from_slice(self.landed_changeset_id.as_bytes());
        out.extend_from_slice(self.tree_manifest_id.as_bytes());
        out.extend_from_slice(&self.oplog_seq.to_le_bytes());
        for item in &self.landed_stack {
            out.extend_from_slice(item.submitted_id.as_bytes());
            out.extend_from_slice(item.landed_id.as_bytes());
        }
        out
    }

    pub fn verify(&self, authority: &HybridPublicKey) -> Result<(), CoreError> {
        Ok(authority.verify(
            LAND_RECEIPT_DOMAIN,
            &self.signing_bytes(),
            &self.server_signature,
        )?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefOpLogEntry {
    #[serde(default)]
    pub seq: u64,
    pub timestamp_ns: i64,
    pub principal: String,
    pub ref_name: String,
    pub old_target: Option<ObjectId>,
    pub new_target: Option<ObjectId>,
    pub reason: String,
}
