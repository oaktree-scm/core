pub mod changeset;
pub mod chunker;
pub mod codec;
pub mod diff;
pub mod path;
pub mod sanitize;

pub use changeset::{
    CHANGESET_COSIG_DOMAIN, CHANGESET_SIGN_DOMAIN, CONTRIBUTORS_META_KEY, Changeset,
    Contribution, ContributorAttestation, ContributorRole, FileMode, FileMutation,
    LAND_RECEIPT_DOMAIN, LandReceipt, LandedChangeset, Position, RefOpLogEntry,
};
pub use chunker::{
    BlobDescriptor, ChunkSlice, ChunkerParams, FastCdcChunker, LARGEST_FILE_BYTES, RawChunk,
};
pub use codec::{CanonicalReader, CanonicalWriter, LARGEST_PAGE, ObjectKind, RawCasWireFrame};
pub use diff::{
    BlameArtifact, BlameSpan, CodeSearchHit, ConflictHunk, Copied, DiffHunk, DiffLine,
    DiffLineKind, DiffOp, PathConflict, histogram_diff_lines, unified_hunks,
};
pub use path::{MAX_SEGMENT_BYTES, RepoPath, validate_safe_symlink_target};
pub use sanitize::{
    has_hidden_chars, is_hidden, validate_clean_text, validate_identifier, validate_kv_component,
    validate_ref_name,
};

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("invalid repository path: {0}")]
    InvalidPath(String),
    #[error("input sanitization blocked payload: {0}")]
    Sanitization(String),
    #[error("binary codec decode error: {0}")]
    Decode(String),
    #[error("payload exceeds protocol safety bound")]
    BoundExceeded,
    #[error("{0}")]
    TooLarge(String),
    #[error("missing changeset signature")]
    MissingSignature,
    #[error("cryptographic error: {0}")]
    Crypto(#[from] oaktree_crypto::CryptoError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use oaktree_crypto::HybridKeypair;
    use smallvec::SmallVec;

    #[test]
    fn path_and_symlink_validation_blocks_traversal_bidi_and_reserved() -> Result<(), CoreError> {
        assert!(RepoPath::new("crates/core/src/lib.rs").is_ok());
        assert!(RepoPath::new("../secret").is_err());
        assert!(RepoPath::new("a/../b").is_err());
        assert!(RepoPath::new("/abs/path").is_err());
        assert!(RepoPath::new("dir/.oak/config").is_err());
        assert!(RepoPath::new("dir/.Oak/config").is_err());
        assert!(RepoPath::new("dir/.GIT/config").is_err());
        assert!(RepoPath::new("bad\\slash").is_err());
        assert!(RepoPath::new("null\0byte").is_err());
        assert!(RepoPath::new("src/\u{202E}sr.nib").is_err());
        assert!(RepoPath::new("src/main\u{200B}.rs").is_err());
        assert!(RepoPath::new(format!("src/{}", "n".repeat(255))).is_ok());
        assert!(RepoPath::new(format!("src/{}", "n".repeat(256))).is_err());

        let link = RepoPath::new("services/api/current")?;
        assert!(validate_safe_symlink_target(&link, b"../v2/handler.rs").is_ok());
        assert!(validate_safe_symlink_target(&link, b"/etc/passwd").is_err());
        assert!(validate_safe_symlink_target(&link, b"../../../etc/passwd").is_err());
        assert!(validate_safe_symlink_target(&link, b"../../.oak/authority.seed").is_err());

        assert!(validate_ref_name("heads/main").is_ok());
        assert!(validate_ref_name("heads/main\0injected").is_err());
        assert!(validate_ref_name("heads/\u{202E}niam").is_err());
        Ok(())
    }

    #[test]
    fn every_writing_system_is_welcome_and_disguises_are_not() -> Result<(), CoreError> {
        let written = [
            "\u{0645}\u{06cc}\u{200c}\u{062e}\u{0648}\u{0627}\u{0647}\u{0645}",
            "\u{0915}\u{094d}\u{200d}\u{0937}",
            "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}",
            "\u{2764}\u{fe0f}\u{200d}\u{1f525}",
            "\u{65e5}\u{672c}\u{8a9e}",
        ];
        for name in written {
            assert!(RepoPath::new(format!("docs/{name}.md")).is_ok(), "{name}");
            assert!(validate_ref_name(&format!("heads/{name}")).is_ok(), "{name}");
            assert!(validate_clean_text(&format!("Add {name}!\u{200f}\n"), 200).is_ok(), "{name}");
        }
        for disguise in ["ma\u{200d}in", "\u{200b}main", "\u{e9}\u{200b}\u{200b}", "ma\u{feff}in", "\u{202e}niam"] {
            assert!(RepoPath::new(disguise).is_err(), "{disguise:?}");
            assert!(validate_ref_name(disguise).is_err(), "{disguise:?}");
        }
        for disguise in ["a\u{202e}b", "a\u{2066}b", "a\u{feff}b", "a\0b", "a\x1b[2Jb", "a\u{85}b"] {
            assert!(validate_clean_text(disguise, 200).is_err(), "{disguise:?}");
        }
        Ok(())
    }

    #[test]
    fn fastcdc_deduplicates_shifted_large_payload() -> Result<(), CoreError> {
        let chunker = FastCdcChunker::new(ChunkerParams::default());
        let mut base = Vec::with_capacity(512 * 1024);
        let mut rng_state = 0x1234_5678_9abc_def0_u64;
        for _ in 0..(512 * 1024 / 8) {
            rng_state ^= rng_state << 13;
            rng_state ^= rng_state >> 7;
            rng_state ^= rng_state << 17;
            base.extend_from_slice(&rng_state.to_le_bytes());
        }
        let (_, desc1, chunks1) = chunker.chunk_bytes(&base);
        let redecoded = BlobDescriptor::decode_canonical(&desc1.encode_canonical())?;
        assert_eq!(desc1, redecoded);

        let mut shifted = b"prepended header line\n".to_vec();
        shifted.extend_from_slice(&base);
        let (_, _, chunks2) = chunker.chunk_bytes(&shifted);

        let ids1: std::collections::HashSet<_> = chunks1.iter().map(|c| c.id).collect();
        let shared = chunks2.iter().filter(|c| ids1.contains(&c.id)).count();
        assert!(shared + 2 >= chunks1.len());
        Ok(())
    }

    #[test]
    fn changeset_multi_agent_cosignatures_and_pq_binding() -> Result<(), CoreError> {
        let author_kp = HybridKeypair::generate()?;
        let subagent_kp = HybridKeypair::generate()?;
        let verifier_kp = HybridKeypair::generate()?;
        let path = RepoPath::new("src/main.rs")?;
        let mut mutations = BTreeMap::new();
        mutations.insert(
            path,
            FileMutation::Upsert {
                blob_id: oaktree_crypto::hash_domain(
                    oaktree_crypto::HashDomain::Blob,
                    b"fn main() {}",
                ),
                mode: FileMode::Regular,
                size: 12,
            },
        );
        let mut cs = Changeset {
            depth: 0,
            parents: SmallVec::new(),
            author: "agent:user/alice/s1/coder".to_string(),
            author_key_id: [0u8; 16],
            timestamp_ns: 1_798_000_000_000_000_000,
            message: "multi-agent collaborative changeset".to_string(),
            metadata: BTreeMap::new(),
            mutations,
            signature: None,
        };
        cs.cosign(
            Contribution {
                contributor_id: "agent:user/alice/s1/coder".to_string(),
                root_sponsor: "user:alice".to_string(),
                role: ContributorRole::ImplementerAgent,
                model_id: Some("claude-4-6-opus".to_string()),
                harness_id: Some("oaktree-agent/2.0".to_string()),
            },
            &subagent_kp,
        )?;
        cs.cosign(
            Contribution {
                contributor_id: "fleet:acme/sec-auditor".to_string(),
                root_sponsor: "team:acme/security".to_string(),
                role: ContributorRole::SecurityVerifierAgent,
                model_id: Some("claude-4-6-opus".to_string()),
                harness_id: Some("sec-fleet/1.4".to_string()),
            },
            &verifier_kp,
        )?;
        cs.sign(&author_kp);

        let id1 = cs.changeset_id();
        let bytes = cs.encode_canonical();
        let decoded = Changeset::decode_canonical(&bytes)?;
        assert_eq!(decoded.changeset_id(), id1);
        decoded.verify_signature(&author_kp.public_key())?;

        let contributors = decoded.decode_contributors()?;
        assert_eq!(contributors.len(), 2);
        decoded.verify_contributor_entry(&contributors[0], &subagent_kp.public_key())?;
        decoded.verify_contributor_entry(&contributors[1], &verifier_kp.public_key())?;
        assert!(
            decoded
                .verify_contributor_entry(&contributors[0], &verifier_kp.public_key())
                .is_err()
        );

        let mut moved = decoded.clone();
        moved.depth = 7;
        moved.timestamp_ns += 1;
        moved.drop_cosignatures_unless_same_work(&decoded);
        moved.verify_contributor_entry(&contributors[0], &subagent_kp.public_key())?;
        assert_eq!(moved.decode_contributors()?.len(), 2);
        moved.mutations.clear();
        moved.drop_cosignatures_unless_same_work(&decoded);
        assert!(moved.decode_contributors()?.is_empty());
        assert!(
            moved.verify_contributor_entry(&contributors[0], &subagent_kp.public_key()).is_err()
        );
        Ok(())
    }

    #[test]
    fn histogram_diff_aligns_unique_anchors() {
        let old = b"fn alpha() {\n    let x = 1;\n}\nfn beta() {\n    let y = 2;\n}\n";
        let new = b"fn alpha() {\n    let x = 1;\n}\nfn inserted() {\n    let z = 9;\n}\nfn beta() {\n    let y = 2;\n}\n";
        let hunks = unified_hunks(old, new, 1);
        assert_eq!(hunks.len(), 1);
        let inserted: Vec<_> = hunks[0]
            .lines
            .iter()
            .filter(|l| l.kind == DiffLineKind::Insert)
            .map(|l| l.content.as_str())
            .collect();
        assert_eq!(inserted, vec!["fn inserted() {", "    let z = 9;", "}"]);
    }

    struct Trickle<'a>(&'a [u8], usize);

    impl std::io::Read for Trickle<'_> {
        fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
            let size = self.0.len().min(into.len()).min(self.1);
            into[..size].copy_from_slice(&self.0[..size]);
            self.0 = &self.0[size..];
            Ok(size)
        }
    }

    #[test]
    fn a_file_read_piece_by_piece_is_cut_like_one_held_whole() -> std::io::Result<()> {
        let chunker = FastCdcChunker::new(ChunkerParams::default());
        let mut state = 7u64;
        let mut noise = || {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) as u8
        };
        let window = 4 << 20;
        let mut data: Vec<u8> = (0..window * 2 + 300_000).map(|_| noise()).collect();
        data[window - 200_000..window + 200_000].fill(0);
        let sizes = [0, 1, 65_536, 65_537, 131_072, window - 1, window, window + 1, data.len()];
        for size in sizes {
            let whole = &data[..size];
            let (id, descriptor, parts) = chunker.chunk_bytes(whole);
            for step in [usize::MAX, 70_001] {
                let mut read = Vec::new();
                let mut cuts = Vec::new();
                let found = chunker.scan(&mut Trickle(whole, step), |part| {
                    read.extend_from_slice(part);
                    cuts.push(part.len());
                    Ok::<_, std::io::Error>(())
                })?;
                assert_eq!(found, (id, descriptor.clone()), "{size} bytes, {step} at a time");
                assert!(read == whole);
                assert_eq!(cuts, parts.iter().map(|part| part.data.len()).collect::<Vec<_>>());
            }
        }
        Ok(())
    }

    #[test]
    fn every_file_that_is_accepted_can_be_read_again() -> Result<(), CoreError> {
        let largest = usize::try_from(LARGEST_FILE_BYTES).unwrap_or(usize::MAX);
        let part = ChunkerParams::default().min_size;
        let of = |parts: usize| BlobDescriptor::Chunked {
            chunks: (0..parts)
                .map(|n| ChunkSlice {
                    chunk_id: oaktree_crypto::hash_domain(oaktree_crypto::HashDomain::Chunk, b"part"),
                    offset: (n * part) as u64,
                    len: part as u32,
                })
                .collect(),
            total_size: (parts * part) as u64,
        };
        let longest = of(largest / part);
        let encoded = longest.encode_canonical();
        assert!(encoded.len() <= crate::codec::MAX_WIRE_OBJECT_BYTES);
        assert_eq!(BlobDescriptor::decode_canonical(&encoded)?.total_size(), LARGEST_FILE_BYTES);
        assert!(BlobDescriptor::decode_canonical(&of(largest / part + 1).encode_canonical()).is_err());
        Ok(())
    }
}
