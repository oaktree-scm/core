use oaktree_core::{
    BlameArtifact, BlameSpan, CodeSearchHit, ConflictHunk, Copied, FileMode, LandReceipt,
    LandedChangeset, ObjectKind, PathConflict, Position, RawCasWireFrame, RefOpLogEntry, RepoPath,
};
use oaktree_crypto::{HybridSignature, ObjectId, sha256_hex};
use serde::Serialize;
use serde::de::DeserializeOwned;

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

fn id(n: u8) -> ObjectId {
    ObjectId::from_bytes([n; 32])
}

fn line<T: Serialize + DeserializeOwned>(value: &T) -> TestResult<String> {
    let text = serde_json::to_string(value)?;
    let again = serde_json::to_string(&serde_json::from_str::<T>(&text)?)?;
    assert_eq!(text, again);
    Ok(text)
}

#[test]
fn what_is_stored_and_sent_keeps_its_format() -> TestResult<()> {
    let path = RepoPath::new("src/main.rs")?;
    let landed = LandedChangeset { submitted_id: id(1), landed_id: id(2) };
    let receipt = LandReceipt {
        repo_ns: "acme/app".to_string(),
        target_ref: "heads/main".to_string(),
        landed_changeset_id: id(2),
        landed_stack: vec![landed.clone()],
        tree_manifest_id: id(3),
        oplog_seq: 258,
        auto_rebased: true,
        batch_size: 4,
        server_signature: HybridSignature {
            key_id: [5; 16],
            ed25519_sig: vec![6; 64],
            ml_dsa_65_sig: vec![7; 9],
        },
    };
    let blame = BlameArtifact {
        path: path.clone(),
        revision: id(1),
        total_lines: 3,
        spans: vec![BlameSpan {
            start_line: 1,
            line_count: 3,
            origin_changeset: id(2),
            author: "user:ann".to_string(),
            timestamp_ns: -5,
            origin_start_line: 9,
        }],
    };
    let conflicts = vec![
        PathConflict::ModifyDelete { path: path.clone(), modified_in_ours: true },
        PathConflict::ModeConflict {
            path: path.clone(),
            ours_mode: FileMode::Regular,
            theirs_mode: FileMode::Symlink,
        },
        PathConflict::BinaryOrSymlinkConflict { path: path.clone() },
        PathConflict::ContentConflict {
            path: path.clone(),
            hunks: vec![ConflictHunk {
                base_start_line: 1,
                base_lines: vec!["a".to_string()],
                ours_lines: vec!["b".to_string()],
                theirs_lines: vec!["c".to_string()],
            }],
        },
        PathConflict::FileDirectoryCollision { path: path.clone() },
    ];
    let moved = RefOpLogEntry {
        seq: 7,
        timestamp_ns: 8,
        principal: "user:ann".to_string(),
        ref_name: "heads/main".to_string(),
        old_target: None,
        new_target: Some(id(2)),
        reason: "land".to_string(),
    };
    let hit = CodeSearchHit {
        path: path.clone(),
        line_number: 2,
        column: 3,
        line_text: "fn main() {}".to_string(),
    };
    let kinds = [
        ObjectKind::Chunk,
        ObjectKind::BlobDescriptor,
        ObjectKind::Changeset,
        ObjectKind::TreeNode,
        ObjectKind::Derived,
    ];
    let frames: Vec<RawCasWireFrame> =
        kinds.iter().map(|kind| RawCasWireFrame::plain(*kind, vec![1, 2, 3])).collect();
    let found = [
        line(&blame)?,
        line(&hit)?,
        line(&Copied { source: path, percent_same: 97, moved: true })?,
        line(&landed)?,
        line(&receipt)?,
        sha256_hex(&receipt.signing_bytes()),
        line(&conflicts)?,
        line(&Position { id: id(1), parents: vec![id(2), id(3)], depth: 4 })?,
        schemars::schema_for!(Position).to_value().to_string(),
        line(&moved)?,
        line(&kinds.map(|kind| (kind, kind.to_tag())))?,
        line(&frames)?,
    ];
    let known: Vec<&str> = include_str!("formats.txt").lines().collect();
    assert_eq!(found.as_slice(), known, "stores and programs of the last version use these");
    Ok(())
}
