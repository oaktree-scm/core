use std::collections::HashMap;
use oaktree_crypto::ObjectId;
use serde::{Deserialize, Serialize};
use crate::changeset::FileMode;
use crate::path::RepoPath;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiffOp {
    Equal {
        old_start: usize,
        new_start: usize,
        len: usize,
    },
    Delete {
        old_start: usize,
        len: usize,
    },
    Insert {
        new_start: usize,
        len: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiffLineKind {
    Context,
    Delete,
    Insert,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffLine {
    pub kind: DiffLineKind,
    pub old_lineno: Option<usize>,
    pub new_lineno: Option<usize>,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffHunk {
    pub old_start: usize,
    pub old_lines: usize,
    pub new_start: usize,
    pub new_lines: usize,
    pub lines: Vec<DiffLine>,
}

impl DiffHunk {
    pub fn new_lines(&self) -> (u32, u32) {
        let short = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        let last = self.new_start.saturating_add(self.new_lines.saturating_sub(1));
        (short(self.new_start), short(last))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlameSpan {
    pub start_line: usize,
    pub line_count: usize,
    pub origin_changeset: ObjectId,
    pub author: String,
    pub timestamp_ns: i64,
    pub origin_start_line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlameArtifact {
    pub path: RepoPath,
    pub revision: ObjectId,
    pub total_lines: usize,
    pub spans: Vec<BlameSpan>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeSearchHit {
    pub path: RepoPath,
    pub line_number: usize,
    pub column: usize,
    pub line_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Copied {
    pub source: RepoPath,
    pub percent_same: u8,
    pub moved: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictHunk {
    pub base_start_line: usize,
    pub base_lines: Vec<String>,
    pub ours_lines: Vec<String>,
    pub theirs_lines: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PathConflict {
    ModifyDelete {
        path: RepoPath,
        modified_in_ours: bool,
    },
    ModeConflict {
        path: RepoPath,
        ours_mode: FileMode,
        theirs_mode: FileMode,
    },
    BinaryOrSymlinkConflict {
        path: RepoPath,
    },
    ContentConflict {
        path: RepoPath,
        hunks: Vec<ConflictHunk>,
    },
    FileDirectoryCollision {
        path: RepoPath,
    },
}

impl PathConflict {
    pub fn from_the_other_side(self) -> Self {
        match self {
            Self::ModifyDelete {
                path,
                modified_in_ours,
            } => Self::ModifyDelete {
                path,
                modified_in_ours: !modified_in_ours,
            },
            Self::ModeConflict {
                path,
                ours_mode,
                theirs_mode,
            } => Self::ModeConflict {
                path,
                ours_mode: theirs_mode,
                theirs_mode: ours_mode,
            },
            Self::ContentConflict { path, hunks } => Self::ContentConflict {
                path,
                hunks: hunks
                    .into_iter()
                    .map(|hunk| ConflictHunk {
                        ours_lines: hunk.theirs_lines,
                        theirs_lines: hunk.ours_lines,
                        ..hunk
                    })
                    .collect(),
            },
            same => same,
        }
    }

    pub fn path(&self) -> &RepoPath {
        match self {
            Self::ModifyDelete { path, .. }
            | Self::ModeConflict { path, .. }
            | Self::BinaryOrSymlinkConflict { path }
            | Self::ContentConflict { path, .. }
            | Self::FileDirectoryCollision { path } => path,
        }
    }
}

#[derive(Clone, Copy)]
struct HashedLine<'a> {
    hash: u64,
    bytes: &'a [u8],
}

impl PartialEq for HashedLine<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.hash == other.hash && self.bytes == other.bytes
    }
}

impl Eq for HashedLine<'_> {}

pub fn split_lines_bytes(data: &[u8]) -> Vec<&[u8]> {
    data.split_inclusive(|b| *b == b'\n').collect()
}

pub fn line_text(line: &[u8]) -> &[u8] {
    let without_lf = line.strip_suffix(b"\n").unwrap_or(line);
    without_lf.strip_suffix(b"\r").unwrap_or(without_lf)
}

fn display_line(line: &[u8]) -> String {
    String::from_utf8_lossy(line_text(line)).into_owned()
}

fn hash_line(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325_u64;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

pub fn histogram_diff_lines(old_bytes: &[u8], new_bytes: &[u8]) -> Vec<DiffOp> {
    let old_raw = split_lines_bytes(old_bytes);
    let new_raw = split_lines_bytes(new_bytes);
    let old_hashed: Vec<HashedLine<'_>> = old_raw
        .iter()
        .map(|b| HashedLine {
            hash: hash_line(b),
            bytes: b,
        })
        .collect();
    let new_hashed: Vec<HashedLine<'_>> = new_raw
        .iter()
        .map(|b| HashedLine {
            hash: hash_line(b),
            bytes: b,
        })
        .collect();

    let mut raw_ops = Vec::new();
    diff_recursive(&old_hashed, 0, &new_hashed, 0, &mut raw_ops, 0);
    coalesce_ops(raw_ops)
}

fn diff_recursive(
    old_slice: &[HashedLine<'_>],
    old_offset: usize,
    new_slice: &[HashedLine<'_>],
    new_offset: usize,
    out: &mut Vec<DiffOp>,
    depth: usize,
) {
    let mut prefix = 0usize;
    let max_prefix = old_slice.len().min(new_slice.len());
    while prefix < max_prefix && old_slice[prefix] == new_slice[prefix] {
        prefix += 1;
    }
    if prefix > 0 {
        out.push(DiffOp::Equal {
            old_start: old_offset,
            new_start: new_offset,
            len: prefix,
        });
    }

    let old_rem = &old_slice[prefix..];
    let new_rem = &new_slice[prefix..];
    let old_base = old_offset + prefix;
    let new_base = new_offset + prefix;

    let mut suffix = 0usize;
    let max_suffix = old_rem.len().min(new_rem.len());
    while suffix < max_suffix
        && old_rem[old_rem.len() - 1 - suffix] == new_rem[new_rem.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let old_mid = &old_rem[..old_rem.len() - suffix];
    let new_mid = &new_rem[..new_rem.len() - suffix];

    if old_mid.is_empty() && !new_mid.is_empty() {
        out.push(DiffOp::Insert {
            new_start: new_base,
            len: new_mid.len(),
        });
    } else if !old_mid.is_empty() && new_mid.is_empty() {
        out.push(DiffOp::Delete {
            old_start: old_base,
            len: old_mid.len(),
        });
    } else if !old_mid.is_empty() && !new_mid.is_empty() {
        if depth < 64 {
            if let Some((old_anchor, new_anchor, match_len)) = find_histogram_anchor(old_mid, new_mid) {
                diff_recursive(
                    &old_mid[..old_anchor],
                    old_base,
                    &new_mid[..new_anchor],
                    new_base,
                    out,
                    depth + 1,
                );
                out.push(DiffOp::Equal {
                    old_start: old_base + old_anchor,
                    new_start: new_base + new_anchor,
                    len: match_len,
                });
                diff_recursive(
                    &old_mid[old_anchor + match_len..],
                    old_base + old_anchor + match_len,
                    &new_mid[new_anchor + match_len..],
                    new_base + new_anchor + match_len,
                    out,
                    depth + 1,
                );
            } else {
                bounded_lcs_fallback(old_mid, old_base, new_mid, new_base, out);
            }
        } else {
            bounded_lcs_fallback(old_mid, old_base, new_mid, new_base, out);
        }
    }

    if suffix > 0 {
        out.push(DiffOp::Equal {
            old_start: old_base + old_mid.len(),
            new_start: new_base + new_mid.len(),
            len: suffix,
        });
    }
}

fn find_histogram_anchor(
    old_mid: &[HashedLine<'_>],
    new_mid: &[HashedLine<'_>],
) -> Option<(usize, usize, usize)> {
    const MAX_FREQ: usize = 64;
    let mut positions: HashMap<u64, Vec<usize>> = HashMap::with_capacity(old_mid.len().min(4096));
    for (idx, line) in old_mid.iter().enumerate() {
        let entry = positions.entry(line.hash).or_default();
        if entry.len() <= MAX_FREQ {
            entry.push(idx);
        }
    }

    let mut best_freq = usize::MAX;
    let mut best_len = 0usize;
    let mut best_anchor: Option<(usize, usize, usize)> = None;

    let mut j = 0usize;
    while j < new_mid.len() {
        let candidate = new_mid[j];
        if let Some(old_indices) = positions.get(&candidate.hash)
            && old_indices.len() <= MAX_FREQ
        {
            let mut next_j_advance = 1usize;
            for &i in old_indices {
                if old_mid[i] != candidate {
                    continue;
                }
                let mut back = 0usize;
                while i > back
                    && j > back
                    && old_mid[i - 1 - back] == new_mid[j - 1 - back]
                {
                    back += 1;
                }
                let oi = i - back;
                let nj = j - back;
                let mut span = back + 1;
                while oi + span < old_mid.len()
                    && nj + span < new_mid.len()
                    && old_mid[oi + span] == new_mid[nj + span]
                {
                    span += 1;
                }

                let mut region_freq = old_indices.len();
                for k in 0..span {
                    if let Some(list) = positions.get(&old_mid[oi + k].hash)
                        && list.len() < region_freq
                    {
                        region_freq = list.len();
                    }
                }

                let is_better = span > best_len
                    || (span == best_len && region_freq < best_freq);
                if is_better {
                    best_len = span;
                    best_freq = region_freq;
                    best_anchor = Some((oi, nj, span));
                }
                next_j_advance = next_j_advance.max(span.saturating_sub(back));
            }
            j += next_j_advance;
        } else {
            j += 1;
        }
    }

    best_anchor
}

fn bounded_lcs_fallback(
    old_mid: &[HashedLine<'_>],
    old_base: usize,
    new_mid: &[HashedLine<'_>],
    new_base: usize,
    out: &mut Vec<DiffOp>,
) {
    if old_mid.len().saturating_mul(new_mid.len()) > 65_536 {
        out.push(DiffOp::Delete {
            old_start: old_base,
            len: old_mid.len(),
        });
        out.push(DiffOp::Insert {
            new_start: new_base,
            len: new_mid.len(),
        });
        return;
    }

    let n = old_mid.len();
    let m = new_mid.len();
    let stride = m + 1;
    let mut dp = vec![0u32; (n + 1) * stride];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i * stride + j] = if old_mid[i] == new_mid[j] {
                dp[(i + 1) * stride + (j + 1)] + 1
            } else {
                dp[(i + 1) * stride + j].max(dp[i * stride + (j + 1)])
            };
        }
    }

    let mut i = 0usize;
    let mut j = 0usize;
    while i < n && j < m {
        if old_mid[i] == new_mid[j] {
            out.push(DiffOp::Equal {
                old_start: old_base + i,
                new_start: new_base + j,
                len: 1,
            });
            i += 1;
            j += 1;
        } else if dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)] {
            out.push(DiffOp::Delete {
                old_start: old_base + i,
                len: 1,
            });
            i += 1;
        } else {
            out.push(DiffOp::Insert {
                new_start: new_base + j,
                len: 1,
            });
            j += 1;
        }
    }
    if i < n {
        out.push(DiffOp::Delete {
            old_start: old_base + i,
            len: n - i,
        });
    }
    if j < m {
        out.push(DiffOp::Insert {
            new_start: new_base + j,
            len: m - j,
        });
    }
}

fn coalesce_ops(ops: Vec<DiffOp>) -> Vec<DiffOp> {
    let mut merged: Vec<DiffOp> = Vec::with_capacity(ops.len());
    for op in ops {
        match (merged.last_mut(), op) {
            (
                Some(DiffOp::Equal {
                    old_start: os,
                    new_start: ns,
                    len: l,
                }),
                DiffOp::Equal {
                    old_start,
                    new_start,
                    len,
                },
            ) if *os + *l == old_start && *ns + *l == new_start => {
                *l += len;
            }
            (
                Some(DiffOp::Delete {
                    old_start: os,
                    len: l,
                }),
                DiffOp::Delete { old_start, len },
            ) if *os + *l == old_start => {
                *l += len;
            }
            (
                Some(DiffOp::Insert {
                    new_start: ns,
                    len: l,
                }),
                DiffOp::Insert { new_start, len },
            ) if *ns + *l == new_start => {
                *l += len;
            }
            (_, next) => merged.push(next),
        }
    }
    merged
}

pub fn unified_hunks(old_bytes: &[u8], new_bytes: &[u8], context_lines: usize) -> Vec<DiffHunk> {
    let old_lines = split_lines_bytes(old_bytes);
    let new_lines = split_lines_bytes(new_bytes);
    let ops = histogram_diff_lines(old_bytes, new_bytes);

    let mut flat: Vec<DiffLine> = Vec::new();
    let mut change_indices: Vec<usize> = Vec::new();
    for op in &ops {
        match *op {
            DiffOp::Equal {
                old_start,
                new_start,
                len,
            } => {
                for k in 0..len {
                    flat.push(DiffLine {
                        kind: DiffLineKind::Context,
                        old_lineno: Some(old_start + k + 1),
                        new_lineno: Some(new_start + k + 1),
                        content: display_line(old_lines[old_start + k]),
                    });
                }
            }
            DiffOp::Delete { old_start, len } => {
                for k in 0..len {
                    change_indices.push(flat.len());
                    flat.push(DiffLine {
                        kind: DiffLineKind::Delete,
                        old_lineno: Some(old_start + k + 1),
                        new_lineno: None,
                        content: display_line(old_lines[old_start + k]),
                    });
                }
            }
            DiffOp::Insert { new_start, len } => {
                for k in 0..len {
                    change_indices.push(flat.len());
                    flat.push(DiffLine {
                        kind: DiffLineKind::Insert,
                        old_lineno: None,
                        new_lineno: Some(new_start + k + 1),
                        content: display_line(new_lines[new_start + k]),
                    });
                }
            }
        }
    }

    if change_indices.is_empty() {
        return Vec::new();
    }

    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for idx in change_indices {
        let start = idx.saturating_sub(context_lines);
        let end = (idx + 1 + context_lines).min(flat.len());
        if let Some(last) = ranges.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            ranges.push((start, end));
        }
    }

    let mut hunks = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        let slice = flat[start..end].to_vec();
        let old_start = slice.iter().find_map(|l| l.old_lineno).unwrap_or(1);
        let new_start = slice.iter().find_map(|l| l.new_lineno).unwrap_or(1);
        let old_count = slice
            .iter()
            .filter(|l| matches!(l.kind, DiffLineKind::Context | DiffLineKind::Delete))
            .count();
        let new_count = slice
            .iter()
            .filter(|l| matches!(l.kind, DiffLineKind::Context | DiffLineKind::Insert))
            .count();
        hunks.push(DiffHunk {
            old_start,
            old_lines: old_count,
            new_start,
            new_lines: new_count,
            lines: slice,
        });
    }
    hunks
}
