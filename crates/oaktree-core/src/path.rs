use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use crate::CoreError;
use crate::sanitize::contains_forbidden_singleline_char;

pub const MAX_PATH_BYTES: usize = 4096;
pub const MAX_PATH_DEPTH: usize = 128;
pub const MAX_SEGMENT_BYTES: usize = 255;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RepoPath(String);

impl RepoPath {
    pub fn new(raw: impl AsRef<str>) -> Result<Self, CoreError> {
        let s = raw.as_ref();
        if s.is_empty() {
            return Err(CoreError::InvalidPath("empty path".to_string()));
        }
        if s.len() > MAX_PATH_BYTES {
            return Err(CoreError::InvalidPath("path exceeds max byte length".to_string()));
        }
        if s.starts_with('/') || s.ends_with('/') {
            return Err(CoreError::InvalidPath("leading or trailing slash forbidden".to_string()));
        }
        if s.contains('\\') || contains_forbidden_singleline_char(s) {
            return Err(CoreError::InvalidPath(
                "control character, bidi override, zero-width, or backslash forbidden".to_string(),
            ));
        }
        let mut depth = 0usize;
        for seg in s.split('/') {
            depth += 1;
            if depth > MAX_PATH_DEPTH {
                return Err(CoreError::InvalidPath("path exceeds max depth".to_string()));
            }
            if seg.len() > MAX_SEGMENT_BYTES {
                return Err(CoreError::InvalidPath(format!(
                    "path segment is longer than {MAX_SEGMENT_BYTES} bytes"
                )));
            }
            if seg.is_empty()
                || seg == "."
                || seg == ".."
                || seg.eq_ignore_ascii_case(".oak")
                || seg.eq_ignore_ascii_case(".git")
            {
                return Err(CoreError::InvalidPath(format!("forbidden path segment: {seg}")));
            }
        }
        Ok(Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub fn components(&self) -> impl Iterator<Item = &str> {
        self.0.split('/')
    }

    pub fn split_first(&self) -> (&str, Option<&str>) {
        match self.0.split_once('/') {
            Some((head, tail)) => (head, Some(tail)),
            None => (self.0.as_str(), None),
        }
    }

    pub fn parent(&self) -> Option<Self> {
        self.parent_str().map(|parent| Self(parent.into()))
    }

    pub fn join(&self, name: &str) -> Result<Self, CoreError> {
        Self::new(format!("{self}/{name}"))
    }

    pub fn parent_str(&self) -> Option<&str> {
        self.0.rsplit_once('/').map(|(p, _)| p)
    }

    pub fn file_name(&self) -> &str {
        match self.0.rsplit_once('/') {
            Some((_, name)) => name,
            None => self.0.as_str(),
        }
    }

    pub fn matches_prefix(&self, prefix: &RepoPath) -> bool {
        if self.0 == prefix.0 {
            return true;
        }
        self.0
            .strip_prefix(prefix.as_str())
            .is_some_and(|rest| rest.starts_with('/'))
    }
}

pub fn validate_safe_symlink_target(
    link_path: &RepoPath,
    target_bytes: &[u8],
) -> Result<String, CoreError> {
    if target_bytes.is_empty() || target_bytes.len() > MAX_PATH_BYTES {
        return Err(CoreError::InvalidPath("invalid symlink target length".to_string()));
    }
    let target = std::str::from_utf8(target_bytes)
        .map_err(|_| CoreError::InvalidPath("non-utf8 symlink target".to_string()))?;
    if target.starts_with('/') || target.contains('\\') || contains_forbidden_singleline_char(target)
    {
        return Err(CoreError::InvalidPath(
            "absolute, backslash, control, or bidi symlink target forbidden".to_string(),
        ));
    }
    let mut stack: Vec<&str> = match link_path.parent_str() {
        Some(parent) => parent.split('/').collect(),
        None => Vec::new(),
    };
    for seg in target.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if stack.pop().is_none() {
                return Err(CoreError::InvalidPath(
                    "symlink target escapes workspace root".to_string(),
                ));
            }
            continue;
        }
        if seg.eq_ignore_ascii_case(".oak") || seg.eq_ignore_ascii_case(".git") {
            return Err(CoreError::InvalidPath(
                "symlink target enters reserved metadata directory".to_string(),
            ));
        }
        stack.push(seg);
        if stack.len() > MAX_PATH_DEPTH {
            return Err(CoreError::InvalidPath("symlink target exceeds max depth".to_string()));
        }
    }
    if stack.is_empty() {
        return Err(CoreError::InvalidPath(
            "symlink target resolves to workspace root".to_string(),
        ));
    }
    Ok(target.to_string())
}

impl fmt::Debug for RepoPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RepoPath({:?})", self.0)
    }
}

impl fmt::Display for RepoPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for RepoPath {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl JsonSchema for RepoPath {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("RepoPath")
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({ "type": "string", "maxLength": MAX_PATH_BYTES })
    }
}

impl Serialize for RepoPath {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RepoPath {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::new(s).map_err(serde::de::Error::custom)
    }
}
