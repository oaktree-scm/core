use oaktree_crypto::{HashDomain, ObjectId, hash_domain};
use serde::{Deserialize, Serialize};
use crate::CoreError;

pub const MAX_WIRE_OBJECT_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_WIRE_ITEMS: usize = 1 << 20;
pub const LARGEST_PAGE: usize = 1000;

pub struct CanonicalWriter {
    buf: Vec<u8>,
}

impl CanonicalWriter {
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_fixed<const N: usize>(&mut self, bytes: &[u8; N]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.write_u32(bytes.len() as u32);
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_str(&mut self, s: &str) {
        self.write_bytes(s.as_bytes());
    }
}

pub struct CanonicalReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> CanonicalReader<'a> {
    pub fn new(data: &'a [u8]) -> Result<Self, CoreError> {
        if data.len() > MAX_WIRE_OBJECT_BYTES {
            return Err(CoreError::BoundExceeded);
        }
        Ok(Self { data, pos: 0 })
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    pub fn ensure_finished(&self) -> Result<(), CoreError> {
        if self.pos == self.data.len() {
            Ok(())
        } else {
            Err(CoreError::Decode("trailing bytes after canonical object".to_string()))
        }
    }

    pub fn read_exact(&mut self, len: usize) -> Result<&'a [u8], CoreError> {
        if len > self.remaining() {
            return Err(CoreError::Decode("unexpected end of buffer".to_string()));
        }
        let slice = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    pub fn read_u8(&mut self) -> Result<u8, CoreError> {
        Ok(self.read_exact(1)?[0])
    }

    pub fn read_u32(&mut self) -> Result<u32, CoreError> {
        let b: [u8; 4] = self
            .read_exact(4)?
            .try_into()
            .map_err(|_| CoreError::Decode("u32 slice error".to_string()))?;
        Ok(u32::from_le_bytes(b))
    }

    pub fn read_u64(&mut self) -> Result<u64, CoreError> {
        let b: [u8; 8] = self
            .read_exact(8)?
            .try_into()
            .map_err(|_| CoreError::Decode("u64 slice error".to_string()))?;
        Ok(u64::from_le_bytes(b))
    }

    pub fn read_i64(&mut self) -> Result<i64, CoreError> {
        let b: [u8; 8] = self
            .read_exact(8)?
            .try_into()
            .map_err(|_| CoreError::Decode("i64 slice error".to_string()))?;
        Ok(i64::from_le_bytes(b))
    }

    pub fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], CoreError> {
        let slice = self.read_exact(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    pub fn read_bytes(&mut self, max_len: usize) -> Result<&'a [u8], CoreError> {
        let len = self.read_u32()? as usize;
        if len > max_len || len > self.remaining() {
            return Err(CoreError::BoundExceeded);
        }
        self.read_exact(len)
    }

    pub fn read_string(&mut self, max_len: usize) -> Result<String, CoreError> {
        let raw = self.read_bytes(max_len)?;
        std::str::from_utf8(raw)
            .map(str::to_owned)
            .map_err(|_| CoreError::Decode("invalid utf-8 string".to_string()))
    }

    pub fn read_count(&mut self, max_items: usize) -> Result<usize, CoreError> {
        let count = self.read_u32()? as usize;
        if count > max_items || count > MAX_WIRE_ITEMS {
            return Err(CoreError::BoundExceeded);
        }
        Ok(count)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ObjectKind {
    Chunk,
    BlobDescriptor,
    Changeset,
    TreeNode,
    Derived,
}

impl ObjectKind {
    pub const fn to_tag(self) -> u8 {
        match self {
            Self::Chunk => 1,
            Self::BlobDescriptor => 2,
            Self::Changeset => 3,
            Self::TreeNode => 4,
            Self::Derived => 5,
        }
    }

    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Chunk),
            2 => Some(Self::BlobDescriptor),
            3 => Some(Self::Changeset),
            4 => Some(Self::TreeNode),
            5 => Some(Self::Derived),
            _ => None,
        }
    }

    pub const fn hash_domain(self) -> HashDomain {
        match self {
            Self::Chunk => HashDomain::Chunk,
            Self::BlobDescriptor => HashDomain::Blob,
            Self::Changeset => HashDomain::Changeset,
            Self::TreeNode => HashDomain::Tree,
            Self::Derived => HashDomain::Derived,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawCasWireFrame {
    pub id: ObjectId,
    pub kind: ObjectKind,
    pub raw_len: u32,
    pub compressed: bool,
    pub payload: Vec<u8>,
}

impl RawCasWireFrame {
    pub fn plain(kind: ObjectKind, payload: Vec<u8>) -> Self {
        Self {
            id: hash_domain(kind.hash_domain(), &payload),
            kind,
            raw_len: u32::try_from(payload.len()).unwrap_or(u32::MAX),
            compressed: false,
            payload,
        }
    }
}
