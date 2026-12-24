use oaktree_crypto::{HashDomain, ObjectId, hash_domain};
use serde::{Deserialize, Serialize};
use crate::CoreError;
use crate::codec::{CanonicalReader, CanonicalWriter};

pub const INLINE_BLOB_MAX_BYTES: usize = 65_536;

const fn generate_gear_table() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut i = 0usize;
    while i < 256 {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z = z ^ (z >> 31);
        table[i] = z;
        i += 1;
    }
    table
}

const GEAR_TABLE: [u64; 256] = generate_gear_table();

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkerParams {
    pub min_size: usize,
    pub avg_size: usize,
    pub max_size: usize,
    pub inline_threshold: usize,
}

impl Default for ChunkerParams {
    fn default() -> Self {
        Self {
            min_size: 16_384,
            avg_size: 32_768,
            max_size: 131_072,
            inline_threshold: INLINE_BLOB_MAX_BYTES,
        }
    }
}

impl ChunkerParams {
    const fn mask_for_bits(bits: u32) -> u64 {
        if bits == 0 {
            0
        } else if bits >= 64 {
            u64::MAX
        } else {
            ((1u64 << bits) - 1) << (64 - bits)
        }
    }

    pub fn masks(&self) -> (u64, u64) {
        let bits = (self.avg_size.max(256).ilog2()).clamp(8, 28);
        let mask_small = Self::mask_for_bits(bits + 1);
        let mask_large = Self::mask_for_bits(bits.saturating_sub(1));
        (mask_small, mask_large)
    }
}

#[derive(Debug, Clone)]
pub struct RawChunk {
    pub id: ObjectId,
    pub offset: u64,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkSlice {
    pub chunk_id: ObjectId,
    pub offset: u64,
    pub len: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlobDescriptor {
    Inline {
        chunk_id: ObjectId,
        size: u64,
    },
    Chunked {
        chunks: Vec<ChunkSlice>,
        total_size: u64,
    },
}

impl BlobDescriptor {
    pub fn total_size(&self) -> u64 {
        match self {
            Self::Inline { size, .. } => *size,
            Self::Chunked { total_size, .. } => *total_size,
        }
    }

    pub fn chunk_ids(&self) -> Vec<ObjectId> {
        match self {
            Self::Inline { chunk_id, .. } => vec![*chunk_id],
            Self::Chunked { chunks, .. } => chunks.iter().map(|c| c.chunk_id).collect(),
        }
    }

    pub fn encode_canonical(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_capacity(128);
        match self {
            Self::Inline { chunk_id, size } => {
                w.write_u8(0);
                w.write_fixed(chunk_id.as_bytes());
                w.write_u64(*size);
            }
            Self::Chunked { chunks, total_size } => {
                w.write_u8(1);
                w.write_u64(*total_size);
                w.write_u32(chunks.len() as u32);
                for c in chunks {
                    w.write_fixed(c.chunk_id.as_bytes());
                    w.write_u64(c.offset);
                    w.write_u32(c.len);
                }
            }
        }
        w.into_vec()
    }

    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, CoreError> {
        let mut r = CanonicalReader::new(bytes)?;
        let tag = r.read_u8()?;
        let desc = match tag {
            0 => {
                let chunk_id = ObjectId::from_bytes(r.read_fixed::<32>()?);
                let size = r.read_u64()?;
                Self::Inline { chunk_id, size }
            }
            1 => {
                let total_size = r.read_u64()?;
                let count = r.read_count(262_144)?;
                let mut chunks = Vec::with_capacity(count.min(4096));
                let mut expected_offset = 0u64;
                for _ in 0..count {
                    let chunk_id = ObjectId::from_bytes(r.read_fixed::<32>()?);
                    let offset = r.read_u64()?;
                    let len = r.read_u32()?;
                    if offset != expected_offset {
                        return Err(CoreError::Decode("non-contiguous chunk slice offset".to_string()));
                    }
                    expected_offset = expected_offset.saturating_add(u64::from(len));
                    chunks.push(ChunkSlice {
                        chunk_id,
                        offset,
                        len,
                    });
                }
                if expected_offset != total_size {
                    return Err(CoreError::Decode("chunk sum does not equal total_size".to_string()));
                }
                Self::Chunked { chunks, total_size }
            }
            _ => return Err(CoreError::Decode("unknown blob descriptor tag".to_string())),
        };
        r.ensure_finished()?;
        Ok(desc)
    }

    pub fn blob_id(&self) -> ObjectId {
        hash_domain(HashDomain::Blob, &self.encode_canonical())
    }
}

pub struct FastCdcChunker {
    params: ChunkerParams,
}

impl FastCdcChunker {
    pub fn new(params: ChunkerParams) -> Self {
        Self { params }
    }

    pub fn chunk_bytes(&self, data: &[u8]) -> (ObjectId, BlobDescriptor, Vec<RawChunk>) {
        if data.len() <= self.params.inline_threshold {
            let chunk_id = hash_domain(HashDomain::Chunk, data);
            let desc = BlobDescriptor::Inline {
                chunk_id,
                size: data.len() as u64,
            };
            let blob_id = desc.blob_id();
            let raw = vec![RawChunk {
                id: chunk_id,
                offset: 0,
                data: data.to_vec(),
            }];
            return (blob_id, desc, raw);
        }

        let (mask_s, mask_l) = self.params.masks();
        let mut raw_chunks = Vec::new();
        let mut slices = Vec::new();
        let mut pos = 0usize;
        let total_len = data.len();

        while pos < total_len {
            let cut = self.next_cut(&data[pos..], mask_s, mask_l);
            let slice_bytes = &data[pos..pos + cut];
            let chunk_id = hash_domain(HashDomain::Chunk, slice_bytes);
            let offset = pos as u64;
            slices.push(ChunkSlice {
                chunk_id,
                offset,
                len: cut as u32,
            });
            raw_chunks.push(RawChunk {
                id: chunk_id,
                offset,
                data: slice_bytes.to_vec(),
            });
            pos += cut;
        }

        let desc = BlobDescriptor::Chunked {
            chunks: slices,
            total_size: total_len as u64,
        };
        let blob_id = desc.blob_id();
        (blob_id, desc, raw_chunks)
    }

    pub fn scan_slices(&self, data: &[u8]) -> (ObjectId, BlobDescriptor) {
        if data.len() <= self.params.inline_threshold {
            let chunk_id = hash_domain(HashDomain::Chunk, data);
            let desc = BlobDescriptor::Inline {
                chunk_id,
                size: data.len() as u64,
            };
            return (desc.blob_id(), desc);
        }
        let (mask_s, mask_l) = self.params.masks();
        let mut slices = Vec::with_capacity(data.len() / self.params.avg_size.max(1) + 2);
        let mut pos = 0usize;
        let total_len = data.len();
        while pos < total_len {
            let cut = self.next_cut(&data[pos..], mask_s, mask_l);
            let chunk_id = hash_domain(HashDomain::Chunk, &data[pos..pos + cut]);
            slices.push(ChunkSlice {
                chunk_id,
                offset: pos as u64,
                len: cut as u32,
            });
            pos += cut;
        }
        let desc = BlobDescriptor::Chunked {
            chunks: slices,
            total_size: total_len as u64,
        };
        (desc.blob_id(), desc)
    }

    fn next_cut(&self, buf: &[u8], mask_s: u64, mask_l: u64) -> usize {
        let n = buf.len();
        if n <= self.params.min_size {
            return n;
        }
        let max_n = n.min(self.params.max_size);
        let center = self.params.avg_size.min(max_n);
        let mut fp = 0u64;
        let mut i = self.params.min_size;

        while i < center {
            fp = (fp << 1).wrapping_add(GEAR_TABLE[buf[i] as usize]);
            if (fp & mask_s) == 0 {
                return i + 1;
            }
            i += 1;
        }

        while i < max_n {
            fp = (fp << 1).wrapping_add(GEAR_TABLE[buf[i] as usize]);
            if (fp & mask_l) == 0 {
                return i + 1;
            }
            i += 1;
        }

        max_n
    }
}
