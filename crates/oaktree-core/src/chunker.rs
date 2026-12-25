use oaktree_crypto::{HashDomain, ObjectId, hash_domain};
use serde::{Deserialize, Serialize};
use std::io::{self, Read};
use crate::CoreError;
use crate::codec::{CanonicalReader, CanonicalWriter};

pub const INLINE_BLOB_MAX_BYTES: usize = 65_536;
const SMALLEST_PART: usize = 16_384;
const MOST_PARTS: usize = 1 << 20;
pub const LARGEST_FILE_BYTES: u64 = (SMALLEST_PART * MOST_PARTS) as u64;
const STREAM_WINDOW: usize = 4 << 20;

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
            min_size: SMALLEST_PART,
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
                let count = r.read_count(MOST_PARTS)?;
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

    fn whole(&self, data: &[u8]) -> Option<BlobDescriptor> {
        (data.len() <= self.params.inline_threshold).then(|| BlobDescriptor::Inline {
            chunk_id: hash_domain(HashDomain::Chunk, data),
            size: data.len() as u64,
        })
    }

    fn cut_up(&self, data: &[u8], is_the_end: bool, slices: &mut Vec<ChunkSlice>) -> usize {
        let (mask_s, mask_l) = self.params.masks();
        let mut pos = 0;
        while pos < data.len() && (is_the_end || data.len() - pos >= self.params.max_size) {
            let cut = self.next_cut(&data[pos..], mask_s, mask_l);
            slices.push(ChunkSlice {
                chunk_id: hash_domain(HashDomain::Chunk, &data[pos..pos + cut]),
                offset: slices.last().map_or(0, |last| last.offset + u64::from(last.len)),
                len: cut as u32,
            });
            pos += cut;
        }
        pos
    }

    pub fn chunk_bytes(&self, data: &[u8]) -> (ObjectId, BlobDescriptor, Vec<RawChunk>) {
        let (blob_id, desc) = self.scan_slices(data);
        let raw = |id: ObjectId, offset: u64, len: usize| RawChunk {
            id,
            offset,
            data: data[offset as usize..offset as usize + len].to_vec(),
        };
        let chunks = match &desc {
            BlobDescriptor::Inline { chunk_id, .. } => vec![raw(*chunk_id, 0, data.len())],
            BlobDescriptor::Chunked { chunks, .. } => {
                chunks.iter().map(|c| raw(c.chunk_id, c.offset, c.len as usize)).collect()
            }
        };
        (blob_id, desc, chunks)
    }

    pub fn scan_slices(&self, data: &[u8]) -> (ObjectId, BlobDescriptor) {
        let desc = self.whole(data).unwrap_or_else(|| {
            let mut chunks = Vec::with_capacity(data.len() / self.params.avg_size.max(1) + 2);
            self.cut_up(data, true, &mut chunks);
            BlobDescriptor::Chunked {
                chunks,
                total_size: data.len() as u64,
            }
        });
        (desc.blob_id(), desc)
    }

    pub fn scan<E: From<io::Error>>(
        &self,
        source: &mut impl Read,
        mut each: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(ObjectId, BlobDescriptor), E> {
        let window = STREAM_WINDOW.max(2 * self.params.max_size);
        let mut chunks: Vec<ChunkSlice> = Vec::new();
        let mut total_size = 0;
        let mut held = Vec::new();
        loop {
            let wanted = window - held.len();
            let read = source.by_ref().take(wanted as u64).read_to_end(&mut held)?;
            total_size += read as u64;
            let is_the_end = read < wanted;
            if is_the_end && chunks.is_empty() && let Some(desc) = self.whole(&held) {
                each(&held)?;
                return Ok((desc.blob_id(), desc));
            }
            let known = chunks.len();
            let used = self.cut_up(&held, is_the_end, &mut chunks);
            if chunks.len() > MOST_PARTS {
                return Err(E::from(io::Error::new(
                    io::ErrorKind::FileTooLarge,
                    format!("a file may have at most {LARGEST_FILE_BYTES} bytes"),
                )));
            }
            let mut from = 0;
            for chunk in &chunks[known..] {
                let to = from + chunk.len as usize;
                each(&held[from..to])?;
                from = to;
            }
            held.drain(..used);
            if is_the_end {
                break;
            }
        }
        let desc = BlobDescriptor::Chunked { chunks, total_size };
        Ok((desc.blob_id(), desc))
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
