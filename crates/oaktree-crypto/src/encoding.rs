use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::de::{Error, SeqAccess, Visitor};
use serde::{Deserializer, Serializer};
use std::fmt;

struct Base64Bytes;

impl<'de> Visitor<'de> for Base64Bytes {
    type Value = Vec<u8>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("base64url text or raw bytes")
    }

    fn visit_str<E: Error>(self, text: &str) -> Result<Vec<u8>, E> {
        URL_SAFE_NO_PAD.decode(text).map_err(E::custom)
    }

    fn visit_bytes<E: Error>(self, bytes: &[u8]) -> Result<Vec<u8>, E> {
        Ok(bytes.to_vec())
    }

    fn visit_byte_buf<E: Error>(self, bytes: Vec<u8>) -> Result<Vec<u8>, E> {
        Ok(bytes)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Vec<u8>, A::Error> {
        let mut bytes = Vec::new();
        while let Some(byte) = items.next_element()? {
            bytes.push(byte);
        }
        Ok(bytes)
    }
}

pub fn serialize<S: Serializer>(bytes: &impl AsRef<[u8]>, out: S) -> Result<S::Ok, S::Error> {
    if out.is_human_readable() {
        out.serialize_str(&URL_SAFE_NO_PAD.encode(bytes))
    } else {
        out.serialize_bytes(bytes.as_ref())
    }
}

pub fn deserialize<'de, D, B>(input: D) -> Result<B, D::Error>
where
    D: Deserializer<'de>,
    B: TryFrom<Vec<u8>>,
{
    let bytes = if input.is_human_readable() {
        input.deserialize_str(Base64Bytes)?
    } else {
        input.deserialize_byte_buf(Base64Bytes)?
    };
    let length = bytes.len();
    B::try_from(bytes).map_err(|_| D::Error::custom(format!("unexpected length {length}")))
}

pub fn hex_bytes<'de, D, const N: usize>(input: D) -> Result<[u8; N], D::Error>
where
    D: Deserializer<'de>,
{
    struct Hex<const N: usize>;

    impl<const N: usize> Visitor<'_> for Hex<N> {
        type Value = [u8; N];

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{} hexadecimal digits", N * 2)
        }

        fn visit_str<E: Error>(self, text: &str) -> Result<[u8; N], E> {
            let mut bytes = [0u8; N];
            hex::decode_to_slice(text, &mut bytes).map_err(E::custom)?;
            Ok(bytes)
        }
    }

    input.deserialize_str(Hex)
}

pub fn to_hex<S: Serializer>(bytes: &impl AsRef<[u8]>, out: S) -> Result<S::Ok, S::Error> {
    out.serialize_str(&hex::encode(bytes))
}

pub mod key_id {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(id: &[u8; 16], out: S) -> Result<S::Ok, S::Error> {
        super::to_hex(id, out)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(input: D) -> Result<[u8; 16], D::Error> {
        super::hex_bytes(input)
    }

    pub mod optional {
        use super::{Deserialize, Deserializer, Serialize, Serializer};

        #[derive(Serialize, Deserialize)]
        struct KeyId(#[serde(with = "super")] [u8; 16]);

        pub fn serialize<S: Serializer>(id: &Option<[u8; 16]>, out: S) -> Result<S::Ok, S::Error> {
            id.map(KeyId).serialize(out)
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            input: D,
        ) -> Result<Option<[u8; 16]>, D::Error> {
            Ok(Option::<KeyId>::deserialize(input)?.map(|id| id.0))
        }
    }
}
