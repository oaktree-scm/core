use crate::CryptoError;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    self, EcdsaKeyPair, KeyPair, RsaPublicKeyComponents, UnparsedPublicKey, VerificationAlgorithm,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Jwk {
    pub kty: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    #[serde(default, rename = "use", skip_serializing_if = "Option::is_none")]
    pub key_use: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct JwkSet {
    pub keys: Vec<Jwk>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Header {
    alg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    typ: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    crit: Option<Vec<String>>,
}

fn part(value: &Option<String>) -> Result<Vec<u8>, CryptoError> {
    let text = value.as_deref().ok_or(CryptoError::InvalidPublicKey)?;
    URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| CryptoError::InvalidPublicKey)
}

impl Jwk {
    fn allows(&self, header: &Header) -> bool {
        let right_id = header.kid.is_none() || self.kid.is_none() || self.kid == header.kid;
        let right_algorithm = self.alg.as_ref().is_none_or(|alg| *alg == header.alg);
        let right_use = self.key_use.as_deref().is_none_or(|purpose| purpose == "sig");
        right_id && right_algorithm && right_use
    }

    fn verify(&self, alg: &str, message: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        let bad = |_| CryptoError::SignatureVerificationFailed;
        let curve = self.crv.as_deref();
        match (alg, self.kty.as_str()) {
            ("RS256" | "RS384" | "RS512" | "PS256", "RSA") => {
                let key = RsaPublicKeyComponents {
                    n: part(&self.n)?,
                    e: part(&self.e)?,
                };
                let parameters = match alg {
                    "RS256" => &signature::RSA_PKCS1_2048_8192_SHA256,
                    "RS384" => &signature::RSA_PKCS1_2048_8192_SHA384,
                    "RS512" => &signature::RSA_PKCS1_2048_8192_SHA512,
                    _ => &signature::RSA_PSS_2048_8192_SHA256,
                };
                key.verify(parameters, message, sig).map_err(bad)
            }
            ("ES256", "EC") if curve == Some("P-256") => {
                self.verify_point(&signature::ECDSA_P256_SHA256_FIXED, message, sig)
            }
            ("ES384", "EC") if curve == Some("P-384") => {
                self.verify_point(&signature::ECDSA_P384_SHA384_FIXED, message, sig)
            }
            ("EdDSA", "OKP") if curve == Some("Ed25519") => {
                UnparsedPublicKey::new(&signature::ED25519, part(&self.x)?)
                    .verify(message, sig)
                    .map_err(bad)
            }
            _ => Err(CryptoError::SignatureVerificationFailed),
        }
    }

    fn verify_point(
        &self,
        algorithm: &'static dyn VerificationAlgorithm,
        message: &[u8],
        sig: &[u8],
    ) -> Result<(), CryptoError> {
        let point = [vec![4u8], part(&self.x)?, part(&self.y)?].concat();
        UnparsedPublicKey::new(algorithm, point)
            .verify(message, sig)
            .map_err(|_| CryptoError::SignatureVerificationFailed)
    }
}

pub fn verify_jwt<T: DeserializeOwned>(jwt: &str, keys: &JwkSet) -> Result<T, CryptoError> {
    let invalid = || CryptoError::InvalidSignature;
    let (signed, sig) = jwt.rsplit_once('.').ok_or_else(invalid)?;
    let (header, claims) = signed.split_once('.').ok_or_else(invalid)?;
    let decode = |text: &str| URL_SAFE_NO_PAD.decode(text).map_err(|_| invalid());
    let header: Header = serde_json::from_slice(&decode(header)?).map_err(|_| invalid())?;
    if header.crit.is_some() {
        return Err(invalid());
    }
    let sig = decode(sig)?;
    keys.keys
        .iter()
        .filter(|key| key.allows(&header))
        .find(|key| key.verify(&header.alg, signed.as_bytes(), &sig).is_ok())
        .ok_or(CryptoError::SignatureVerificationFailed)?;
    serde_json::from_slice(&decode(claims)?).map_err(|_| invalid())
}

pub struct JwtSigner {
    pair: EcdsaKeyPair,
    encoded: Zeroizing<Vec<u8>>,
}

impl JwtSigner {
    pub fn generate() -> Result<Self, CryptoError> {
        let document = EcdsaKeyPair::generate_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &SystemRandom::new(),
        )
        .map_err(|_| CryptoError::Entropy)?;
        Self::from_pkcs8(document.as_ref())
    }

    pub fn from_pkcs8(encoded: &[u8]) -> Result<Self, CryptoError> {
        let pair = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, encoded)
            .map_err(|_| CryptoError::InvalidSecretKey)?;
        Ok(Self {
            pair,
            encoded: Zeroizing::new(encoded.to_vec()),
        })
    }

    pub fn as_pkcs8(&self) -> &[u8] {
        &self.encoded
    }

    pub fn jwk(&self) -> Jwk {
        let point = self.pair.public_key().as_ref();
        let (x, y) = point[1..].split_at(32);
        Jwk {
            kty: "EC".to_string(),
            kid: Some(crate::sha256_hex(point)[..32].to_string()),
            alg: Some("ES256".to_string()),
            key_use: Some("sig".to_string()),
            crv: Some("P-256".to_string()),
            x: Some(URL_SAFE_NO_PAD.encode(x)),
            y: Some(URL_SAFE_NO_PAD.encode(y)),
            n: None,
            e: None,
        }
    }

    pub fn sign(&self, claims: &impl Serialize) -> Result<String, CryptoError> {
        let encode = |value: Result<Vec<u8>, serde_json::Error>| {
            value
                .map(|bytes| URL_SAFE_NO_PAD.encode(bytes))
                .map_err(|_| CryptoError::InvalidSignature)
        };
        let header = Header {
            alg: "ES256".to_string(),
            kid: self.jwk().kid,
            typ: Some("JWT".to_string()),
            crit: None,
        };
        let signed = format!(
            "{}.{}",
            encode(serde_json::to_vec(&header))?,
            encode(serde_json::to_vec(claims))?
        );
        let sig = self
            .pair
            .sign(&SystemRandom::new(), signed.as_bytes())
            .map_err(|_| CryptoError::Entropy)?;
        Ok(format!("{signed}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::rsa::KeySize;
    use aws_lc_rs::signature::{Ed25519KeyPair, RsaKeyPair};

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
    type Signs = Box<dyn Fn(&[u8]) -> TestResult<Vec<u8>>>;

    fn encode(bytes: impl AsRef<[u8]>) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    fn key(kty: &str) -> Jwk {
        Jwk {
            kty: kty.to_string(),
            kid: None,
            alg: None,
            key_use: None,
            crv: None,
            x: None,
            y: None,
            n: None,
            e: None,
        }
    }

    fn signers() -> TestResult<Vec<(&'static str, Jwk, Signs)>> {
        let mut all: Vec<(&'static str, Jwk, Signs)> = Vec::new();
        let schemes: [(&str, &'static dyn signature::RsaEncoding); 4] = [
            ("RS256", &signature::RSA_PKCS1_SHA256),
            ("RS384", &signature::RSA_PKCS1_SHA384),
            ("RS512", &signature::RSA_PKCS1_SHA512),
            ("PS256", &signature::RSA_PSS_SHA256),
        ];
        for (alg, scheme) in schemes {
            let pair = RsaKeyPair::generate(KeySize::Rsa2048)?;
            let public = pair.public_key();
            let jwk = Jwk {
                n: Some(encode(public.modulus().big_endian_without_leading_zero())),
                e: Some(encode(public.exponent().big_endian_without_leading_zero())),
                ..key("RSA")
            };
            let sign = move |message: &[u8]| {
                let mut sig = vec![0; pair.public_modulus_len()];
                pair.sign(scheme, &SystemRandom::new(), message, &mut sig)?;
                Ok(sig)
            };
            all.push((alg, jwk, Box::new(sign)));
        }
        let curves: [(&str, &str, &'static signature::EcdsaSigningAlgorithm); 2] = [
            ("ES256", "P-256", &signature::ECDSA_P256_SHA256_FIXED_SIGNING),
            ("ES384", "P-384", &signature::ECDSA_P384_SHA384_FIXED_SIGNING),
        ];
        for (alg, curve, scheme) in curves {
            let pair = EcdsaKeyPair::generate(scheme)?;
            let point = &pair.public_key().as_ref()[1..];
            let (x, y) = point.split_at(point.len() / 2);
            let jwk = Jwk {
                crv: Some(curve.to_string()),
                x: Some(encode(x)),
                y: Some(encode(y)),
                ..key("EC")
            };
            let sign = move |message: &[u8]| {
                Ok(pair.sign(&SystemRandom::new(), message)?.as_ref().to_vec())
            };
            all.push((alg, jwk, Box::new(sign)));
        }
        let pair = Ed25519KeyPair::generate()?;
        let jwk = Jwk {
            crv: Some("Ed25519".to_string()),
            x: Some(encode(pair.public_key())),
            ..key("OKP")
        };
        all.push(("EdDSA", jwk, Box::new(move |message| Ok(pair.sign(message).as_ref().to_vec()))));
        Ok(all)
    }

    fn token(header: &str, claims: &str, sign: &Signs) -> TestResult<String> {
        let signed = format!("{}.{}", encode(header), encode(claims));
        let sig = sign(signed.as_bytes())?;
        Ok(format!("{signed}.{}", encode(sig)))
    }

    fn accepts(token: &str, keys: &[Jwk]) -> bool {
        let keys = JwkSet { keys: keys.to_vec() };
        verify_jwt::<serde_json::Value>(token, &keys).is_ok()
    }

    #[test]
    fn a_token_from_another_service_is_only_taken_with_its_own_key_and_algorithm() -> TestResult {
        let signers = signers()?;
        let claims = r#"{"sub":"alice"}"#;
        for (alg, jwk, sign) in &signers {
            let good = token(&format!(r#"{{"alg":"{alg}"}}"#), claims, sign)?;
            for (other, theirs, _) in &signers {
                assert_eq!(accepts(&good, std::slice::from_ref(theirs)), alg == other, "{alg} {other}");
                let renamed = token(&format!(r#"{{"alg":"{other}"}}"#), claims, sign)?;
                assert_eq!(accepts(&renamed, std::slice::from_ref(jwk)), alg == other, "{alg} {other}");
            }
            let every: Vec<Jwk> = signers.iter().map(|(_, jwk, _)| jwk.clone()).collect();
            assert!(accepts(&good, &every));
            assert!(!accepts(&good, &[]));

            let parts: Vec<&str> = good.split('.').collect();
            let swapped = format!("{}.{}.{}", parts[0], encode(r#"{"sub":"mallory"}"#), parts[2]);
            let cut = &good[..good.len() - 4];
            let unsigned = format!("{}.{}.", encode(r#"{"alg":"none"}"#), parts[1]);
            let bare = format!("{}.{}.", parts[0], parts[1]);
            for forged in [swapped.as_str(), cut, &unsigned, &bare, parts[1], ""] {
                assert!(!accepts(forged, &every), "{alg}: {forged}");
            }
            let must = token(&format!(r#"{{"alg":"{alg}","crit":["exp"]}}"#), claims, sign)?;
            assert!(!accepts(&must, &every));

            let named = |kid: Option<&str>, only: Option<&str>, purpose: Option<&str>| Jwk {
                kid: kid.map(str::to_string),
                alg: only.map(str::to_string),
                key_use: purpose.map(str::to_string),
                ..jwk.clone()
            };
            let with_id = token(&format!(r#"{{"alg":"{alg}","kid":"one"}}"#), claims, sign)?;
            for (held, fine) in [
                (named(Some("one"), Some(alg), Some("sig")), true),
                (named(None, None, None), true),
                (named(Some("two"), None, None), false),
                (named(None, Some("HS256"), None), false),
                (named(None, None, Some("enc")), false),
            ] {
                assert_eq!(accepts(&with_id, &[held]), fine, "{alg}");
            }
        }
        Ok(())
    }

    #[test]
    fn a_broken_or_weak_key_is_never_used() -> TestResult {
        for (alg, jwk, sign) in &signers()? {
            let good = token(&format!(r#"{{"alg":"{alg}"}}"#), "{}", sign)?;
            for value in [None, Some(String::new()), Some("!".to_string()), Some(encode([1]))] {
                let broken = Jwk {
                    x: jwk.x.as_ref().and(value.clone()),
                    n: jwk.n.as_ref().and(value),
                    ..jwk.clone()
                };
                assert!(!accepts(&good, &[broken]), "{alg}");
            }
            let elsewhere = Jwk {
                crv: Some("P-521".to_string()),
                kty: if jwk.n.is_some() { "EC" } else { "RSA" }.to_string(),
                ..jwk.clone()
            };
            assert!(!accepts(&good, &[elsewhere]), "{alg}");
        }
        Ok(())
    }
}
