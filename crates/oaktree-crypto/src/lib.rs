pub mod encoding;
pub mod hash;
pub mod jws;
pub mod keyring;
pub mod pq_kem;
pub mod pq_sign;
pub mod tls;

pub use hash::{
    ContentDigests, ContentHasher, HashDomain, ObjectId, blake3_raw, constant_time_eq, hash_chunks, hash_domain, keyed_mac,
    keyed_mac_chunks, sha256, sha256_hex,
};
pub use jws::{Jwk, JwkSet, JwtSigner, verify_jwt};
pub use keyring::{KeyRing, KeySet, RootKey, SealedKeySet};
pub use pq_kem::{
    HybridKemKeypair, HybridKemPublicKey, SealedEnvelope, aead_open_dek, aead_seal_dek,
};
pub use pq_sign::{HybridKeypair, HybridPublicKey, HybridSignature};
pub use tls::{
    CHALLENGE_PROTOCOL, LinkEnd, LinkKey, certificate_lifetime, lifetime_of, challenge_config, link_client_config,
    link_server_config,
    SelfSigned, TrustedRoots, certified_key, client_config, outside_client_config,
    quic_client_config, quic_server_config, self_signed, server_config,
};

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("entropy source failure")]
    Entropy,
    #[error("invalid object id hex encoding")]
    InvalidObjectId,
    #[error("invalid public key encoding")]
    InvalidPublicKey,
    #[error("invalid secret key encoding")]
    InvalidSecretKey,
    #[error("invalid signature encoding")]
    InvalidSignature,
    #[error("hybrid post-quantum signature verification failed")]
    SignatureVerificationFailed,
    #[error("key identifier mismatch")]
    KeyIdMismatch,
    #[error("invalid kem ciphertext or low-order shared secret")]
    KemFailure,
    #[error("authenticated decryption failed")]
    AeadFailure,
    #[error("tls configuration error: {0}")]
    Tls(String),
}

pub fn fill_random(buf: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::fill(buf).map_err(|_| CryptoError::Entropy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls_pki_types::ServerName;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    #[test]
    fn hybrid_pq_signature_rejects_classical_or_pq_single_bit_tamper() -> Result<(), CryptoError> {
        let kp = HybridKeypair::generate()?;
        let pk = kp.public_key();
        let msg = b"changeset-payload-0001";
        let sig = kp.sign(b"oaktree.test.sig", msg);
        pk.verify(b"oaktree.test.sig", msg, &sig)?;

        let mut bad_ed = sig.clone();
        bad_ed.ed25519_sig[0] ^= 0x01;
        assert!(pk.verify(b"oaktree.test.sig", msg, &bad_ed).is_err());

        let mut bad_pq = sig.clone();
        bad_pq.ml_dsa_65_sig[10] ^= 0x01;
        assert!(pk.verify(b"oaktree.test.sig", msg, &bad_pq).is_err());

        assert!(pk.verify(b"oaktree.wrong.domain", msg, &sig).is_err());
        Ok(())
    }

    #[test]
    fn hybrid_pq_kem_rejects_x25519_or_mlkem_or_aad_tamper() -> Result<(), CryptoError> {
        let kp = HybridKemKeypair::generate()?;
        let secret = b"super-secret-runner-credential";
        let aad = b"org=acme;repo=core";
        let env = kp.public_key().seal(aad, secret)?;
        let opened = kp.open(aad, &env)?;
        assert_eq!(opened, secret);

        let (x_sec, ml_dk) = kp.export_secret_parts();
        let restored = HybridKemKeypair::from_secret_parts(x_sec, ml_dk)?;
        assert_eq!(restored.public_key(), kp.public_key());
        assert_eq!(restored.open(aad, &env)?, secret);

        let mut bad_x = env.clone();
        bad_x.ephemeral_x25519[4] ^= 0x80;
        assert!(kp.open(aad, &bad_x).is_err());

        let mut bad_kem = env.clone();
        bad_kem.ml_kem_768_ct[12] ^= 0x01;
        assert!(kp.open(aad, &bad_kem).is_err());

        assert!(kp.open(b"org=evil;repo=core", &env).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn strict_pq_tls13_negotiates_x25519_mlkem768() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let made = self_signed(vec!["localhost".to_string()])?;
        let key = certified_key(made.certificate_pem.as_bytes(), made.key_pem.as_bytes())?;
        let certificates = Arc::new(rustls::sign::SingleCertAndKey::from(key));
        let server_cfg = server_config(certificates, &[b"oaktree-test"])?;
        let roots = TrustedRoots::from_pem(made.certificate_pem.as_bytes())?;
        let client_cfg = client_config(&roots, &[b"oaktree-test"])?;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let acceptor = TlsAcceptor::from(server_cfg);

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await?;
            let mut tls = acceptor.accept(tcp).await?;
            let kx = tls
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name());
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await?;
            tls.write_all(b"pong").await?;
            tls.shutdown().await?;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>((kx, buf))
        });

        let connector = TlsConnector::from(client_cfg);
        let tcp = TcpStream::connect(addr).await?;
        let domain = ServerName::try_from("localhost")?;
        let mut client_tls = connector.connect(domain, tcp).await?;
        let client_kx = client_tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name());
        client_tls.write_all(b"ping").await?;
        let mut reply = [0u8; 4];
        client_tls.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"pong");

        let (server_kx, req) = server_task.await??;
        assert_eq!(&req, b"ping");
        assert_eq!(
            client_kx,
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        assert_eq!(
            server_kx,
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        Ok(())
    }
}

