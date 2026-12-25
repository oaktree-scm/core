use crate::{CryptoError, RootKey, keyed_mac_chunks};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs;
use rustls::server::ResolvesServerCert;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls_platform_verifier::Verifier;
use std::sync::Arc;
use std::time::Duration;
use x509_parser::prelude::{ASN1Time, FromDer, X509Certificate};
use zeroize::Zeroizing;

pub const CHALLENGE_PROTOCOL: &[u8] = b"acme-tls/1";
const QUIC_IDLE: Duration = Duration::from_secs(60);
const QUIC_KEEP_ALIVE: Duration = Duration::from_secs(20);
const STREAMS: u32 = 128;
const STREAM_WINDOW: u32 = 8 << 20;
const CONNECTION_WINDOW: u32 = 32 << 20;

#[derive(Debug, Clone, Default)]
pub enum TrustedRoots {
    #[default]
    System,
    Certificates(Vec<Vec<u8>>),
}

impl TrustedRoots {
    pub fn from_pem(pem: &[u8]) -> Result<Self, CryptoError> {
        let certificates: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(pem)
            .map(|found| found.map(|certificate| certificate.to_vec()))
            .collect();
        let certificates = certificates.map_err(tls)?;
        if certificates.is_empty() {
            return Err(CryptoError::Tls("the file holds no certificate".to_string()));
        }
        Ok(Self::Certificates(certificates))
    }
}

fn tls(error: impl std::fmt::Display) -> CryptoError {
    CryptoError::Tls(error.to_string())
}

fn post_quantum_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(provider)
}

pub fn certified_key(
    chain_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<CertifiedKey>, CryptoError> {
    let chain: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(chain_pem).collect();
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(tls)?;
    let provider = post_quantum_provider();
    Ok(Arc::new(
        CertifiedKey::from_der(chain.map_err(tls)?, key, &provider).map_err(tls)?,
    ))
}

pub struct SelfSigned {
    pub certificate_pem: String,
    pub key_pem: String,
}

pub fn self_signed(names: Vec<String>) -> Result<SelfSigned, CryptoError> {
    let made = rcgen::generate_simple_self_signed(names).map_err(tls)?;
    Ok(SelfSigned {
        certificate_pem: made.cert.pem(),
        key_pem: made.signing_key.serialize_pem(),
    })
}

pub fn certificate_lifetime(chain_pem: &[u8]) -> Result<(i64, i64), CryptoError> {
    lifetime_of(&CertificateDer::from_pem_slice(chain_pem).map_err(tls)?)
}

pub fn lifetime_of(first: &CertificateDer<'_>) -> Result<(i64, i64), CryptoError> {
    let (_, parsed) = X509Certificate::from_der(first).map_err(tls)?;
    let validity = parsed.validity();
    let ns = |time: ASN1Time| time.timestamp().saturating_mul(1_000_000_000);
    Ok((ns(validity.not_before), ns(validity.not_after)))
}

pub fn challenge_config(name: &str, digest: &[u8]) -> Result<Arc<ServerConfig>, CryptoError> {
    let digest: &[u8; 32] = digest.try_into().map_err(tls)?;
    let key = rcgen::KeyPair::generate().map_err(tls)?;
    let mut wanted = rcgen::CertificateParams::new(vec![name.to_string()]).map_err(tls)?;
    wanted.custom_extensions = vec![rcgen::CustomExtension::new_acme_identifier(digest)];
    let made = wanted.self_signed(&key).map_err(tls)?;
    let key = PrivateKeyDer::try_from(key.serialize_der()).map_err(tls)?;
    let provider = aws_lc_rs::default_provider();
    let signer = provider.key_provider.load_private_key(key).map_err(tls)?;
    let shown = CertifiedKey::new(vec![made.der().clone()], signer);
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(tls)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(shown)));
    config.alpn_protocols = vec![CHALLENGE_PROTOCOL.to_vec()];
    Ok(Arc::new(config))
}

pub fn server_config(
    certificates: Arc<dyn ResolvesServerCert>,
    protocols: &[&[u8]],
) -> Result<Arc<ServerConfig>, CryptoError> {
    let mut config = ServerConfig::builder_with_provider(post_quantum_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls)?
        .with_no_client_auth()
        .with_cert_resolver(certificates);
    config.alpn_protocols = protocols.iter().map(|name| name.to_vec()).collect();
    Ok(Arc::new(config))
}

fn verifier(
    roots: &TrustedRoots,
    provider: &Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, CryptoError> {
    match roots {
        TrustedRoots::System => Ok(Arc::new(
            Verifier::new(Arc::clone(provider)).map_err(tls)?,
        )),
        TrustedRoots::Certificates(held) => {
            let mut store = RootCertStore::empty();
            for certificate in held {
                store
                    .add(CertificateDer::from(certificate.clone()))
                    .map_err(tls)?;
            }
            rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(store),
                Arc::clone(provider),
            )
            .build()
            .map(|verifier| verifier as Arc<dyn ServerCertVerifier>)
            .map_err(tls)
        }
    }
}

fn client(
    provider: Arc<CryptoProvider>,
    versions: &[&'static rustls::SupportedProtocolVersion],
    roots: &TrustedRoots,
    protocols: &[&[u8]],
) -> Result<Arc<ClientConfig>, CryptoError> {
    let verifier = verifier(roots, &provider)?;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(tls)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = protocols.iter().map(|name| name.to_vec()).collect();
    Ok(Arc::new(config))
}

pub fn client_config(
    roots: &TrustedRoots,
    protocols: &[&[u8]],
) -> Result<Arc<ClientConfig>, CryptoError> {
    client(post_quantum_provider(), &[&rustls::version::TLS13], roots, protocols)
}

pub fn outside_client_config(
    roots: &TrustedRoots,
    protocols: &[&[u8]],
) -> Result<Arc<ClientConfig>, CryptoError> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    client(provider, rustls::ALL_VERSIONS, roots, protocols)
}

#[derive(Debug)]
struct IdentityProvenLater(Arc<CryptoProvider>);

impl ServerCertVerifier for IdentityProvenLater {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("cluster links speak TLS 1.3 only".to_string()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let known = &self.0.signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, certificate, signed, known)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

const LINK_LABEL: &[u8] = b"EXPERIMENTAL oaktree cluster link v1";
pub const LINK_PROTOCOL: &[u8] = b"oak-cluster/1";

#[derive(Clone, Copy)]
pub enum LinkEnd {
    Dialer,
    Answerer,
}

#[derive(Clone)]
pub struct LinkKey(Arc<Zeroizing<[u8; 32]>>);

impl LinkKey {
    pub fn derive(root: &RootKey) -> Self {
        let derived = root.fingerprint(b"oaktree.cluster.link.v2");
        Self(Arc::new(Zeroizing::new(*derived.as_bytes())))
    }

    pub fn proof<D>(
        &self,
        connection: &rustls::ConnectionCommon<D>,
        end: LinkEnd,
        node: u64,
    ) -> Result<[u8; 32], CryptoError> {
        let bound = connection
            .export_keying_material([0u8; 32], LINK_LABEL, None)
            .map_err(tls)?;
        let end: &[u8] = match end {
            LinkEnd::Dialer => b"dialer",
            LinkEnd::Answerer => b"answerer",
        };
        Ok(keyed_mac_chunks(&self.0, &[end, &node.to_le_bytes(), &bound]))
    }
}

pub fn link_client_config() -> Result<Arc<ClientConfig>, CryptoError> {
    let provider = post_quantum_provider();
    let mut config = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(IdentityProvenLater(provider)))
        .with_no_client_auth();
    config.alpn_protocols = vec![LINK_PROTOCOL.to_vec()];
    Ok(Arc::new(config))
}

pub fn link_server_config() -> Result<Arc<ServerConfig>, CryptoError> {
    let made = self_signed(vec!["cluster.invalid".to_string()])?;
    let key = certified_key(made.certificate_pem.as_bytes(), made.key_pem.as_bytes())?;
    let shown = SingleCertAndKey::from(Arc::unwrap_or_clone(key));
    server_config(Arc::new(shown), &[LINK_PROTOCOL])
}

fn transport() -> Result<quinn::TransportConfig, CryptoError> {
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(STREAMS.into());
    transport.max_concurrent_uni_streams(32u32.into());
    transport.stream_receive_window(STREAM_WINDOW.into());
    transport.receive_window(CONNECTION_WINDOW.into());
    transport.max_idle_timeout(Some(quinn::IdleTimeout::try_from(QUIC_IDLE).map_err(tls)?));
    Ok(transport)
}

pub fn quic_server_config(
    certificates: Arc<dyn ResolvesServerCert>,
) -> Result<quinn::ServerConfig, CryptoError> {
    let crypto = QuicServerConfig::try_from(server_config(certificates, &[b"h3"])?).map_err(tls)?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(Arc::new(transport()?));
    Ok(config)
}

pub fn quic_client_config(roots: &TrustedRoots) -> Result<quinn::ClientConfig, CryptoError> {
    let crypto = QuicClientConfig::try_from(client_config(roots, &[b"h3"])?).map_err(tls)?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = transport()?;
    transport.keep_alive_interval(Some(QUIC_KEEP_ALIVE));
    config.transport_config(Arc::new(transport));
    Ok(config)
}
