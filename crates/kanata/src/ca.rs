//! The CA that signs certificates for decrypted connections, and the certificate cache.

use std::collections::HashMap;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use crate::settings;

/// How long issued certificates are valid and cached.
const LEAF_VALIDITY: Duration = Duration::from_secs(7 * 86400);
const LEAF_REUSE: Duration = Duration::from_secs(5 * 86400);
const LEAF_CACHE: usize = 4096;
/// The name used when the client sends no SNI (the request is then refused over HTTP).
const NO_SNI_NAME: &str = "kanata.invalid";

pub struct Ca {
    issuer: Issuer<'static, KeyPair>,
    /// What `/ca.pem` returns: the CA and any other published CAs.
    pub published_pem: String,
    cache: Mutex<HashMap<String, (Instant, Arc<CertifiedKey>)>>,
}

impl std::fmt::Debug for Ca {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ca")
    }
}

impl Ca {
    /// Loads the configured CA, or the one in the state directory (generating it on first use).
    pub fn load(config: &settings::Ca, state_dir: &Path) -> Result<Self> {
        let (cert_path, key_path) = match (&config.cert, &config.key) {
            (Some(c), Some(k)) => (c.clone(), k.clone()),
            (None, None) => {
                let cert = state_dir.join("ca.pem");
                let key = state_dir.join("ca.key");
                if !cert.exists() {
                    // Another process starting on the same state directory may be generating
                    // one too: one generates, the other then finds it. The kernel releases the
                    // lock if the process dies.
                    fs::create_dir_all(state_dir)
                        .with_context(|| format!("create {}", state_dir.display()))?;
                    let lock_path = state_dir.join("ca.lock");
                    let lock = fs::OpenOptions::new()
                        .create(true)
                        .truncate(false)
                        .write(true)
                        .mode(0o600)
                        .open(&lock_path)
                        .with_context(|| format!("open {}", lock_path.display()))?;
                    lock.lock()
                        .with_context(|| format!("lock {}", lock_path.display()))?;
                    if !cert.exists() {
                        generate(&cert, &key)?;
                    }
                }
                (cert, key)
            }
            _ => anyhow::bail!("ca.cert and ca.key must be given together"),
        };
        let cert_pem = fs::read_to_string(&cert_path)
            .with_context(|| format!("read {}", cert_path.display()))?;
        let key_pem = fs::read_to_string(&key_path)
            .with_context(|| format!("read {}", key_path.display()))?;
        let key = KeyPair::from_pem(&key_pem).context("parse the CA key")?;
        let issuer =
            Issuer::from_ca_cert_pem(&cert_pem, key).context("parse the CA certificate")?;
        let mut published_pem = cert_pem;
        for extra in &config.publish {
            let pem =
                fs::read_to_string(extra).with_context(|| format!("read {}", extra.display()))?;
            if !published_pem.ends_with('\n') {
                published_pem.push('\n');
            }
            published_pem.push_str(&pem);
        }
        Ok(Self {
            issuer,
            published_pem,
            cache: Mutex::default(),
        })
    }

    /// A certificate for `name` (a host name or an IP address), from the cache when possible.
    pub fn certificate(&self, name: &str) -> Result<Arc<CertifiedKey>> {
        let now = Instant::now();
        if let Some((at, key)) = self.cache.lock().expect("lock").get(name)
            && now.duration_since(*at) < LEAF_REUSE
        {
            return Ok(key.clone());
        }
        let key = Arc::new(self.issue(name)?);
        let mut cache = self.cache.lock().expect("lock");
        if cache.len() >= LEAF_CACHE {
            cache.retain(|_, (at, _)| now.duration_since(*at) < LEAF_REUSE);
            if cache.len() >= LEAF_CACHE {
                cache.clear();
            }
        }
        cache.insert(name.to_string(), (now, key.clone()));
        Ok(key)
    }

    fn issue(&self, name: &str) -> Result<CertifiedKey> {
        let mut params = CertificateParams::default();
        params.subject_alt_names = vec![match name.parse::<std::net::IpAddr>() {
            Ok(ip) => SanType::IpAddress(ip),
            Err(_) => SanType::DnsName(name.try_into().context("certificate name")?),
        }];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, name);
        params.distinguished_name = dn;
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::days(1);
        params.not_after = now + time::Duration::seconds(LEAF_VALIDITY.as_secs() as i64);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let key = KeyPair::generate().context("generate a key")?;
        let cert = params
            .signed_by(&key, &self.issuer)
            .context("sign a certificate")?;
        let der_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let signing = rustls::crypto::ring::sign::any_supported_type(&der_key)
            .map_err(|e| anyhow::anyhow!("load the key: {e}"))?;
        Ok(CertifiedKey::new(
            vec![CertificateDer::from(cert.der().to_vec())],
            signing,
        ))
    }
}

/// Picks the certificate by SNI.
#[derive(Debug)]
pub struct Resolver(pub Arc<Ca>);

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello
            .server_name()
            .unwrap_or(NO_SNI_NAME)
            .to_ascii_lowercase();
        match self.0.certificate(&name) {
            Ok(key) => Some(key),
            Err(error) => {
                tracing::warn!("failed to issue a certificate for {name}: {error:#}");
                None
            }
        }
    }
}

/// Generates a CA in the state directory. The key file is created with mode 600.
fn generate(cert_path: &Path, key_path: &Path) -> Result<()> {
    if let Some(dir) = cert_path.parent() {
        fs::create_dir_all(dir)?;
    }
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "kanata egress proxy CA");
    dn.push(DnType::OrganizationName, "kanata");
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(3650);
    let key = KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    // Both are written aside and moved into place, the certificate last: its presence means a
    // complete CA, and a start interrupted before that generates again rather than finding a
    // key without a certificate.
    let staged = |path: &Path| {
        let mut name = path.as_os_str().to_owned();
        name.push(".new");
        std::path::PathBuf::from(name)
    };
    let (key_new, cert_new) = (staged(key_path), staged(cert_path));
    let _ = fs::remove_file(&key_new);
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&key_new)
        .and_then(|mut f| f.write_all(key.serialize_pem().as_bytes()))
        .with_context(|| format!("write {}", key_new.display()))?;
    fs::write(&cert_new, cert.pem()).with_context(|| format!("write {}", cert_new.display()))?;
    fs::set_permissions(&cert_new, fs::Permissions::from_mode(0o644))?;
    fs::rename(&key_new, key_path).with_context(|| format!("write {}", key_path.display()))?;
    fs::rename(&cert_new, cert_path).with_context(|| format!("write {}", cert_path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_issues() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::load(&settings::Ca::default(), dir.path()).unwrap();
        assert!(ca.published_pem.contains("BEGIN CERTIFICATE"));
        let mode = fs::metadata(dir.path().join("ca.key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let a = ca.certificate("api.example.com").unwrap();
        let b = ca.certificate("api.example.com").unwrap();
        assert!(Arc::ptr_eq(&a, &b));
        ca.certificate("10.0.0.1").unwrap();
        // Loading again reuses the same CA.
        let again = Ca::load(&settings::Ca::default(), dir.path()).unwrap();
        assert_eq!(again.published_pem, ca.published_pem);
    }

    /// Processes starting together on one state directory end up with the same CA.
    #[test]
    fn generates_once_when_started_together() {
        let dir = tempfile::tempdir().unwrap();
        let loads: Vec<_> = (0..4)
            .map(|_| {
                let dir = dir.path().to_path_buf();
                std::thread::spawn(move || {
                    Ca::load(&settings::Ca::default(), &dir)
                        .unwrap()
                        .published_pem
                })
            })
            .collect();
        let pems: Vec<String> = loads.into_iter().map(|t| t.join().unwrap()).collect();
        assert!(pems.iter().all(|p| *p == pems[0]));
    }

    /// A key left without a certificate (a start interrupted while generating) is replaced.
    #[test]
    fn replaces_a_key_without_a_certificate() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("ca.key"), "partial").unwrap();
        fs::write(dir.path().join("ca.key.new"), "partial").unwrap();
        let ca = Ca::load(&settings::Ca::default(), dir.path()).unwrap();
        ca.certificate("api.example.com").unwrap();
        let key = fs::read_to_string(dir.path().join("ca.key")).unwrap();
        assert!(key.contains("PRIVATE KEY"));
        assert!(!dir.path().join("ca.key.new").exists());
        assert!(!dir.path().join("ca.pem.new").exists());
    }
}
