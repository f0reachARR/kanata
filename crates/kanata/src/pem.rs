//! Reading certificates and keys from PEM files, with the path in every error.

use std::path::Path;

use anyhow::{Result, anyhow};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

/// The certificates in a file, in order (a chain).
pub fn certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    CertificateDer::pem_file_iter(path)
        .and_then(|certs| certs.collect())
        .map_err(|e| anyhow!("{}: {e}", path.display()))
}

/// The first private key in a file.
pub fn key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_file(path).map_err(|e| anyhow!("{}: {e}", path.display()))
}

/// Trusts the certificates in a file.
pub fn add_roots(roots: &mut RootCertStore, path: &Path) -> Result<()> {
    for cert in certs(path)? {
        roots
            .add(cert)
            .map_err(|e| anyhow!("{}: {e}", path.display()))?;
    }
    Ok(())
}
