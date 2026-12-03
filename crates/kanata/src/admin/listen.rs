//! Where the admin API listens, and who is calling.

use super::*;

/// Who called: the peer of the Unix socket, or the certificate of a mutual TLS caller.
#[derive(Clone, Debug, Default)]
pub struct Peer {
    pub uid: Option<u32>,
    pub pid: Option<i32>,
    /// The name in the caller's certificate (common name, or the first DNS name).
    pub cert: Option<String>,
}

impl connect_info::Connected<axum::serve::IncomingStream<'_, UnixListener>> for Peer {
    fn connect_info(stream: axum::serve::IncomingStream<'_, UnixListener>) -> Self {
        let cred = stream.io().peer_cred().ok();
        Self {
            uid: cred.as_ref().map(|c| c.uid()),
            pid: cred.and_then(|c| c.pid()),
            cert: None,
        }
    }
}

impl connect_info::Connected<axum::serve::IncomingStream<'_, TlsListener>> for Peer {
    fn connect_info(stream: axum::serve::IncomingStream<'_, TlsListener>) -> Self {
        let cert = stream
            .io()
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| chain.first())
            .and_then(|der| certificate_name(der.as_ref()));
        Self {
            cert: Some(cert.unwrap_or_else(|| "unnamed".into())),
            ..Default::default()
        }
    }
}

/// The name of a certificate: its common name, or its first DNS name.
fn certificate_name(der: &[u8]) -> Option<String> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    if let Some(cn) = cert.subject().iter_common_name().next()
        && let Ok(cn) = cn.as_str()
    {
        return Some(cn.to_string());
    }
    let san = cert.subject_alternative_name().ok()??;
    san.value.general_names.iter().find_map(|n| match n {
        x509_parser::extensions::GeneralName::DNSName(d) => Some(d.to_string()),
        _ => None,
    })
}

impl Peer {
    pub(super) fn actor(&self) -> String {
        if let Some(cert) = &self.cert {
            return format!("cert:{cert}");
        }
        match (self.uid, self.pid) {
            (Some(uid), Some(pid)) => format!("unix:uid={uid},pid={pid}"),
            (Some(uid), None) => format!("unix:uid={uid}"),
            _ => "unix".into(),
        }
    }
}

/// Serves the admin API on a Unix socket readable only by the owner.
pub async fn serve(app: Arc<App>, path: &Path) -> anyhow::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let _ = std::fs::remove_file(path);
    // The socket is created inside a private directory, made mode 600, and only then moved into
    // place, so that it is never reachable with looser permissions.
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    let parent = path.parent().unwrap_or(Path::new("."));
    let private = parent.join(format!(".kanata-admin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&private);
    std::fs::DirBuilder::new().mode(0o700).create(&private)?;
    let staged = private.join("admin.sock");
    let listener = UnixListener::bind(&staged);
    let result = listener.and_then(|l| {
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o600))?;
        std::fs::rename(&staged, path)?;
        Ok(l)
    });
    let _ = std::fs::remove_dir_all(&private);
    let listener = result?;
    tracing::info!(socket = %path.display(), "serving the admin API");
    let router = routes().with_state(app);
    tokio::spawn(async move {
        if let Err(error) = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<Peer>(),
        )
        .await
        {
            tracing::error!("the admin API stopped: {error}");
        }
    });
    Ok(())
}

/// Accepted mutual TLS connections. Handshakes run in their own tasks (with a deadline), so a slow
/// caller does not hold up others.
pub struct TlsListener {
    rx: tokio::sync::mpsc::Receiver<(
        tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
        std::net::SocketAddr,
    )>,
    local: std::net::SocketAddr,
}

impl axum::serve::Listener for TlsListener {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(accepted) => accepted,
            // The acceptor stopped: never return.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.local)
    }
}

/// The server TLS configuration of the admin API: client certificates signed by `client_ca`
/// are required.
fn admin_tls(settings: &crate::settings::Admin) -> anyhow::Result<rustls::ServerConfig> {
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let read = |p: &Option<std::path::PathBuf>| p.clone().expect("checked by settings");
    let (cert, key, ca) = (
        read(&settings.tls_cert),
        read(&settings.tls_key),
        read(&settings.client_ca),
    );
    let chain = CertificateDer::pem_file_iter(&cert)
        .and_then(|i| i.collect::<Result<Vec<_>, _>>())
        .map_err(|e| anyhow::anyhow!("{}: {e}", cert.display()))?;
    let key = PrivateKeyDer::from_pem_file(&key)
        .map_err(|e| anyhow::anyhow!("{}: {e}", key.display()))?;
    let mut roots = rustls::RootCertStore::empty();
    for c in
        CertificateDer::pem_file_iter(&ca).map_err(|e| anyhow::anyhow!("{}: {e}", ca.display()))?
    {
        roots.add(c.map_err(|e| anyhow::anyhow!("{}: {e}", ca.display()))?)?;
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .map_err(|e| anyhow::anyhow!("admin.client_ca: {e}"))?;
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// Serves the admin API over TCP with mutual TLS. Returns the bound address.
pub async fn serve_tls(
    app: Arc<App>,
    addr: std::net::SocketAddr,
) -> anyhow::Result<std::net::SocketAddr> {
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(admin_tls(&app.settings.admin)?));
    let tcp = tokio::net::TcpListener::bind(addr).await?;
    let local = tcp.local_addr()?;
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    let deadline = app.settings.limits.handshake_timeout.0;
    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = tcp.accept().await else {
                continue;
            };
            let (acceptor, tx) = (acceptor.clone(), tx.clone());
            tokio::spawn(async move {
                match tokio::time::timeout(deadline, acceptor.accept(stream)).await {
                    Ok(Ok(tls)) => {
                        let _ = tx.send((tls, peer)).await;
                    }
                    Ok(Err(e)) => tracing::info!(%peer, "admin TLS handshake refused: {e}"),
                    Err(_) => tracing::info!(%peer, "admin TLS handshake timed out"),
                }
            });
        }
    });
    tracing::info!(addr = %local, "serving the admin API over mutual TLS");
    let router = routes().with_state(app);
    let listener = TlsListener { rx, local };
    tokio::spawn(async move {
        if let Err(error) = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<Peer>(),
        )
        .await
        {
            tracing::error!("the admin API over TLS stopped: {error}");
        }
    });
    Ok(local)
}
