//! The command line client of the admin API.

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use kanata_policy::Config;
use serde_json::{Value, json};

/// Talks HTTP/1.1 to the admin API: over its Unix socket, or over TCP with mutual TLS.
pub struct AdminClient {
    transport: Transport,
}

enum Transport {
    Unix(PathBuf),
    Tls {
        /// `host:port`.
        addr: String,
        name: rustls::pki_types::ServerName<'static>,
        config: std::sync::Arc<rustls::ClientConfig>,
    },
}

pub struct Reply {
    pub status: u16,
    pub etag: Option<String>,
    pub body: Value,
}

impl AdminClient {
    pub fn new(socket: PathBuf) -> Self {
        Self {
            transport: Transport::Unix(socket),
        }
    }

    /// A client for `https://host:port` that trusts `ca` and presents `cert` and `key`.
    pub fn tls(url: &str, ca: &Path, cert: &Path, key: &Path) -> Result<Self> {
        use rustls::pki_types::pem::PemObject as _;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
        let addr = url
            .strip_prefix("https://")
            .context("the admin URL must be https://host:port")?
            .trim_end_matches('/')
            .to_string();
        let host = match addr.rsplit_once(':') {
            Some((h, _)) => h.trim_start_matches('[').trim_end_matches(']').to_string(),
            None => bail!("the admin URL needs a port"),
        };
        let mut roots = rustls::RootCertStore::empty();
        for c in
            CertificateDer::pem_file_iter(ca).with_context(|| format!("read {}", ca.display()))?
        {
            roots.add(c?)?;
        }
        let chain = CertificateDer::pem_file_iter(cert)
            .with_context(|| format!("read {}", cert.display()))?
            .collect::<Result<Vec<_>, _>>()?;
        let key =
            PrivateKeyDer::from_pem_file(key).with_context(|| format!("read {}", key.display()))?;
        let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)?;
        Ok(Self {
            transport: Transport::Tls {
                addr,
                name: ServerName::try_from(host)?,
                config: std::sync::Arc::new(config),
            },
        })
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, String)],
        body: Option<Value>,
    ) -> Result<hyper::Response<hyper::body::Incoming>> {
        let mut sender = match &self.transport {
            Transport::Unix(socket) => {
                let stream = tokio::net::UnixStream::connect(socket)
                    .await
                    .with_context(|| {
                        format!(
                            "connect to {} (is kanata running? see --socket)",
                            socket.display()
                        )
                    })?;
                let (sender, conn) =
                    hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
                tokio::spawn(conn);
                sender
            }
            Transport::Tls { addr, name, config } => {
                let tcp = tokio::net::TcpStream::connect(addr)
                    .await
                    .with_context(|| format!("connect to {addr}"))?;
                let tls = tokio_rustls::TlsConnector::from(config.clone())
                    .connect(name.clone(), tcp)
                    .await
                    .with_context(|| format!("TLS with {addr}"))?;
                let (sender, conn) =
                    hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
                tokio::spawn(conn);
                sender
            }
        };
        let mut builder = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header("host", "kanata");
        for (n, v) in headers {
            builder = builder.header(*n, v);
        }
        let body = match body {
            Some(v) => {
                builder = builder.header("content-type", "application/json");
                Bytes::from(serde_json::to_vec(&v)?)
            }
            None => Bytes::new(),
        };
        Ok(sender.send_request(builder.body(Full::new(body))?).await?)
    }

    pub async fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, String)],
        body: Option<Value>,
    ) -> Result<Reply> {
        let response = self.send(method, path, headers, body).await?;
        let status = response.status().as_u16();
        let etag = response
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.trim_matches('"').to_string());
        let bytes = response.into_body().collect().await?.to_bytes();
        let body = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into()));
        Ok(Reply { status, etag, body })
    }

    pub async fn get(&self, path: &str) -> Result<Reply> {
        self.request("GET", path, &[], None).await
    }

    /// Copies a streamed response to standard output.
    pub async fn stream(&self, path: &str) -> Result<()> {
        let mut response = self.send("GET", path, &[], None).await?;
        let mut out = std::io::stdout();
        while let Some(frame) = response.body_mut().frame().await {
            if let Ok(data) = frame?.into_data() {
                out.write_all(&data)?;
                out.flush()?;
            }
        }
        Ok(())
    }
}

/// Reads a configuration file (TOML, or JSON by extension).
pub fn read_config(path: &Path) -> Result<Config> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let config = if path.extension().is_some_and(|e| e == "json") {
        Config::from_json(text.as_bytes())
    } else {
        Config::from_toml(&text)
    };
    config.map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))
}

fn print_json(value: &Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).unwrap_or_default()
    );
}

/// Prints errors and warnings. Returns whether there were errors.
pub fn print_report(body: &Value) -> bool {
    let list = |key: &str| {
        body.get(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let describe = |issue: &Value| {
        let mut line = format!(
            "{}: {}",
            issue["code"].as_str().unwrap_or("?"),
            issue["message"].as_str().unwrap_or("")
        );
        for key in ["resource", "rule"] {
            if let Some(v) = issue.get(key).and_then(Value::as_str) {
                line.push_str(&format!(" [{key} {v}]"));
            }
        }
        if let Some(c) = issue
            .get("clients")
            .and_then(Value::as_array)
            .filter(|c| !c.is_empty())
        {
            let names: Vec<&str> = c.iter().filter_map(Value::as_str).collect();
            line.push_str(&format!(" [clients {}]", names.join(", ")));
        }
        line
    };
    let errors = list("errors");
    for e in &errors {
        eprintln!("error: {}", describe(e));
    }
    for w in list("warnings") {
        eprintln!("warning: {}", describe(&w));
    }
    if let Some(a) = body.get("affected_clients").and_then(Value::as_array) {
        let names: Vec<&str> = a.iter().filter_map(Value::as_str).collect();
        eprintln!(
            "affected clients: {}",
            if names.is_empty() {
                "none".to_string()
            } else {
                names.join(", ")
            }
        );
    }
    !errors.is_empty()
}

pub async fn validate(client: &AdminClient, path: &Path) -> Result<bool> {
    let config = read_config(path)?;
    let reply = client
        .request(
            "POST",
            "/v1/validate",
            &[],
            Some(json!({ "config": config })),
        )
        .await?;
    let failed = print_report(&reply.body);
    if !failed {
        eprintln!("{} is valid", path.display());
    }
    Ok(!failed)
}

/// Validates without a running proxy, using the settings file for proxy-wide settings.
pub fn validate_offline(path: &Path, settings: Option<&Path>) -> Result<bool> {
    let config = read_config(path)?;
    let policy_settings = match settings {
        Some(s) => crate::settings::Settings::load(s)?.policy_settings(),
        None => kanata_policy::Settings::default(),
    };
    let (_, report) = kanata_policy::compile(&config, &policy_settings);
    let failed = print_report(&serde_json::to_value(&report)?);
    if !failed {
        eprintln!("{} is valid", path.display());
    }
    Ok(!failed)
}

/// Shows which resources differ between the running configuration and a file, and the effect.
pub async fn diff(client: &AdminClient, path: &Path) -> Result<bool> {
    let new = serde_json::to_value(read_config(path)?)?;
    let current = client.get("/v1/config").await?;
    if current.status != 200 {
        bail!("cannot read the configuration: {}", current.body);
    }
    let mut changed = false;
    for kind in ["secret_sources", "secrets", "rulesets", "profiles"] {
        let old = current
            .body
            .get(kind)
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let new = new
            .get(kind)
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let names: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
        for name in names {
            match (old.get(name), new.get(name)) {
                (None, Some(_)) => println!("+ {kind}.{name}"),
                (Some(_), None) => println!("- {kind}.{name}"),
                (Some(a), Some(b)) if a != b => println!("~ {kind}.{name}"),
                _ => continue,
            }
            changed = true;
        }
    }
    let clients = |v: &Value| -> Vec<(String, Value)> {
        v.get("clients")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .map(|c| (c["name"].as_str().unwrap_or("").to_string(), c.clone()))
                    .collect()
            })
            .unwrap_or_default()
    };
    let (old_clients, new_clients) = (clients(&current.body), clients(&new));
    let names: BTreeSet<&String> = old_clients
        .iter()
        .chain(&new_clients)
        .map(|(n, _)| n)
        .collect();
    for name in names {
        let a = old_clients.iter().find(|(n, _)| n == name).map(|(_, v)| v);
        let b = new_clients.iter().find(|(n, _)| n == name).map(|(_, v)| v);
        match (a, b) {
            (None, Some(_)) => println!("+ clients.{name}"),
            (Some(_), None) => println!("- clients.{name}"),
            (Some(a), Some(b)) if a != b => println!("~ clients.{name}"),
            _ => continue,
        }
        changed = true;
    }
    if !changed {
        println!("no changes");
        return Ok(true);
    }
    let reply = client
        .request("POST", "/v1/validate", &[], Some(json!({ "config": new })))
        .await?;
    Ok(!print_report(&reply.body))
}

pub async fn apply(client: &AdminClient, path: &Path, dry_run: bool) -> Result<bool> {
    let config = serde_json::to_value(read_config(path)?)?;
    let current = client.get("/v1/config").await?;
    let mut headers = vec![];
    if let Some(etag) = current.etag {
        headers.push(("if-match", format!("\"{etag}\"")));
    }
    let uri = if dry_run {
        "/v1/config?dry_run=true"
    } else {
        "/v1/config"
    };
    let reply = client.request("PUT", uri, &headers, Some(config)).await?;
    match reply.status {
        200 => {
            let failed = print_report(&reply.body);
            if dry_run {
                eprintln!("dry run: nothing was applied");
            } else {
                eprintln!("applied generation {}", reply.body["generation"]);
            }
            Ok(!failed)
        }
        422 => {
            print_report(&reply.body);
            Ok(false)
        }
        _ => bail!("{}: {}", reply.status, reply.body),
    }
}

/// Builds an evaluation request from a URL.
#[allow(clippy::too_many_arguments)]
pub async fn eval(
    client: &AdminClient,
    who: (Option<String>, Option<String>),
    method: &str,
    url: &str,
    headers: &[String],
    body: Option<String>,
    config: Option<&Path>,
) -> Result<()> {
    let (scheme, rest) = url.split_once("://").unwrap_or(("https", url));
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let default_port = if scheme == "http" { 80 } else { 443 };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => (h, p.parse()?),
        _ => (authority, default_port),
    };
    let header_map: serde_json::Map<String, Value> = headers
        .iter()
        .map(|h| match h.split_once(':') {
            Some((n, v)) => (n.trim().to_string(), Value::String(v.trim().to_string())),
            None => (h.trim().to_string(), Value::String(String::new())),
        })
        .collect();
    let mut input = json!({
        "host": host,
        "port": port,
        "tls": scheme == "https",
        "method": method,
        "path": path,
        "headers": header_map,
    });
    if let Some(c) = who.0 {
        input["client"] = c.into();
    }
    if let Some(s) = who.1 {
        input["source"] = s.into();
    }
    if let Some(b) = body {
        input["body"] = b.into();
    }
    if let Some(path) = config {
        input["config"] = serde_json::to_value(read_config(path)?)?;
    }
    let reply = client
        .request("POST", "/v1/evaluate", &[], Some(input))
        .await?;
    print_json(&reply.body);
    Ok(())
}

pub async fn show(client: &AdminClient, path: &str) -> Result<()> {
    let reply = client.get(path).await?;
    print_json(&reply.body);
    if reply.status >= 400 {
        bail!("status {}", reply.status);
    }
    Ok(())
}

pub async fn post(client: &AdminClient, path: &str, body: Value) -> Result<()> {
    let reply = client.request("POST", path, &[], Some(body)).await?;
    print_json(&reply.body);
    if reply.status >= 400 {
        bail!("status {}", reply.status);
    }
    Ok(())
}

pub fn query(pairs: &[(&str, Option<String>)]) -> String {
    let parts: Vec<String> = pairs
        .iter()
        .filter_map(|(k, v)| {
            v.as_ref()
                .map(|v| format!("{k}={}", kanata_policy::path::encode_component(v)))
        })
        .collect();
    if parts.is_empty() {
        String::new()
    } else {
        format!("?{}", parts.join("&"))
    }
}
