//! Relaying a connection without looking at it (`passthrough`, `tunnel`).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use anyhow::Result;
use bytes::Bytes;
use kanata_policy::eval::BlockReason;
use tokio::net::TcpStream;

use crate::log::{ConnectionKind, ConnectionPhase, ConnectionRecord, Decision};
use crate::state::{App, now_unix};
use crate::upstream::UpstreamError;
use kanata_policy::eval::OpenConnection;

/// How a connection is relayed; the check against later configurations expects the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RelayKind {
    Passthrough,
    Tunnel,
}

impl From<RelayKind> for ConnectionKind {
    fn from(kind: RelayKind) -> Self {
        match kind {
            RelayKind::Passthrough => Self::Passthrough,
            RelayKind::Tunnel => Self::Tunnel,
        }
    }
}

pub(super) struct RelayTarget {
    pub(super) client: Option<String>,
    pub(super) source: IpAddr,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) rule: String,
    pub(super) allow_private: bool,
    pub(super) kind: RelayKind,
}

/// Relays a connection without looking at it (`passthrough`, `tunnel`).
pub(super) async fn relay(
    app: Arc<App>,
    mut stream: TcpStream,
    prefix: Bytes,
    target: RelayTarget,
) -> Result<()> {
    let started = Instant::now();
    let mut record = ConnectionRecord {
        phase: ConnectionPhase::Open,
        kind: target.kind.into(),
        client: target.client.clone(),
        source: target.source.to_string(),
        generation: app.generation(),
        host: Some(target.host.clone()),
        port: target.port,
        decision: Decision::Allowed,
        rule: Some(target.rule.clone()),
        ..Default::default()
    };
    // Registered before connecting, and checked again against the current snapshot: a
    // configuration applied since the decision (or while connecting) closes it.
    let (host, port) = (target.host.clone(), target.port);
    let kind = match target.kind {
        RelayKind::Tunnel => OpenConnection::Tunnel { host, port },
        RelayKind::Passthrough => OpenConnection::Passthrough { host, port },
    };
    let guard = app
        .conns
        .register(target.client.clone(), target.source, kind);
    if !app.conns.recheck(&guard, &app.snapshot(), now_unix()) {
        record.decision = Decision::Blocked;
        record.error = Some("the configuration changed".into());
        app.logger.connection(record);
        return Ok(());
    }
    let connect = app
        .upstream
        .connect_tcp(&target.host, target.port, target.allow_private);
    let connected = tokio::select! {
        r = connect => r,
        _ = guard.cancel.cancelled() => {
            record.decision = Decision::Blocked;
            record.error = Some("closed by a configuration change".into());
            app.logger.connection(record);
            return Ok(());
        }
    };
    let upstream = match connected {
        Ok(u) => u,
        Err(error) => {
            let reason = match error {
                UpstreamError::Private(_) => {
                    record.decision = Decision::Blocked;
                    record.reason = Some(BlockReason::PrivateAddress);
                    Some(BlockReason::PrivateAddress)
                }
                UpstreamError::Resolve(_)
                | UpstreamError::Connect(_)
                | UpstreamError::Tls(_)
                | UpstreamError::Http(_)
                | UpstreamError::Timeout => None,
            };
            app.metrics.request(record.decision, reason.map(Into::into));
            record.error = Some(error.to_string());
            app.logger.connection(record);
            return Ok(());
        }
    };
    app.metrics.request(Decision::Allowed, None);
    app.logger.connection(record.clone());
    let mut upstream = upstream;
    let mut sent = 0u64;
    let result = async {
        if !prefix.is_empty() {
            tokio::io::AsyncWriteExt::write_all(&mut upstream, &prefix).await?;
            sent = prefix.len() as u64;
        }
        tokio::io::copy_bidirectional(&mut stream, &mut upstream).await
    };
    let (error, bytes) = tokio::select! {
        r = result => match r {
            Ok((up, down)) => (None, Some((up, down))),
            Err(e) => (Some(e.to_string()), None),
        },
        _ = guard.cancel.cancelled() => (Some("closed by a configuration change".into()), None),
    };
    record.phase = ConnectionPhase::Close;
    if let Some((up, down)) = bytes {
        record.sent_bytes = Some(sent + up);
        record.received_bytes = Some(down);
    }
    record.duration_ms = Some(started.elapsed().as_millis() as u64);
    record.error = error;
    app.logger.connection(record);
    Ok(())
}
