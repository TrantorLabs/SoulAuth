//! Private Node-to-IdentityBinding transport. A Node verifies persisted OneSoul
//! originals before signing; neither a Human role nor a public SoulId is proof.
//! Named pipes keep this ingress available on native Windows without an HTTP API.
use crate::{
    models::identity_binding::CanonicalSource,
    services::{database::Database, identity::IdentityService},
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::{path::PathBuf, sync::Arc};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::watch,
    time::{timeout, Duration},
};

const CONTRACT: &str = "soulauth.canonical-node-registration.v2";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    contract: String,
    endpoint: String,
    node_ref: String,
    credential_file: PathBuf,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    contract: String,
    operation: String,
    soul_id: String,
    source: CanonicalSource,
    verified_at_ms: i64,
    proof: String,
}

pub struct CanonicalNodePort {
    config: Config,
    key: Vec<u8>,
    #[cfg(windows)]
    listener: tokio::net::windows::named_pipe::NamedPipeServer,
    #[cfg(unix)]
    listener: tokio::net::UnixListener,
}
impl CanonicalNodePort {
    pub fn configured() -> anyhow::Result<Option<Self>> {
        let Some(path) = std::env::var_os("SOULAUTH_CANONICAL_NODE_V2_CONFIG") else {
            return Ok(None);
        };
        let config: Config = serde_json::from_slice(&std::fs::read(path)?)?;
        anyhow::ensure!(
            config.contract == CONTRACT
                && !config.node_ref.trim().is_empty()
                && config.credential_file.is_absolute(),
            "invalid canonical Node configuration"
        );
        let key = std::fs::read(&config.credential_file)?;
        anyhow::ensure!(
            (32..=4096).contains(&key.len()),
            "invalid canonical Node credential"
        );
        #[cfg(windows)]
        let listener = {
            anyhow::ensure!(
                config.endpoint.starts_with(r"\\.\pipe\soulauth-canonical-"),
                "local canonical pipe required"
            );
            tokio::net::windows::named_pipe::ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .create(&config.endpoint)?
        };
        #[cfg(unix)]
        let listener = {
            use std::os::unix::fs::PermissionsExt;
            let endpoint = std::path::Path::new(&config.endpoint);
            anyhow::ensure!(endpoint.is_absolute(), "absolute canonical socket required");
            let parent = endpoint
                .parent()
                .ok_or_else(|| anyhow::anyhow!("socket parent required"))?;
            anyhow::ensure!(
                std::fs::metadata(parent)?.permissions().mode() & 0o022 == 0
                    && std::fs::metadata(&config.credential_file)?
                        .permissions()
                        .mode()
                        & 0o077
                        == 0,
                "private canonical socket directory and credential required"
            );
            // Never remove an existing endpoint; deployment owns stale socket cleanup.
            let listener = tokio::net::UnixListener::bind(endpoint)?;
            std::fs::set_permissions(endpoint, std::fs::Permissions::from_mode(0o600))?;
            listener
        };
        Ok(Some(Self {
            config,
            key,
            listener,
        }))
    }
    #[allow(unused_mut)] // Windows replaces pipe instances; Unix accepts from one listener.
    pub async fn run(
        mut self,
        db: Arc<Database>,
        mut stop: watch::Receiver<bool>,
    ) -> anyhow::Result<()> {
        loop {
            #[cfg(windows)]
            let stream = {
                tokio::select! { _ = stop.changed() => return Ok(()), connected = self.listener.connect() => connected? }
                let next = tokio::net::windows::named_pipe::ServerOptions::new()
                    .reject_remote_clients(true)
                    .create(&self.config.endpoint)?;
                std::mem::replace(&mut self.listener, next)
            };
            #[cfg(unix)]
            let stream = tokio::select! { _ = stop.changed() => return Ok(()), accepted = self.listener.accept() => accepted?.0 };
            let _ = timeout(Duration::from_secs(10), self.handle(stream, &db)).await;
        }
    }
    async fn handle<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        db: &Arc<Database>,
    ) -> anyhow::Result<()> {
        let mut stream = BufReader::new(stream);
        let mut frame = Vec::new();
        loop {
            let available = stream.fill_buf().await?;
            anyhow::ensure!(!available.is_empty(), "incomplete canonical request");
            let count = available
                .iter()
                .position(|b| *b == b'\n')
                .map_or(available.len(), |n| n + 1);
            anyhow::ensure!(
                frame.len() + count <= 16384,
                "canonical frame exceeds limit"
            );
            let done = available[count - 1] == b'\n';
            frame.extend_from_slice(&available[..count]);
            stream.consume(count);
            if done {
                break;
            }
        }
        let request: Request = serde_json::from_slice(&frame)?;
        validate(
            &self.config.node_ref,
            &self.key,
            &request,
            chrono::Utc::now().timestamp_millis(),
        )?;
        let identity = IdentityService::new(db.clone());
        let result = if request.operation == "read" {
            identity
                .read_canonical_node(&request.soul_id, &request.source)
                .await?
        } else {
            Some(
                identity
                    .register_canonical_node(&request.soul_id, &request.source)
                    .await?,
            )
        };
        let mut reply = serde_json::to_vec(&match result {
            Some((id, subject)) => {
                serde_json::json!({"status":"verified","soul_id":request.soul_id,
                "actor_identity_id":id,"subject_key":subject})
            }
            None => serde_json::json!({"status":"absent","soul_id":request.soul_id}),
        })?;
        reply.push(b'\n');
        stream.get_mut().write_all(&reply).await?;
        stream.get_mut().shutdown().await?;
        Ok(())
    }
}
fn payload(r: &Request) -> anyhow::Result<Vec<u8>> {
    Ok(serde_json::to_vec(&(
        CONTRACT,
        &r.operation,
        &r.source.node_ref,
        &r.soul_id,
        &r.source.ai_actor_ref,
        &r.source.genesis_body_sha256,
        r.verified_at_ms,
    ))?)
}
fn validate(node: &str, key: &[u8], r: &Request, now: i64) -> anyhow::Result<()> {
    anyhow::ensure!(
        r.contract == CONTRACT
            && matches!(r.operation.as_str(), "read" | "register")
            && r.source.node_ref == node
            && !r.soul_id.trim().is_empty()
            && !r.source.ai_actor_ref.trim().is_empty()
            && r.source.genesis_body_sha256.len() == 64
            && r.source
                .genesis_body_sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
            && now.abs_diff(r.verified_at_ms) <= 30000,
        "canonical Node source rejected"
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(key)?;
    mac.update(&payload(r)?);
    let expected: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    anyhow::ensure!(
        crate::utils::crypto::constant_time_eq(expected.as_bytes(), r.proof.as_bytes()),
        "canonical Node proof rejected"
    );
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_configured_node_can_register_its_fresh_originals() {
        let key = [7u8; 32];
        let mut r = Request {
            contract: CONTRACT.into(),
            operation: "register".into(),
            soul_id: "original-soul".into(),
            source: CanonicalSource {
                node_ref: "node".into(),
                ai_actor_ref: "original-actor".into(),
                genesis_body_sha256: "a".repeat(64),
            },
            verified_at_ms: 100000,
            proof: String::new(),
        };
        let mut mac = Hmac::<Sha256>::new_from_slice(&key).unwrap();
        mac.update(&payload(&r).unwrap());
        r.proof = mac
            .finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(validate("node", &key, &r, 100000).is_ok());
        assert!(validate("other-node", &key, &r, 100000).is_err());
        assert!(validate("node", &[8; 32], &r, 100000).is_err());
        assert!(validate("node", &key, &r, 130001).is_err());
        r.operation = "read".into();
        assert!(validate("node", &key, &r, 100000).is_err());
        r.operation = "register".into();
        r.soul_id = "different-soul".into();
        assert!(validate("node", &key, &r, 100000).is_err());
    }
}
