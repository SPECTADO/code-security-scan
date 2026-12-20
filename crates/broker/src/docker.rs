//! The minimal Docker Engine API client of the broker. It talks to `docker-socket-proxy`
//! (`DOCKER_HOST=tcp://docker-socket-proxy:2375`), which filters paths and methods as a second
//! layer; the broker is the component that decides what a create request contains
//! ([`crate::templates`]).

use std::collections::BTreeMap;
use std::time::Duration;

use hyper::{Method, StatusCode};
use serde::Deserialize;
use serde_json::json;
use tokio::io::AsyncRead;

use crate::http::{self, Body, Endpoint, HttpError};
use crate::templates::ContainerSpec;

/// API version prefix (Docker 25+ supports it; the socket proxy accepts versioned paths).
const API: &str = "/v1.44";
const SHORT: Option<Duration> = Some(Duration::from_secs(60));

#[derive(Debug, thiserror::Error)]
pub enum DockerError {
    #[error(transparent)]
    Http(#[from] HttpError),
    #[error("docker {status}: {message}")]
    Api { status: u16, message: String },
    #[error("not found")]
    NotFound,
    #[error("unexpected response: {0}")]
    Decode(String),
}

pub type Result<T> = std::result::Result<T, DockerError>;

#[derive(Debug, Clone)]
pub struct Docker {
    ep: Endpoint,
}

/// A container from a list call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerSummary {
    pub id: String,
    /// Unix seconds.
    pub created: i64,
    pub state: String,
    pub labels: BTreeMap<String, String>,
}

/// A volume or network from a list call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedObject {
    pub name: String,
    /// Unix seconds (0 when Docker did not report it).
    pub created: i64,
    pub labels: BTreeMap<String, String>,
}

/// `GET /containers/{id}/json` (the fields the broker uses).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerState {
    pub running: bool,
    pub exit_code: i64,
    pub oom_killed: bool,
}

fn label_filter(labels: &[(&str, &str)]) -> String {
    // An empty value filters on the key only ("the label exists").
    let l: Vec<String> = labels
        .iter()
        .map(|(k, v)| {
            if v.is_empty() {
                k.to_string()
            } else {
                format!("{k}={v}")
            }
        })
        .collect();
    http::enc(&json!({ "label": l }).to_string())
}

fn parse_rfc3339(s: &str) -> i64 {
    time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
        .map(|t| t.unix_timestamp())
        .unwrap_or(0)
}

impl Docker {
    pub fn new(docker_host: &str) -> std::result::Result<Self, HttpError> {
        Ok(Self {
            ep: Endpoint::parse(docker_host)?,
        })
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Body,
        timeout: Option<Duration>,
    ) -> Result<hyper::Response<hyper::body::Incoming>> {
        let headers: &[(&str, &str)] = &[("content-type", "application/json")];
        let resp = self
            .ep
            .send(method, &format!("{API}{path}"), headers, body, timeout)
            .await?;
        let status = resp.status();
        if status.is_success() || status == StatusCode::NOT_MODIFIED {
            return Ok(resp);
        }
        if status == StatusCode::NOT_FOUND {
            return Err(DockerError::NotFound);
        }
        let (s, message) = http::error_text(resp).await;
        Err(DockerError::Api {
            status: s.as_u16(),
            message,
        })
    }

    async fn call_json<T: for<'de> Deserialize<'de>>(
        &self,
        method: Method,
        path: &str,
        body: Body,
    ) -> Result<T> {
        let resp = self.call(method, path, body, SHORT).await?;
        let bytes = http::read_capped(resp, 16 * 1024 * 1024).await?;
        serde_json::from_slice(&bytes).map_err(|e| DockerError::Decode(e.to_string()))
    }

    async fn call_unit(&self, method: Method, path: &str, body: Body) -> Result<()> {
        let resp = self.call(method, path, body, SHORT).await?;
        http::read_capped(resp, 1024 * 1024).await?;
        Ok(())
    }

    pub async fn ping(&self) -> Result<()> {
        let resp = self
            .ep
            .send(
                Method::GET,
                "/_ping",
                &[],
                http::empty(),
                Some(Duration::from_secs(5)),
            )
            .await?;
        if resp.status().is_success() {
            Ok(())
        } else {
            let (s, message) = http::error_text(resp).await;
            Err(DockerError::Api {
                status: s.as_u16(),
                message,
            })
        }
    }

    // --- images ---------------------------------------------------------------------------

    /// The image id of a present image.
    pub async fn image_id(&self, reference: &str) -> Result<Option<String>> {
        #[derive(Deserialize)]
        struct I {
            #[serde(rename = "Id")]
            id: String,
        }
        match self
            .call_json::<I>(
                Method::GET,
                &format!("/images/{reference}/json"),
                http::empty(),
            )
            .await
        {
            Ok(i) => Ok(Some(i.id)),
            Err(DockerError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Pulls `name@sha256:...` (a pinned reference).
    pub async fn pull(&self, reference: &str) -> Result<()> {
        let (name, digest) = reference
            .split_once('@')
            .ok_or_else(|| DockerError::Decode("pull needs a pinned reference".into()))?;
        let name = name
            .rsplit_once(':')
            .map_or(name, |(n, tag)| if tag.contains('/') { name } else { n });
        let path = format!(
            "/images/create?fromImage={}&tag={}",
            http::enc(name),
            http::enc(digest)
        );
        let resp = self
            .call(
                Method::POST,
                &path,
                http::empty(),
                Some(Duration::from_secs(1800)),
            )
            .await?;
        // The progress stream reports errors inline.
        let body = http::read_capped(resp, 64 * 1024 * 1024).await?;
        for line in body.split(|b| *b == b'\n') {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(line)
                && let Some(e) = v.get("error").and_then(|e| e.as_str())
            {
                return Err(DockerError::Api {
                    status: 500,
                    message: e.to_string(),
                });
            }
        }
        Ok(())
    }

    // --- volumes --------------------------------------------------------------------------

    pub async fn volume_create(&self, name: &str, labels: &BTreeMap<String, String>) -> Result<()> {
        self.call_unit(
            Method::POST,
            "/volumes/create",
            http::json(&json!({ "Name": name, "Labels": labels })),
        )
        .await
    }

    pub async fn volume_exists(&self, name: &str) -> Result<bool> {
        match self
            .call_json::<serde_json::Value>(Method::GET, &format!("/volumes/{name}"), http::empty())
            .await
        {
            Ok(_) => Ok(true),
            Err(DockerError::NotFound) => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub async fn volume_remove(&self, name: &str) -> Result<()> {
        match self
            .call_unit(
                Method::DELETE,
                &format!("/volumes/{name}?force=true"),
                http::empty(),
            )
            .await
        {
            Err(DockerError::NotFound) => Ok(()),
            r => r,
        }
    }

    pub async fn volumes(&self, labels: &[(&str, &str)]) -> Result<Vec<NamedObject>> {
        #[derive(Deserialize)]
        struct V {
            #[serde(rename = "Name")]
            name: String,
            #[serde(rename = "CreatedAt", default)]
            created_at: String,
            #[serde(rename = "Labels", default)]
            labels: Option<BTreeMap<String, String>>,
        }
        #[derive(Deserialize)]
        struct L {
            #[serde(rename = "Volumes", default)]
            volumes: Option<Vec<V>>,
        }
        let l: L = self
            .call_json(
                Method::GET,
                &format!("/volumes?filters={}", label_filter(labels)),
                http::empty(),
            )
            .await?;
        Ok(l.volumes
            .unwrap_or_default()
            .into_iter()
            .map(|v| NamedObject {
                name: v.name,
                created: parse_rfc3339(&v.created_at),
                labels: v.labels.unwrap_or_default(),
            })
            .collect())
    }

    // --- networks -------------------------------------------------------------------------

    /// Creates an internal bridge network (no route to the outside).
    pub async fn network_create_internal(
        &self,
        name: &str,
        labels: &BTreeMap<String, String>,
    ) -> Result<()> {
        match self
            .call_unit(
                Method::POST,
                "/networks/create",
                http::json(&json!({
                    "Name": name,
                    "Driver": "bridge",
                    "Internal": true,
                    "Attachable": false,
                    "EnableIPv6": false,
                    "Labels": labels,
                })),
            )
            .await
        {
            // Already exists (a retried step): fine.
            Err(DockerError::Api { status: 409, .. }) => Ok(()),
            r => r,
        }
    }

    pub async fn network_connect(
        &self,
        network: &str,
        container: &str,
        aliases: &[&str],
    ) -> Result<()> {
        match self
            .call_unit(
                Method::POST,
                &format!("/networks/{network}/connect"),
                http::json(&json!({
                    "Container": container,
                    "EndpointConfig": { "Aliases": aliases },
                })),
            )
            .await
        {
            // Already connected.
            Err(DockerError::Api {
                status: 403 | 409,
                message,
            }) if message.contains("already") => Ok(()),
            r => r,
        }
    }

    pub async fn network_disconnect(&self, network: &str, container: &str) -> Result<()> {
        match self
            .call_unit(
                Method::POST,
                &format!("/networks/{network}/disconnect"),
                http::json(&json!({ "Container": container, "Force": true })),
            )
            .await
        {
            Err(DockerError::NotFound) => Ok(()),
            Err(DockerError::Api { message, .. }) if message.contains("is not connected") => Ok(()),
            r => r,
        }
    }

    pub async fn network_remove(&self, network: &str) -> Result<()> {
        match self
            .call_unit(
                Method::DELETE,
                &format!("/networks/{network}"),
                http::empty(),
            )
            .await
        {
            Err(DockerError::NotFound) => Ok(()),
            r => r,
        }
    }

    /// Names of the containers attached to a network.
    pub async fn network_containers(&self, network: &str) -> Result<Vec<String>> {
        let v: serde_json::Value = self
            .call_json(Method::GET, &format!("/networks/{network}"), http::empty())
            .await?;
        Ok(v.get("Containers")
            .and_then(|c| c.as_object())
            .map(|m| {
                m.values()
                    .filter_map(|c| c.get("Name").and_then(|n| n.as_str()).map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default())
    }

    pub async fn networks(&self, labels: &[(&str, &str)]) -> Result<Vec<NamedObject>> {
        #[derive(Deserialize)]
        struct N {
            #[serde(rename = "Name")]
            name: String,
            #[serde(rename = "Created", default)]
            created: String,
            #[serde(rename = "Labels", default)]
            labels: Option<BTreeMap<String, String>>,
        }
        let l: Vec<N> = self
            .call_json(
                Method::GET,
                &format!("/networks?filters={}", label_filter(labels)),
                http::empty(),
            )
            .await?;
        Ok(l.into_iter()
            .map(|n| NamedObject {
                name: n.name,
                created: parse_rfc3339(&n.created),
                labels: n.labels.unwrap_or_default(),
            })
            .collect())
    }

    // --- containers -----------------------------------------------------------------------

    pub async fn create(&self, name: &str, spec: &ContainerSpec) -> Result<String> {
        #[derive(Deserialize)]
        struct C {
            #[serde(rename = "Id")]
            id: String,
        }
        let c: C = self
            .call_json(
                Method::POST,
                &format!("/containers/create?name={}", http::enc(name)),
                http::json(spec),
            )
            .await?;
        Ok(c.id)
    }

    pub async fn start(&self, id: &str) -> Result<()> {
        self.call_unit(
            Method::POST,
            &format!("/containers/{id}/start"),
            http::empty(),
        )
        .await
    }

    /// Blocks until the container exits (no timeout here: the caller bounds it).
    pub async fn wait(&self, id: &str) -> Result<i64> {
        let resp = self
            .call(
                Method::POST,
                &format!("/containers/{id}/wait"),
                http::empty(),
                None,
            )
            .await?;
        let b = http::read_capped(resp, 64 * 1024).await?;
        let v: serde_json::Value =
            serde_json::from_slice(&b).map_err(|e| DockerError::Decode(e.to_string()))?;
        Ok(v.get("StatusCode").and_then(|c| c.as_i64()).unwrap_or(-1))
    }

    pub async fn inspect(&self, id: &str) -> Result<ContainerState> {
        let v: serde_json::Value = self
            .call_json(
                Method::GET,
                &format!("/containers/{id}/json"),
                http::empty(),
            )
            .await?;
        let st = &v["State"];
        Ok(ContainerState {
            running: st["Running"].as_bool().unwrap_or(false),
            exit_code: st["ExitCode"].as_i64().unwrap_or(-1),
            oom_killed: st["OOMKilled"].as_bool().unwrap_or(false),
        })
    }

    /// The labels of a container (`Config.Labels`).
    pub async fn container_labels(&self, id: &str) -> Result<BTreeMap<String, String>> {
        let v: serde_json::Value = self
            .call_json(
                Method::GET,
                &format!("/containers/{id}/json"),
                http::empty(),
            )
            .await?;
        Ok(serde_json::from_value(v["Config"]["Labels"].clone()).unwrap_or_default())
    }

    pub async fn kill(&self, id: &str) -> Result<()> {
        match self
            .call_unit(
                Method::POST,
                &format!("/containers/{id}/kill"),
                http::empty(),
            )
            .await
        {
            Err(DockerError::NotFound) => Ok(()),
            // Not running.
            Err(DockerError::Api { status: 409, .. }) => Ok(()),
            r => r,
        }
    }

    pub async fn remove(&self, id: &str) -> Result<()> {
        match self
            .call_unit(
                Method::DELETE,
                &format!("/containers/{id}?force=true&v=false"),
                http::empty(),
            )
            .await
        {
            Err(DockerError::NotFound) => Ok(()),
            Err(DockerError::Api { status: 409, .. }) => Ok(()), // removal already in progress
            r => r,
        }
    }

    pub async fn containers(
        &self,
        labels: &[(&str, &str)],
        all: bool,
    ) -> Result<Vec<ContainerSummary>> {
        #[derive(Deserialize)]
        struct C {
            #[serde(rename = "Id")]
            id: String,
            #[serde(rename = "Created", default)]
            created: i64,
            #[serde(rename = "State", default)]
            state: String,
            #[serde(rename = "Labels", default)]
            labels: Option<BTreeMap<String, String>>,
        }
        let l: Vec<C> = self
            .call_json(
                Method::GET,
                &format!(
                    "/containers/json?all={all}&filters={}",
                    label_filter(labels)
                ),
                http::empty(),
            )
            .await?;
        Ok(l.into_iter()
            .map(|c| ContainerSummary {
                id: c.id,
                created: c.created,
                state: c.state,
                labels: c.labels.unwrap_or_default(),
            })
            .collect())
    }

    /// The multiplexed log stream (`stdout`/`stderr` frames, see [`Demux`]).
    pub async fn logs(
        &self,
        id: &str,
        stdout: bool,
        stderr: bool,
        follow: bool,
        tail: Option<u32>,
    ) -> Result<impl AsyncRead + Send + Unpin + 'static> {
        let tail = tail.map_or("all".to_string(), |n| n.to_string());
        let path = format!(
            "/containers/{id}/logs?stdout={stdout}&stderr={stderr}&follow={follow}&tail={tail}"
        );
        let timeout = if follow { None } else { SHORT };
        let resp = self
            .call(Method::GET, &path, http::empty(), timeout)
            .await?;
        Ok(http::body_reader(resp))
    }

    /// Extracts a tar stream into `path` of a (stopped) container.
    pub async fn put_archive(&self, id: &str, path: &str, tar: Body) -> Result<()> {
        let resp = self
            .call(
                Method::PUT,
                &format!(
                    "/containers/{id}/archive?path={}&noOverwriteDirNonDir=true",
                    http::enc(path)
                ),
                tar,
                Some(Duration::from_secs(3600)),
            )
            .await?;
        http::read_capped(resp, 1024 * 1024).await?;
        Ok(())
    }
}

/// Demultiplexes Docker's log stream of a non-TTY container: frames of an 8-byte header
/// (`[stream, 0, 0, 0, len u32 BE]`) followed by `len` bytes; stream 1 = stdout, 2 = stderr.
#[derive(Debug, Default)]
pub struct Demux {
    buf: Vec<u8>,
}

/// One demultiplexed piece.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Piece {
    pub stderr: bool,
    pub data: Vec<u8>,
}

impl Demux {
    pub fn push(&mut self, chunk: &[u8]) -> Vec<Piece> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        loop {
            if self.buf.len() < 8 {
                break;
            }
            let len =
                u32::from_be_bytes([self.buf[4], self.buf[5], self.buf[6], self.buf[7]]) as usize;
            if self.buf.len() < 8 + len {
                break;
            }
            let stream = self.buf[0];
            let data = self.buf[8..8 + len].to_vec();
            self.buf.drain(..8 + len);
            if stream == 1 || stream == 2 {
                out.push(Piece {
                    stderr: stream == 2,
                    data,
                });
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(stream: u8, data: &[u8]) -> Vec<u8> {
        let mut f = vec![stream, 0, 0, 0];
        f.extend_from_slice(&(data.len() as u32).to_be_bytes());
        f.extend_from_slice(data);
        f
    }

    #[test]
    fn demux_splits_frames_across_arbitrary_chunks() {
        let mut all = frame(1, b"hello ");
        all.extend(frame(2, b"warn"));
        all.extend(frame(1, b"world"));
        all.extend(frame(0, b"stdin is ignored"));
        all.extend(frame(1, b""));
        for size in [1, 3, 7, 8, 9, 100] {
            let mut d = Demux::default();
            let mut out = vec![];
            for c in all.chunks(size) {
                out.extend(d.push(c));
            }
            let stdout: Vec<u8> = out
                .iter()
                .filter(|p| !p.stderr)
                .flat_map(|p| p.data.clone())
                .collect();
            let stderr: Vec<u8> = out
                .iter()
                .filter(|p| p.stderr)
                .flat_map(|p| p.data.clone())
                .collect();
            assert_eq!(stdout, b"hello world");
            assert_eq!(stderr, b"warn");
        }
    }

    #[test]
    fn label_filters_are_encoded() {
        let f = label_filter(&[("css.scan", "abc"), ("css.deployment", "d")]);
        assert_eq!(
            url::form_urlencoded::parse(format!("f={f}").as_bytes())
                .next()
                .unwrap()
                .1,
            r#"{"label":["css.scan=abc","css.deployment=d"]}"#
        );
        assert_eq!(
            parse_rfc3339("2026-12-19T23:00:00.123456789Z"),
            1_797_721_200
        );
        assert_eq!(parse_rfc3339("garbage"), 0);
    }
}
