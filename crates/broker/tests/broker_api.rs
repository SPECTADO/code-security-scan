//! The broker API end to end against a fake Docker Engine API and the real css-egress control
//! API, through the worker's `HttpSandboxClient` (`docs/design/stage2.md` § 7.2, § 7.5, § 7.8).
//! The fake records every create request; the tests check what the broker asked Docker for.

#![allow(clippy::type_complexity)]

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use app_core::domain::{RegistryKind, TestFramework};
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Query, State};
use axum::http::{Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use broker::client::{
    BrokerError, HttpSandboxClient, PackageManager, Profile, RegistryAuth, SandboxClient,
    SecretToken, Step,
};
use broker::egress::{Egress, SystemResolver, public_only};
use broker::server::{Broker, BrokerConfig, router};
use broker::tarball::TarLimits;
use broker::templates::{Limits, Settings};
use serde_json::{Value, json};
use tokio::io::AsyncReadExt as _;
use uuid::Uuid;

const TOKEN: &str = "broker-token-broker-token-broker-token-0123";
const EGRESS_TOKEN: &str = "egress-token-egress-token-egress-token-0123";
const NPM_TOKEN: &str = "npm_SECRET_registry_token_value";

#[derive(Default)]
struct FakeContainer {
    labels: BTreeMap<String, String>,
    started: bool,
    created: i64,
}

#[derive(Default)]
struct Fake {
    next: u64,
    containers: HashMap<String, FakeContainer>,
    removed: Vec<String>,
    volumes: HashMap<String, (BTreeMap<String, String>, i64)>,
    networks: HashMap<String, (BTreeMap<String, String>, i64, Vec<String>)>,
    creates: Vec<Value>,
    archives: Vec<(String, String, Vec<u8>)>,
    /// stdout per `css.step` label.
    stdout: HashMap<String, Vec<u8>>,
    stderr: HashMap<String, Vec<u8>>,
    exit: HashMap<String, i64>,
    du_bytes: u64,
    killed: Vec<String>,
}

type Shared = Arc<Mutex<Fake>>;

fn frame(stream: u8, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in data.chunks(32 * 1024) {
        out.extend_from_slice(&[stream, 0, 0, 0]);
        out.extend_from_slice(&(chunk.len() as u32).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

fn labels_match(labels: &BTreeMap<String, String>, filters: &str) -> bool {
    let f: Value = serde_json::from_str(filters).unwrap_or(json!({}));
    f["label"].as_array().is_none_or(|ls| {
        ls.iter().all(|l| {
            let l = l.as_str().unwrap();
            match l.split_once('=') {
                Some((k, v)) => labels.get(k).map(String::as_str) == Some(v),
                None => labels.contains_key(l),
            }
        })
    })
}

async fn docker(
    State(st): State<Shared>,
    method: Method,
    uri: Uri,
    Query(q): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let path = uri
        .path()
        .strip_prefix("/v1.44")
        .unwrap_or(uri.path())
        .to_string();
    let mut f = st.lock().unwrap();
    let ok = |v: Value| (StatusCode::OK, axum::Json(v)).into_response();
    let created = |v: Value| (StatusCode::CREATED, axum::Json(v)).into_response();
    let nf = || {
        (
            StatusCode::NOT_FOUND,
            axum::Json(json!({"message": "no such object"})),
        )
            .into_response()
    };
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    match (method.as_str(), parts.as_slice()) {
        ("GET", ["_ping"]) => "OK".into_response(),
        ("GET", ["images", ..]) => ok(json!({"Id": format!("sha256:{}", "b".repeat(64))})),
        ("POST", ["volumes", "create"]) => {
            let v: Value = serde_json::from_slice(&body).unwrap();
            let labels: BTreeMap<String, String> =
                serde_json::from_value(v["Labels"].clone()).unwrap_or_default();
            f.volumes
                .insert(v["Name"].as_str().unwrap().into(), (labels, now()));
            created(json!({}))
        }
        ("GET", ["volumes"]) => {
            let filters = q.get("filters").cloned().unwrap_or_default();
            let vs: Vec<Value> = f
                .volumes
                .iter()
                .filter(|(_, (l, _))| labels_match(l, &filters))
                .map(|(n, (l, c))| json!({"Name": n, "Labels": l, "CreatedAt": rfc3339(*c)}))
                .collect();
            ok(json!({"Volumes": vs}))
        }
        ("GET", ["volumes", name]) => match f.volumes.get(*name) {
            Some(_) => ok(json!({"Name": name})),
            None => nf(),
        },
        ("DELETE", ["volumes", name]) => match f.volumes.remove(*name) {
            Some(_) => StatusCode::NO_CONTENT.into_response(),
            None => nf(),
        },
        ("POST", ["networks", "create"]) => {
            let v: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(v["Internal"], true, "per-scan networks are internal");
            let labels: BTreeMap<String, String> =
                serde_json::from_value(v["Labels"].clone()).unwrap_or_default();
            f.networks
                .insert(v["Name"].as_str().unwrap().into(), (labels, now(), vec![]));
            created(json!({"Id": "net"}))
        }
        ("GET", ["networks"]) => {
            let filters = q.get("filters").cloned().unwrap_or_default();
            let ns: Vec<Value> = f
                .networks
                .iter()
                .filter(|(_, (l, _, _))| labels_match(l, &filters))
                .map(|(n, (l, c, _))| json!({"Name": n, "Labels": l, "Created": rfc3339(*c)}))
                .collect();
            ok(json!(ns))
        }
        ("POST", ["networks", name, "connect"]) => {
            let v: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(v["EndpointConfig"]["Aliases"], json!(["css-egress"]));
            match f.networks.get_mut(*name) {
                Some(n) => {
                    n.2.push(v["Container"].as_str().unwrap().into());
                    ok(json!({}))
                }
                None => nf(),
            }
        }
        ("POST", ["networks", name, "disconnect"]) => {
            let v: Value = serde_json::from_slice(&body).unwrap();
            match f.networks.get_mut(*name) {
                Some(n) => {
                    n.2.retain(|c| c != v["Container"].as_str().unwrap());
                    ok(json!({}))
                }
                None => nf(),
            }
        }
        ("DELETE", ["networks", name]) => match f.networks.remove(*name) {
            Some(_) => StatusCode::NO_CONTENT.into_response(),
            None => nf(),
        },
        ("POST", ["containers", "create"]) => {
            let v: Value = serde_json::from_slice(&body).unwrap();
            f.next += 1;
            let id = format!("c{}", f.next);
            let labels: BTreeMap<String, String> =
                serde_json::from_value(v["Labels"].clone()).unwrap();
            f.creates.push(v);
            f.containers.insert(
                id.clone(),
                FakeContainer {
                    labels,
                    started: false,
                    created: now(),
                },
            );
            created(json!({"Id": id}))
        }
        ("GET", ["containers", "json"]) => {
            let filters = q.get("filters").cloned().unwrap_or_default();
            let all = q.get("all").is_some_and(|a| a == "true");
            let cs: Vec<Value> = f
                .containers
                .iter()
                .filter(|(_, c)| labels_match(&c.labels, &filters) && (all || c.started))
                .map(|(id, c)| json!({"Id": id, "Created": c.created, "State": "exited", "Labels": c.labels}))
                .collect();
            ok(json!(cs))
        }
        ("POST", ["containers", id, "start"]) => match f.containers.get_mut(*id) {
            Some(c) => {
                c.started = true;
                StatusCode::NO_CONTENT.into_response()
            }
            None => nf(),
        },
        ("POST", ["containers", id, "wait"]) => match f.containers.get(*id) {
            Some(c) => {
                let step = c.labels["css.step"].clone();
                let code = *f.exit.get(&step).unwrap_or(&0);
                ok(json!({"StatusCode": code}))
            }
            None => nf(),
        },
        ("GET", ["containers", id, "json"]) => match f.containers.get(*id) {
            Some(c) => {
                let step = c.labels["css.step"].clone();
                let code = *f.exit.get(&step).unwrap_or(&0);
                ok(json!({"State": {"Running": false, "ExitCode": code, "OOMKilled": false}}))
            }
            None => nf(),
        },
        ("GET", ["containers", id, "logs"]) => match f.containers.get(*id) {
            Some(c) => {
                let step = c.labels["css.step"].clone();
                let mut out = Vec::new();
                if q.get("stdout").is_some_and(|v| v == "true") {
                    let data = if step == "volume_size" {
                        format!("{}\t/work\n", f.du_bytes).into_bytes()
                    } else {
                        f.stdout.get(&step).cloned().unwrap_or_default()
                    };
                    out.extend(frame(1, &data));
                }
                if q.get("stderr").is_some_and(|v| v == "true") {
                    out.extend(frame(2, &f.stderr.get(&step).cloned().unwrap_or_default()));
                }
                Response::new(Body::from(out))
            }
            None => nf(),
        },
        ("POST", ["containers", id, "kill"]) => {
            f.killed.push(id.to_string());
            StatusCode::NO_CONTENT.into_response()
        }
        ("DELETE", ["containers", id]) => match f.containers.remove(*id) {
            Some(_) => {
                f.removed.push(id.to_string());
                StatusCode::NO_CONTENT.into_response()
            }
            None => nf(),
        },
        ("PUT", ["containers", id, "archive"]) => {
            if !f.containers.contains_key(*id) {
                return nf();
            }
            let p = q.get("path").cloned().unwrap_or_default();
            f.archives.push((id.to_string(), p, body.to_vec()));
            StatusCode::OK.into_response()
        }
        _ => (
            StatusCode::NOT_IMPLEMENTED,
            format!("fake docker: {method} {path}"),
        )
            .into_response(),
    }
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn rfc3339(t: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(t)
        .unwrap()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

struct Env {
    fake: Shared,
    egress: Arc<Egress>,
    client: HttpSandboxClient,
    url: String,
    broker: Arc<Broker>,
}

async fn serve(router: Router) -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    a
}

async fn env() -> Env {
    let fake: Shared = Arc::new(Mutex::new(Fake {
        du_bytes: 1000,
        ..Default::default()
    }));
    let docker_addr = serve(Router::new().fallback(docker).with_state(fake.clone())).await;
    let egress = Arc::new(Egress::new(Arc::new(SystemResolver), public_only, 8));
    let ctl = serve(egress.clone().control_router(EGRESS_TOKEN.into())).await;
    let images = broker::images::Images::parse(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/scan/images.toml"
        ))
        .unwrap(),
    )
    .unwrap();
    // The broker resolves the local indexer image itself at start-up (the fake answers).
    let rules = tempdir();
    std::fs::create_dir_all(rules.join("js")).unwrap();
    std::fs::write(rules.join("js/rules.yaml"), "rules: []\n").unwrap();
    std::fs::write(rules.join("README.md"), "not a rule").unwrap();
    let cfg = BrokerConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        token: TOKEN.into(),
        docker_host: format!("tcp://{docker_addr}"),
        settings: Settings {
            images,
            limits: Limits::default(),
            runtime: None,
            deployment: "test".into(),
            trivy_db_volume: "css_trivy_db".into(),
            trivy_network: "css_trivy_egress".into(),
            osv_db_volume: "css_osv_db".into(),
            semgrep_extra_rules_volume: None,
        },
        egress_ctl_url: format!("http://{ctl}"),
        egress_token: EGRESS_TOKEN.into(),
        egress_container: "css-egress".into(),
        egress_proxy: "css-egress:3128".into(),
        max_volume_bytes: 10_000,
        tar_limits: TarLimits::default(),
        rules_dir: Some(rules),
        sweep_after: Duration::from_secs(24 * 3600),
        sweep_every: Duration::from_secs(3600),
    };
    let b = Broker::new(cfg).unwrap();
    b.startup().await.unwrap();
    let addr = serve(router(b.clone())).await;
    let url = format!("http://{addr}");
    Env {
        fake,
        egress,
        client: HttpSandboxClient::new(&url, TOKEN).unwrap(),
        url,
        broker: b,
    }
}

fn tempdir() -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("css-broker-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn source_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (p, d) in entries {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Regular);
        h.set_mode(0o644);
        h.set_size(d.len() as u64);
        b.append_data(&mut h, p, *d).unwrap();
    }
    b.into_inner().unwrap()
}

async fn upload(c: &HttpSandboxClient, sb: &str, tar: Vec<u8>) -> Result<(), BrokerError> {
    c.upload_source(sb, Box::pin(std::io::Cursor::new(tar)))
        .await
}

async fn read_all(c: &HttpSandboxClient, sb: &str, step: &str) -> Vec<u8> {
    let mut r = c.step_output(sb, step).await.unwrap();
    let mut out = Vec::new();
    r.read_to_end(&mut out).await.unwrap();
    out
}

async fn wait_exit(c: &HttpSandboxClient, sb: &str, step: &str) -> broker::client::StepStatus {
    for _ in 0..200 {
        let s = c.step_status(sb, step).await.unwrap();
        if s.state == "exited" {
            return s;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("step did not finish");
}

/// Asserts the invariants on the wire body Docker received.
fn assert_hardened(v: &Value) {
    let hc = &v["HostConfig"];
    assert_eq!(v["User"], "10001:10001");
    assert_eq!(hc["Privileged"], false);
    assert_eq!(hc["ReadonlyRootfs"], true);
    assert_eq!(hc["CapDrop"], json!(["ALL"]));
    assert_eq!(hc["SecurityOpt"], json!(["no-new-privileges:true"]));
    assert!(hc.get("Binds").is_none() && hc.get("Devices").is_none() && hc.get("CapAdd").is_none());
    assert!(hc.get("PortBindings").is_none() && hc.get("PidMode").is_none());
    for m in hc["Mounts"].as_array().unwrap() {
        assert_eq!(m["Type"], "volume");
    }
}

#[tokio::test]
async fn every_endpoint_requires_the_bearer_token() {
    let e = env().await;
    let wrong = HttpSandboxClient::new(&e.url, "wrong-token-wrong-token-wrong-token-xx").unwrap();
    let scan = Uuid::new_v4();
    assert!(matches!(
        wrong.create(scan, Profile::Default).await,
        Err(BrokerError::Refused { status: 401, .. })
    ));
    let sb = e.client.create(scan, Profile::Default).await.unwrap();
    assert!(matches!(
        wrong.start_step(&sb, &Step::Index).await,
        Err(BrokerError::Refused { status: 401, .. })
    ));
    assert!(matches!(
        upload(&wrong, &sb, source_tar(&[])).await,
        Err(BrokerError::Refused { status: 401, .. })
    ));
    assert!(matches!(
        wrong.step_status(&sb, "abc").await,
        Err(BrokerError::Refused { status: 401, .. })
    ));
    assert!(matches!(
        wrong
            .put_test_file(&sb, "src", "css_proof_0a1b2c3d.test.ts", vec![])
            .await,
        Err(BrokerError::Refused { status: 401, .. })
    ));
    assert!(matches!(
        wrong.kill(&sb).await,
        Err(BrokerError::Refused { status: 401, .. })
    ));
    assert!(matches!(
        wrong.destroy(&sb).await,
        Err(BrokerError::Refused { status: 401, .. })
    ));
    assert!(matches!(
        wrong.doctor().await,
        Err(BrokerError::Refused { status: 401, .. })
    ));
    // Liveness needs no token.
    wrong.health().await.unwrap();
}

#[tokio::test]
async fn sandbox_lifecycle_source_index_and_cleanup() {
    let e = env().await;
    let scan = Uuid::new_v4();
    let sb = e.client.create(scan, Profile::Default).await.unwrap();
    assert_eq!(
        e.client.create(scan, Profile::Default).await.unwrap(),
        sb,
        "idempotent"
    );
    let volume = format!("css-scan-{scan}");
    {
        let f = e.fake.lock().unwrap();
        let (labels, _) = &f.volumes[&volume];
        assert_eq!(labels["css.scan"], scan.to_string());
        assert_eq!(labels["css.deployment"], "test");
    }
    // Steps need the source.
    assert!(matches!(
        e.client.start_step(&sb, &Step::Index).await,
        Err(BrokerError::Refused { status: 409, .. })
    ));
    upload(
        &e.client,
        &sb,
        source_tar(&[("app/index.ts", b"export {}"), ("run.sh", b"#!/bin/sh")]),
    )
    .await
    .unwrap();
    {
        let f = e.fake.lock().unwrap();
        let (_, path, tar) = f.archives.last().unwrap();
        assert_eq!(path, "/work");
        let mut a = tar::Archive::new(tar.as_slice());
        let names: Vec<String> = a
            .entries()
            .unwrap()
            .map(|x| x.unwrap().path().unwrap().to_string_lossy().into())
            .collect();
        assert!(names.contains(&"src/app/index.ts".to_string()), "{names:?}");
        assert!(
            names.contains(&"rules/semgrep/js/rules.yaml".to_string()),
            "{names:?}"
        );
        assert!(
            !names.iter().any(|n| n.contains("README")),
            "only yaml rules"
        );
        // The loader was removed again and never started.
        let loader = f
            .creates
            .iter()
            .find(|c| c["Labels"]["css.step"] == "loader")
            .unwrap();
        assert_hardened(loader);
        assert!(
            f.containers
                .values()
                .all(|c| c.labels["css.step"] != "loader")
        );
    }
    e.fake
        .lock()
        .unwrap()
        .stdout
        .insert("index".into(), b"{\"type\":\"stats\"}\n".to_vec());
    let started = e.client.start_step(&sb, &Step::Index).await.unwrap();
    assert!(started.proof_nonce.is_none());
    assert_eq!(
        read_all(&e.client, &sb, &started.step_id).await,
        b"{\"type\":\"stats\"}\n"
    );
    let st = wait_exit(&e.client, &sb, &started.step_id).await;
    assert_eq!(
        (st.exit_code, st.timed_out, st.stdout_truncated),
        (Some(0), false, false)
    );
    {
        let f = e.fake.lock().unwrap();
        // A volume size check ran before the step.
        let steps: Vec<&str> = f
            .creates
            .iter()
            .map(|c| c["Labels"]["css.step"].as_str().unwrap())
            .collect();
        let i = steps.iter().position(|s| *s == "index").unwrap();
        assert_eq!(steps[i - 1], "volume_size");
        let idx = &f.creates[i];
        assert_hardened(idx);
        assert_eq!(idx["HostConfig"]["NetworkMode"], "none");
        assert_eq!(idx["HostConfig"]["Mounts"][0]["ReadOnly"], true);
        assert!(
            idx["Image"].as_str().unwrap().starts_with("sha256:"),
            "the local indexer image by id"
        );
    }
    e.client.kill(&sb).await.unwrap();
    e.client.destroy(&sb).await.unwrap();
    {
        let f = e.fake.lock().unwrap();
        assert!(!f.volumes.contains_key(&volume));
        assert!(
            f.containers
                .values()
                .all(|c| c.labels.get("css.scan") != Some(&scan.to_string()))
        );
    }
    assert!(matches!(
        e.client.step_status(&sb, &started.step_id).await,
        Err(BrokerError::NotFound)
    ));
    // Destroy is idempotent.
    e.client.destroy(&sb).await.unwrap();
}

#[tokio::test]
async fn hostile_source_is_refused_and_the_volume_reset() {
    let e = env().await;
    let scan = Uuid::new_v4();
    let sb = e.client.create(scan, Profile::Default).await.unwrap();
    let mut b = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(tar::EntryType::Symlink);
    h.set_size(0);
    b.append_link(&mut h, "escape", "/work").unwrap();
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(tar::EntryType::Regular);
    h.set_size(1);
    b.append_data(&mut h, "escape/build/x", &b"x"[..]).unwrap();
    let r = upload(&e.client, &sb, b.into_inner().unwrap()).await;
    assert!(
        matches!(r, Err(BrokerError::Refused { status: 400, .. })),
        "{r:?}"
    );
    assert!(
        e.fake
            .lock()
            .unwrap()
            .volumes
            .contains_key(&format!("css-scan-{scan}")),
        "recreated empty"
    );
    assert!(matches!(
        e.client.start_step(&sb, &Step::Index).await,
        Err(BrokerError::Refused { status: 409, .. })
    ));
}

fn prepare_with_registry() -> Step {
    Step::PrepareNode {
        package_manager: PackageManager::Npm,
        ignore_scripts: false,
        egress_hosts: vec!["registry.npmjs.org".into()],
        registries: vec![RegistryAuth {
            kind: RegistryKind::Npm,
            url: "https://npm.pkg.example.com/acme".into(),
            scope: Some("@acme".into()),
            token: Some(SecretToken(NPM_TOKEN.into())),
        }],
    }
}

#[tokio::test]
async fn install_step_gets_network_registration_and_token_and_output_is_masked() {
    let e = env().await;
    let scan = Uuid::new_v4();
    let sb = e.client.create(scan, Profile::Default).await.unwrap();
    upload(&e.client, &sb, source_tar(&[("package.json", b"{}")]))
        .await
        .unwrap();
    {
        let mut f = e.fake.lock().unwrap();
        f.stdout.insert(
            "prepare_node".into(),
            format!("added 3 packages token={NPM_TOKEN}\n").into_bytes(),
        );
        f.stderr.insert(
            "prepare_node".into(),
            format!("npm warn auth {NPM_TOKEN}").into_bytes(),
        );
        f.stdout.insert(
            "build_node".into(),
            format!("leaked {NPM_TOKEN}").into_bytes(),
        );
    }
    let started = e
        .client
        .start_step(&sb, &prepare_with_registry())
        .await
        .unwrap();
    let out = String::from_utf8(read_all(&e.client, &sb, &started.step_id).await).unwrap();
    let st = wait_exit(&e.client, &sb, &started.step_id).await;
    assert!(
        !out.contains(NPM_TOKEN) && out.contains("«redacted»"),
        "{out}"
    );
    assert!(
        !st.stderr_tail.contains(NPM_TOKEN) && st.stderr_tail.contains("«redacted»"),
        "{}",
        st.stderr_tail
    );
    {
        let f = e.fake.lock().unwrap();
        let c = f
            .creates
            .iter()
            .find(|c| c["Labels"]["css.step"] == "prepare_node")
            .unwrap();
        assert_hardened(c);
        assert_eq!(c["HostConfig"]["NetworkMode"], format!("css-sbx-{scan}"));
        let env: Vec<&str> = c["Env"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(env.contains(&format!("CSS_REGISTRY_TOKEN_0={NPM_TOKEN}").as_str()));
        let proxy = env.iter().find(|e| e.starts_with("HTTPS_PROXY=")).unwrap();
        assert!(proxy.starts_with(&format!("HTTPS_PROXY=http://{}:", started.step_id)));
        // The install container was removed when the step ended; the network went with the
        // last step that used it, after css-egress was disconnected.
        assert!(
            f.containers
                .values()
                .all(|c| c.labels["css.step"] != "prepare_node")
        );
        assert!(!f.networks.contains_key(&format!("css-sbx-{scan}")));
    }
    // The registration (one per step) was revoked when the step ended.
    assert!(e.egress.registrations.is_empty());

    // The build step: same network, no token, no registry host; earlier tokens stay masked.
    let b = e
        .client
        .start_step(
            &sb,
            &Step::BuildNode {
                package_manager: PackageManager::Npm,
                egress_hosts: vec!["registry.npmjs.org".into()],
            },
        )
        .await
        .unwrap();
    let out = String::from_utf8(read_all(&e.client, &sb, &b.step_id).await).unwrap();
    assert_eq!(out, "leaked «redacted»");
    let f = e.fake.lock().unwrap();
    let c = f
        .creates
        .iter()
        .find(|c| c["Labels"]["css.step"] == "build_node")
        .unwrap();
    let env = c["Env"].to_string();
    assert!(
        !env.contains(NPM_TOKEN)
            && !env.contains("CSS_REGISTRY_TOKEN")
            && !env.contains("npm.pkg.example.com"),
        "{env}"
    );
}

#[tokio::test]
async fn output_above_the_cap_is_truncated_and_flagged() {
    let e = env().await;
    let sb = e
        .client
        .create(Uuid::new_v4(), Profile::Default)
        .await
        .unwrap();
    upload(&e.client, &sb, source_tar(&[("a.go", b"package a")]))
        .await
        .unwrap();
    let big = vec![b'x'; 1024 * 1024 + 10];
    let huge = vec![b'y'; 64 * 1024 * 1024 + 10];
    {
        let mut f = e.fake.lock().unwrap();
        f.stdout.insert("test_run_go".into(), big);
        f.stdout.insert("gitleaks".into(), huge);
    }
    let s = e
        .client
        .start_step(
            &sb,
            &Step::TestRunGo {
                package_dir: "pkg/a".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        s.proof_nonce.as_ref().map(String::len),
        Some(32),
        "a fresh nonce per test run"
    );
    let out = read_all(&e.client, &sb, &s.step_id).await;
    assert_eq!(out.len(), 1024 * 1024);
    assert!(wait_exit(&e.client, &sb, &s.step_id).await.stdout_truncated);
    let g = e.client.start_step(&sb, &Step::Gitleaks).await.unwrap();
    let out = read_all(&e.client, &sb, &g.step_id).await;
    assert_eq!(out.len(), 64 * 1024 * 1024);
    assert!(wait_exit(&e.client, &sb, &g.step_id).await.stdout_truncated);
    let f = e.fake.lock().unwrap();
    let t = f
        .creates
        .iter()
        .find(|c| c["Labels"]["css.step"] == "test_run_go")
        .unwrap();
    assert!(
        t["Env"]
            .to_string()
            .contains(&format!("CSS_PROOF_NONCE={}", s.proof_nonce.unwrap()))
    );
}

#[tokio::test]
async fn volume_limit_refuses_the_step() {
    let e = env().await;
    let sb = e
        .client
        .create(Uuid::new_v4(), Profile::Default)
        .await
        .unwrap();
    upload(&e.client, &sb, source_tar(&[("a", b"a")]))
        .await
        .unwrap();
    e.fake.lock().unwrap().du_bytes = 10_001;
    assert_eq!(
        e.client.start_step(&sb, &Step::Semgrep).await.unwrap_err(),
        BrokerError::VolumeLimit
    );
    // du failing (unreadable directories) counts as over the limit.
    {
        let mut f = e.fake.lock().unwrap();
        f.du_bytes = 10;
        f.exit.insert("volume_size".into(), 1);
    }
    assert_eq!(
        e.client.start_step(&sb, &Step::Semgrep).await.unwrap_err(),
        BrokerError::VolumeLimit
    );
}

#[tokio::test]
async fn invalid_steps_and_test_files_never_reach_docker() {
    let e = env().await;
    let sb = e
        .client
        .create(Uuid::new_v4(), Profile::Default)
        .await
        .unwrap();
    upload(&e.client, &sb, source_tar(&[("a", b"a")]))
        .await
        .unwrap();
    let before = e.fake.lock().unwrap().creates.len();
    for (dir, name) in [
        ("..", "css_proof_0a1b2c3d.test.ts"),
        ("src/../..", "css_proof_0a1b2c3d.test.ts"),
        ("/etc", "css_proof_0a1b2c3d.test.ts"),
        ("src", "../css_proof_0a1b2c3d.test.ts"),
        ("src", "evil.test.ts"),
        ("src", "css_proof_0a1b2c3d.test.ts; rm -rf /"),
        ("src", "css_proof_0A1B2C3D_test.go"),
    ] {
        let r = e.client.put_test_file(&sb, dir, name, b"x".to_vec()).await;
        assert!(
            matches!(r, Err(BrokerError::Refused { status: 400, .. })),
            "{dir} {name}: {r:?}"
        );
    }
    let r = e
        .client
        .put_test_file(
            &sb,
            "src",
            "css_proof_0a1b2c3d.test.ts",
            vec![0; 64 * 1024 + 1],
        )
        .await;
    assert!(
        matches!(r, Err(BrokerError::Refused { status: 413, .. })),
        "{r:?}"
    );
    for step in [
        Step::TestRunNode {
            relative_dir: "../x".into(),
            file_name: "css_proof_0a1b2c3d.test.ts".into(),
            framework: TestFramework::Vitest,
        },
        Step::BuildGo {
            egress_hosts: vec!["169.254.169.254".into()],
        },
        Step::PrepareCustom {
            command: "a\0b".into(),
            egress_hosts: vec![],
            registries: vec![],
        },
    ] {
        assert!(matches!(
            e.client.start_step(&sb, &step).await,
            Err(BrokerError::Refused { status: 400, .. })
        ));
    }
    // Unknown fields in a step are refused (no way to smuggle options).
    let ep = broker::http::Endpoint::parse(&e.url).unwrap();
    let auth = format!("Bearer {TOKEN}");
    let resp = ep
        .send(
            hyper::Method::POST,
            &format!("/v1/sandboxes/{sb}/steps"),
            &[
                ("authorization", auth.as_str()),
                ("content-type", "application/json"),
            ],
            broker::http::json(
                &json!({"step": "build_go", "params": {"egress_hosts": [], "privileged": true}}),
            ),
            None,
        )
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400);
    assert_eq!(
        e.fake.lock().unwrap().creates.len(),
        before,
        "nothing was created"
    );

    // A valid file: a helper on the volume, the name and content only in its environment.
    e.client
        .put_test_file(
            &sb,
            "src/routes",
            "css_proof_0a1b2c3d.test.ts",
            b"test()".to_vec(),
        )
        .await
        .unwrap();
    {
        let f = e.fake.lock().unwrap();
        let w = f
            .creates
            .iter()
            .find(|c| c["Labels"]["css.step"] == "write_file")
            .unwrap();
        assert_hardened(w);
        assert_eq!(w["HostConfig"]["NetworkMode"], "none");
        assert!(!w["Cmd"].to_string().contains("css_proof_"));
        assert!(
            w["Env"]
                .to_string()
                .contains("CSS_FILE=css_proof_0a1b2c3d.test.ts")
        );
    }
    // The helper reports a symlinked or missing directory.
    e.fake.lock().unwrap().exit.insert("write_file".into(), 3);
    let r = e
        .client
        .put_test_file(&sb, "src/link", "css_proof_0a1b2c3d.test.ts", b"x".to_vec())
        .await;
    assert!(
        matches!(r, Err(BrokerError::Refused { status: 400, .. })),
        "{r:?}"
    );
}

#[tokio::test]
async fn startup_and_age_sweeps_remove_leftovers_of_this_deployment_only() {
    let e = env().await;
    let old = now() - 25 * 3600;
    {
        let mut f = e.fake.lock().unwrap();
        let lab = |d: &str| {
            BTreeMap::from([
                ("css.scan".to_string(), "x".to_string()),
                ("css.deployment".to_string(), d.to_string()),
            ])
        };
        f.volumes.insert("css-scan-old".into(), (lab("test"), old));
        f.volumes
            .insert("css-scan-new".into(), (lab("test"), now()));
        f.volumes
            .insert("css-scan-other".into(), (lab("other"), old));
        f.networks.insert(
            "css-sbx-old".into(),
            (lab("test"), old, vec!["css-egress".into()]),
        );
        f.containers.insert(
            "old".into(),
            FakeContainer {
                labels: {
                    let mut l = lab("test");
                    l.insert("css.step".into(), "index".into());
                    l
                },
                started: true,
                created: old,
            },
        );
    }
    e.broker.sweep(false).await;
    {
        let f = e.fake.lock().unwrap();
        assert!(!f.volumes.contains_key("css-scan-old"));
        assert!(f.volumes.contains_key("css-scan-new"), "younger than 24 h");
        assert!(
            f.volumes.contains_key("css-scan-other"),
            "another deployment"
        );
        assert!(!f.networks.contains_key("css-sbx-old"));
        assert!(!f.containers.contains_key("old"));
    }
    e.broker.sweep(true).await;
    assert!(!e.fake.lock().unwrap().volumes.contains_key("css-scan-new"));
    // The trivy DB volume is not a sandbox object.
    assert!(e.fake.lock().unwrap().volumes.contains_key("css_trivy_db"));
}

#[tokio::test]
async fn trivy_db_update_runs_on_the_trivy_network_without_a_scan_volume() {
    let e = env().await;
    let sb = e
        .client
        .create(Uuid::new_v4(), Profile::Default)
        .await
        .unwrap();
    let s = e
        .client
        .start_step(&sb, &Step::TrivyDbUpdate)
        .await
        .unwrap();
    wait_exit(&e.client, &sb, &s.step_id).await;
    let f = e.fake.lock().unwrap();
    let c = f
        .creates
        .iter()
        .find(|c| c["Labels"]["css.step"] == "trivy_db_update")
        .unwrap();
    assert_hardened(c);
    assert_eq!(c["HostConfig"]["NetworkMode"], "css_trivy_egress");
    let mounts = c["HostConfig"]["Mounts"].as_array().unwrap();
    assert_eq!(mounts.len(), 1);
    assert_eq!(mounts[0]["Source"], "css_trivy_db");
    assert_eq!(mounts[0]["ReadOnly"], false);
    // The DB volume was initialised with a db/ directory owned by the sandbox user.
    let (_, path, tar) = f.archives.iter().find(|a| a.1 == "/trivy").unwrap();
    assert_eq!(path, "/trivy");
    let mut a = tar::Archive::new(tar.as_slice());
    let e0 = a.entries().unwrap().next().unwrap().unwrap();
    assert_eq!(e0.header().uid().unwrap(), 10001);
}
