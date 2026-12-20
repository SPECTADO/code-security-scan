//! Fixed container templates (`docs/design/stage2.md` § 7.2, § 7.3, § 7.5, § 7.7, § 7.8, § 13).
//!
//! [`plan`] turns a validated [`Step`] into the complete Docker create request. Nothing from the
//! request reaches a command line: the argv of every template is a constant, and the few
//! request values a step needs (custom command, test path, registry settings, proof nonce) are
//! passed as `CSS_*` environment variables that the constant start scripts quote. The create
//! request type has no field for privileged mode, capabilities to add, devices, bind mounts,
//! published ports or host namespaces, and [`check_invariants`] verifies every request before
//! the broker sends it (also at run time).

use std::collections::BTreeMap;
use std::time::Duration;

use app_core::domain::TestFramework;
use serde::Serialize;
use uuid::Uuid;

use crate::client::{PackageManager, Step};
use crate::images::{ImageRole, Images};
use crate::registry;

/// The only user a sandbox container runs as.
pub const SANDBOX_USER: &str = "10001:10001";
/// Where the scan volume is mounted.
pub const WORK: &str = "/work";
/// Where the trivy DB volume is mounted.
pub const TRIVY_DIR: &str = "/trivy";
/// Where the optional admin semgrep rules volume is mounted.
pub const EXTRA_RULES_DIR: &str = "/rules-extra";
/// Where the osv-scanner database volume is mounted; the database itself lives in `/osv/db`
/// (`OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY`), a directory owned by the sandbox user.
pub const OSV_DIR: &str = "/osv";
/// The only host of the osv-scanner database update: the OSV bucket (`<ecosystem>/all.zip`).
pub const OSV_DB_HOSTS: [&str; 1] = ["osv-vulnerabilities.storage.googleapis.com"];
/// Hosts of the trivy DB update (DB registries and the GHCR blob host they redirect to).
pub const TRIVY_DB_HOSTS: [&str; 3] = [
    "mirror.gcr.io",
    "ghcr.io",
    "pkg-containers.githubusercontent.com",
];

const MIB: u64 = 1024 * 1024;

/// The per-scan volume.
pub fn volume_name(scan_id: Uuid) -> String {
    format!("css-scan-{scan_id}")
}

/// The per-scan internal network of the install and build steps (§ 7.5).
pub fn network_name(scan_id: Uuid) -> String {
    format!("css-sbx-{scan_id}")
}

/// Resource limits (§ 7.7; `SANDBOX_*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    pub nano_cpus: i64,
    pub memory_prepare: i64,
    pub memory: i64,
    pub pids: i64,
    pub tmpfs_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            nano_cpus: 2_000_000_000,
            memory_prepare: 4 * 1024 * MIB as i64,
            memory: 2 * 1024 * MIB as i64,
            pids: 1024,
            tmpfs_bytes: 512 * MIB,
        }
    }
}

/// Broker-wide template settings.
#[derive(Debug, Clone)]
pub struct Settings {
    pub images: Images,
    pub limits: Limits,
    /// `SANDBOX_RUNTIME` (`runsc` for gVisor); `None` = Docker's default.
    pub runtime: Option<String>,
    /// Label value that marks this deployment's objects (`SANDBOX_DEPLOYMENT`).
    pub deployment: String,
    pub trivy_db_volume: String,
    /// The network of both database updates (trivy and osv-scanner): `css-egress` only.
    pub trivy_network: String,
    /// The offline osv-scanner database (`SANDBOX_OSV_DB_VOLUME`, default `css_osv_db`).
    pub osv_db_volume: String,
    pub semgrep_extra_rules_volume: Option<String>,
}

/// Per-step inputs chosen by the broker (never by the request).
#[derive(Debug, Clone, Default)]
pub struct StepContext {
    pub scan_id: Uuid,
    pub step_id: String,
    /// `http://<registration>:<secret>@css-egress:3128` for steps with egress.
    pub proxy_url: Option<String>,
    /// `CSS_PROOF_NONCE` of a test run.
    pub proof_nonce: Option<String>,
}

// --- Docker create request (only the fields the templates use) -------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct ContainerSpec {
    pub image: String,
    pub user: String,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub env: Vec<String>,
    pub working_dir: String,
    pub labels: BTreeMap<String, String>,
    pub tty: bool,
    pub open_stdin: bool,
    pub attach_stdin: bool,
    pub attach_stdout: bool,
    pub attach_stderr: bool,
    pub network_disabled: bool,
    pub host_config: HostConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct HostConfig {
    pub privileged: bool,
    pub readonly_rootfs: bool,
    pub cap_drop: Vec<String>,
    pub security_opt: Vec<String>,
    pub pids_limit: i64,
    pub memory: i64,
    pub memory_swap: i64,
    pub nano_cpus: i64,
    pub tmpfs: BTreeMap<String, String>,
    pub mounts: Vec<Mount>,
    pub network_mode: String,
    pub ipc_mode: String,
    pub publish_all_ports: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    pub log_config: LogConfig,
    pub restart_policy: RestartPolicy,
    pub auto_remove: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Mount {
    /// Always `volume`: named Docker volumes only, never a host path.
    #[serde(rename = "Type")]
    pub kind: String,
    pub source: String,
    pub target: String,
    pub read_only: bool,
    pub volume_options: VolumeOptions,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct VolumeOptions {
    /// Do not copy image content into the volume.
    pub no_copy: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogConfig {
    #[serde(rename = "Type")]
    pub kind: String,
    #[serde(rename = "Config")]
    pub config: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RestartPolicy {
    #[serde(rename = "Name")]
    pub name: String,
}

// --- plans ------------------------------------------------------------------------------------

/// Which network a step joins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkKind {
    None,
    /// `css-sbx-<scan_id>` with `css-egress` as the only peer.
    Scan,
    /// `css_trivy_egress`: the trivy and osv-scanner database updates.
    Trivy,
}

/// How the broker returns a step's stdout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputMode {
    /// Small output (1 MiB): collected while the step runs, then the container is removed at
    /// once (install steps never outlive their run).
    Buffered,
    /// Large output (index, analysers): streamed from the container log to the worker.
    Streamed,
}

/// Everything the broker needs to run a step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepPlan {
    pub name: &'static str,
    pub spec: ContainerSpec,
    pub network: NetworkKind,
    pub output: OutputMode,
    pub output_cap: u64,
    pub timeout: Duration,
    /// Mounts the scan volume read-write.
    pub writes_volume: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TemplateError {
    #[error("image {0} is not available")]
    ImageUnavailable(&'static str),
    #[error("step needs an egress registration")]
    MissingProxy,
    #[error("invariant violated: {0}")]
    Invariant(String),
}

/// Step name on the wire (the `step` tag).
pub fn step_name(s: &Step) -> &'static str {
    match s {
        Step::PrepareNode { .. } => "prepare_node",
        Step::PrepareGo { .. } => "prepare_go",
        Step::PrepareCustom { .. } => "prepare_custom",
        Step::BuildNode { .. } => "build_node",
        Step::BuildGo { .. } => "build_go",
        Step::BuildCustom { .. } => "build_custom",
        Step::Index => "index",
        Step::Semgrep => "semgrep",
        Step::Gitleaks => "gitleaks",
        Step::Trivy => "trivy",
        Step::Gosec => "gosec",
        Step::OsvScanner => "osv_scanner",
        Step::TestRunNode { .. } => "test_run_node",
        Step::TestRunGo { .. } => "test_run_go",
        Step::TrivyDbUpdate => "trivy_db_update",
        Step::OsvDbUpdate => "osv_db_update",
    }
}

/// The hosts a step's egress registration allows: global plus project hosts for install and
/// build, plus the private registry hosts for install only (§ 7.5); the DB registries for the
/// trivy update; `None` for steps without network.
pub fn egress_hosts(s: &Step) -> Option<Vec<String>> {
    let merge = |hosts: &[String], extra: Vec<String>| {
        let mut all: Vec<String> = hosts.iter().cloned().chain(extra).collect();
        all.sort();
        all.dedup();
        all
    };
    match s {
        Step::PrepareNode {
            egress_hosts,
            registries,
            ..
        } => Some(merge(egress_hosts, registry::node_env(registries).hosts)),
        Step::PrepareGo {
            egress_hosts,
            registries,
        } => Some(merge(egress_hosts, registry::go_env(registries).hosts)),
        Step::PrepareCustom {
            egress_hosts,
            registries,
            ..
        } => {
            let mut extra = registry::node_env(registries).hosts;
            extra.extend(registry::go_env(registries).hosts);
            Some(merge(egress_hosts, extra))
        }
        Step::BuildNode { egress_hosts, .. }
        | Step::BuildGo { egress_hosts }
        | Step::BuildCustom { egress_hosts, .. } => Some(merge(egress_hosts, vec![])),
        Step::TrivyDbUpdate => Some(TRIVY_DB_HOSTS.iter().map(|h| h.to_string()).collect()),
        Step::OsvDbUpdate => Some(OSV_DB_HOSTS.iter().map(|h| h.to_string()).collect()),
        _ => None,
    }
}

// --- start scripts (constants; request values arrive as quoted CSS_* variables) ---------------

const SH: &str = "/bin/sh";

/// Copies the pristine source into the build directory and writes the private registry
/// configuration into the tmpfs (install steps only).
const INSTALL_PRELUDE: &str = r#"set -eu
mkdir -p /tmp/home /work/cache/tmp
( umask 077
  if [ -n "${CSS_NPMRC:-}" ]; then printf '%s' "$CSS_NPMRC" > /tmp/home/.npmrc; fi
  if [ -n "${CSS_YARNRC:-}" ]; then printf '%s' "$CSS_YARNRC" > /tmp/home/.yarnrc.yml; fi
  if [ -n "${CSS_NETRC_HOSTS:-}" ]; then
    : > /tmp/home/.netrc
    i=0
    set -f
    for h in $CSS_NETRC_HOSTS; do
      case $i in
        0) t=$CSS_REGISTRY_TOKEN_GO_0;; 1) t=$CSS_REGISTRY_TOKEN_GO_1;;
        2) t=$CSS_REGISTRY_TOKEN_GO_2;; 3) t=$CSS_REGISTRY_TOKEN_GO_3;;
        4) t=$CSS_REGISTRY_TOKEN_GO_4;; 5) t=$CSS_REGISTRY_TOKEN_GO_5;;
        6) t=$CSS_REGISTRY_TOKEN_GO_6;; 7) t=$CSS_REGISTRY_TOKEN_GO_7;;
        8) t=$CSS_REGISTRY_TOKEN_GO_8;; 9) t=$CSS_REGISTRY_TOKEN_GO_9;; *) exit 64;;
      esac
      printf 'machine %s\nlogin token\npassword %s\n' "$h" "$t" >> /tmp/home/.netrc
      i=$((i+1))
    done
  fi
)
if [ -n "${CSS_NETRC_HOSTS:-}" ]; then export NETRC=/tmp/home/.netrc; fi
if [ -n "${CSS_GOPROXY:-}" ]; then export GOPROXY="$CSS_GOPROXY" GONOSUMDB="$CSS_GONOSUMDB"; fi
unset CSS_NPMRC CSS_YARNRC CSS_NETRC_HOSTS CSS_GOPROXY CSS_GONOSUMDB
find /work/build -mindepth 1 -delete
cp -R /work/src/. /work/build/
cd /work/build
"#;

/// Build steps work in the build directory the install step filled.
const BUILD_PRELUDE: &str = "set -eu\nmkdir -p /work/cache/tmp\ncd /work/build\n";

const NPM_INSTALL: &str = "npm ci\n";
const NPM_INSTALL_NO_SCRIPTS: &str = "npm ci --ignore-scripts\n";
const PNPM_INSTALL: &str = "corepack pnpm install --frozen-lockfile\n";
const PNPM_INSTALL_NO_SCRIPTS: &str = "corepack pnpm install --frozen-lockfile --ignore-scripts\n";
const YARN_INSTALL: &str = r#"case "$(corepack yarn --version)" in
  0.*|1.*) corepack yarn install --frozen-lockfile ;;
  *) corepack yarn install --immutable ;;
esac
"#;
const YARN_INSTALL_NO_SCRIPTS: &str = r#"case "$(corepack yarn --version)" in
  0.*|1.*) corepack yarn install --frozen-lockfile --ignore-scripts ;;
  *) corepack yarn install --immutable --mode=skip-build ;;
esac
"#;
const HAS_BUILD_SCRIPT: &str = r#"if node -e 'const s=(require("./package.json").scripts)||{};process.exit(s.build?0:3)'; then
"#;
const NO_BUILD_SCRIPT: &str = "else\n  echo 'css: no build script' >&2\nfi\n";
const GO_INSTALL: &str =
    "if [ -f go.mod ]; then go mod download; else echo 'css: no go.mod' >&2; fi\n";
const GO_BUILD: &str = "go build ./...\n";
const CUSTOM: &str = "exec /bin/sh -c \"$CSS_COMMAND\"\n";
/// gosec over the root Go module (`-no-fail`: exit 0 with issues; the worker runs the step only
/// when `go.mod` is at the root). The JSON report goes to stdout, the progress log to stderr
/// (kept apart by the broker). Never `-quiet`: it means "only show output when issues are
/// found", so a run without issues (for example every package untyped for lack of the module
/// cache, as in quick and tools-only scans) printed nothing and was recorded as failed.
const GOSEC: &str = "set -eu\ncd /work/src\nexec /bin/gosec -fmt=json -no-fail ./...\n";
/// Refreshes the offline osv-scanner database: osv-scanner downloads the database of every
/// ecosystem it meets in a scan, so the script scans a constant fixture with one lockfile per
/// supported ecosystem (npm, Go, crates.io, PyPI, Maven, Packagist, RubyGems, NuGet, SwiftURL)
/// and lets it download (or refresh, by checksum) `<ecosystem>/all.zip` from the OSV bucket.
/// Exit 1 only means the fixture's old packages are vulnerable; the step fails when a database
/// is missing afterwards.
const OSV_DB_UPDATE: &str = r#"set -eu
mkdir -p /tmp/fx "$OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"
cd /tmp/fx
printf '%s' '{"name":"f","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"f","version":"1.0.0"},"node_modules/lodash":{"version":"4.17.15"}}}' > package-lock.json
printf 'module example.com/f

go 1.22

require golang.org/x/text v0.3.0
' > go.mod
printf 'version = 3

[[package]]
name = "smallvec"
version = "1.6.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
' > Cargo.lock
printf 'requests==2.19.0
' > requirements.txt
printf 'com.google.guava:guava:30.0-jre=compileClasspath
empty=
' > gradle.lockfile
printf '%s' '{"packages":[{"name":"guzzlehttp/guzzle","version":"6.5.0"}],"packages-dev":[]}' > composer.lock
printf 'GEM
  remote: https://rubygems.org/
  specs:
    rack (2.0.0)

PLATFORMS
  ruby

DEPENDENCIES
  rack
' > Gemfile.lock
printf '%s' '{"version":1,"dependencies":{"net6.0":{"Newtonsoft.Json":{"type":"Direct","requested":"[12.0.1, )","resolved":"12.0.1"}}}}' > packages.lock.json
printf '%s' '{"pins":[{"identity":"swift-nio","kind":"remoteSourceControl","location":"https://github.com/apple/swift-nio.git","state":{"revision":"0000000000000000000000000000000000000000","version":"2.0.0"}}],"version":2}' > Package.resolved
set +e
/osv-scanner scan source --offline-vulnerabilities --download-offline-databases --no-resolve --no-call-analysis=all --format json --verbosity error --recursive /tmp/fx > /dev/null
code=$?
set -e
if [ "$code" -ne 0 ] && [ "$code" -ne 1 ]; then exit "$code"; fi
for e in npm Go crates.io PyPI Maven Packagist RubyGems NuGet SwiftURL; do
  test -s "$OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY/osv-scalibr/$e/all.zip" || { echo "css: no $e database" >&2; exit 65; }
done
"#;
/// Prints `{"<ecosystem>": <mtime epoch seconds>, ...}` for every osv-scanner database archive
/// present in the read-only volume (`scanctl doctor`); `{}` before the first download.
const OSV_METADATA: &str = r#"set -u
d=/osv/db/osv-scalibr
printf '{'
sep=''
for e in npm Go crates.io PyPI Maven Packagist RubyGems NuGet SwiftURL; do
  if [ -s "$d/$e/all.zip" ]; then
    t=$(stat -c %Y "$d/$e/all.zip" 2>/dev/null) || continue
    printf '%s"%s":%s' "$sep" "$e" "$t"
    sep=','
  fi
done
printf '}'
"#;
const TEST_NODE_VITEST: &str = "exec ./node_modules/.bin/vitest run \"$CSS_TEST_PATH\"\n";
const TEST_NODE_JEST: &str =
    "exec ./node_modules/.bin/jest --ci --runTestsByPath \"$CSS_TEST_PATH\"\n";
const TEST_NODE_MOCHA: &str = "exec ./node_modules/.bin/mocha \"$CSS_TEST_PATH\"\n";
const TEST_NODE_NODE: &str = "exec node --test \"$CSS_TEST_PATH\"\n";
const TEST_GO: &str = "exec go test -count=1 -run '^TestCSSProof' \"$CSS_PACKAGE_PATH\"\n";

/// Places the isolated test file (§ 7.2 `PUT /files`): every component of the relative
/// directory must be a real directory (never a symlink); an existing entry of that name is
/// removed (never followed) and the file is created exclusively.
pub const WRITE_FILE: &str = r#"set -eu
cd /work/build
if [ "$CSS_DIR" != "." ]; then
  set -f
  IFS=/
  for c in $CSS_DIR; do
    if [ -L "$c" ] || [ ! -d "$c" ]; then echo "css: not a directory" >&2; exit 3; fi
    cd "./$c"
  done
  unset IFS
fi
if [ -L "$CSS_FILE" ] || [ -e "$CSS_FILE" ]; then
  if [ -d "$CSS_FILE" ] && [ ! -L "$CSS_FILE" ]; then echo "css: is a directory" >&2; exit 4; fi
  rm -f -- "$CSS_FILE"
fi
set -C
printf '%s' "$CSS_CONTENT_B64" | base64 -d > "$CSS_FILE"
"#;

fn script(parts: &[&str]) -> Vec<String> {
    vec!["-c".into(), parts.concat()]
}

fn node_env() -> Vec<String> {
    [
        "COREPACK_HOME=/work/cache/corepack",
        "COREPACK_ENABLE_DOWNLOAD_PROMPT=0",
        "COREPACK_ENABLE_STRICT=0",
        "npm_config_cache=/work/cache/npm",
        "npm_config_store_dir=/work/cache/pnpm-store",
        "npm_config_update_notifier=false",
        "npm_config_fund=false",
        "npm_config_audit=false",
        "YARN_CACHE_FOLDER=/work/cache/yarn",
        "YARN_ENABLE_TELEMETRY=0",
        "XDG_CACHE_HOME=/work/cache",
        "TMPDIR=/work/cache/tmp",
        "CI=true",
        "NEXT_TELEMETRY_DISABLED=1",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

fn go_env(test: bool) -> Vec<String> {
    let mut e: Vec<String> = [
        "GOMODCACHE=/work/cache/gomod",
        "GOCACHE=/work/cache/gobuild",
        "GOPATH=/work/cache/gopath",
        "GOTMPDIR=/work/cache/tmp",
        "GOTOOLCHAIN=local",
        "GOTELEMETRY=off",
        "CGO_ENABLED=1",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    if test {
        e.push("GOFLAGS=-mod=mod".into());
        e.push("GOPROXY=off".into());
    } else {
        e.push("GOFLAGS=-mod=readonly".into());
    }
    e
}

fn proxy_env(url: &str) -> Vec<String> {
    vec![
        format!("HTTPS_PROXY={url}"),
        format!("https_proxy={url}"),
        format!("HTTP_PROXY={url}"),
        format!("http_proxy={url}"),
        "NO_PROXY=".into(),
        "no_proxy=".into(),
    ]
}

struct Draft {
    name: &'static str,
    role: ImageRole,
    entrypoint: Vec<String>,
    cmd: Vec<String>,
    env: Vec<String>,
    network: NetworkKind,
    work_rw: bool,
    /// Mounts the scan volume at all (the DB updates do not).
    work: bool,
    trivy: Option<bool>,
    /// Mounts the osv-scanner database volume (`Some(true)`: read-write, the update only).
    osv: Option<bool>,
    extra_rules: bool,
    output: OutputMode,
    cap: u64,
    timeout: Duration,
    memory_prepare: bool,
    home: &'static str,
}

impl Draft {
    fn new(name: &'static str, role: ImageRole) -> Self {
        Self {
            name,
            role,
            entrypoint: vec![SH.into()],
            cmd: vec![],
            env: vec![],
            network: NetworkKind::None,
            work_rw: false,
            work: true,
            trivy: None,
            osv: None,
            extra_rules: false,
            output: OutputMode::Buffered,
            cap: MIB,
            timeout: Duration::from_secs(30 * 60),
            memory_prepare: false,
            home: "/work/home",
        }
    }
}

const MIN: u64 = 60;

fn draft(step: &Step, settings: &Settings, ctx: &StepContext) -> Draft {
    let d = draft_inner(step, settings);
    d.with_nonce(ctx)
}

fn draft_inner(step: &Step, settings: &Settings) -> Draft {
    use NetworkKind as N;
    let install = |name, role| Draft {
        network: N::Scan,
        work_rw: true,
        memory_prepare: true,
        home: "/tmp/home",
        timeout: Duration::from_secs(30 * MIN),
        ..Draft::new(name, role)
    };
    let build = |name, role| Draft {
        network: N::Scan,
        work_rw: true,
        memory_prepare: true,
        timeout: Duration::from_secs(30 * MIN),
        ..Draft::new(name, role)
    };
    match step {
        Step::PrepareNode {
            package_manager,
            ignore_scripts,
            registries,
            ..
        } => {
            let body = match (package_manager, ignore_scripts) {
                (PackageManager::Npm, false) => NPM_INSTALL,
                (PackageManager::Npm, true) => NPM_INSTALL_NO_SCRIPTS,
                (PackageManager::Pnpm, false) => PNPM_INSTALL,
                (PackageManager::Pnpm, true) => PNPM_INSTALL_NO_SCRIPTS,
                (PackageManager::Yarn, false) => YARN_INSTALL,
                (PackageManager::Yarn, true) => YARN_INSTALL_NO_SCRIPTS,
            };
            let mut d = install("prepare_node", ImageRole::Node);
            d.cmd = script(&[INSTALL_PRELUDE, body]);
            d.env = node_env();
            d.env.extend(registry::node_env(registries).env);
            d
        }
        Step::PrepareGo { registries, .. } => {
            let mut d = install("prepare_go", ImageRole::Go);
            d.cmd = script(&[INSTALL_PRELUDE, GO_INSTALL]);
            d.env = go_env(false);
            d.env.extend(registry::go_env(registries).env);
            d
        }
        Step::PrepareCustom {
            command,
            registries,
            ..
        } => {
            let mut d = install("prepare_custom", ImageRole::Node);
            d.cmd = script(&[INSTALL_PRELUDE, CUSTOM]);
            d.env = node_env();
            d.env.extend(registry::node_env(registries).env);
            d.env.extend(registry::go_env(registries).env);
            d.env.push(format!("CSS_COMMAND={command}"));
            d
        }
        Step::BuildNode {
            package_manager, ..
        } => {
            let run = match package_manager {
                PackageManager::Npm => "  npm run build\n",
                PackageManager::Pnpm => "  corepack pnpm run build\n",
                PackageManager::Yarn => "  corepack yarn run build\n",
            };
            let mut d = build("build_node", ImageRole::Node);
            d.cmd = script(&[BUILD_PRELUDE, HAS_BUILD_SCRIPT, run, NO_BUILD_SCRIPT]);
            d.env = node_env();
            d
        }
        Step::BuildGo { .. } => {
            let mut d = build("build_go", ImageRole::Go);
            d.cmd = script(&[BUILD_PRELUDE, GO_BUILD]);
            d.env = go_env(false);
            d
        }
        Step::BuildCustom { command, .. } => {
            let mut d = build("build_custom", ImageRole::Node);
            d.cmd = script(&[BUILD_PRELUDE, CUSTOM]);
            d.env = node_env();
            d.env.push(format!("CSS_COMMAND={command}"));
            d
        }
        Step::Index => Draft {
            entrypoint: vec!["/css-indexer".into()],
            cmd: vec!["/work/src".into()],
            output: OutputMode::Streamed,
            cap: 256 * MIB,
            timeout: Duration::from_secs(20 * MIN),
            ..Draft::new("index", ImageRole::Indexer)
        },
        Step::Semgrep => {
            let mut cmd: Vec<String> = [
                "scan",
                "--metrics",
                "off",
                "--disable-version-check",
                "--json",
                "--quiet",
                "--config",
                "/work/rules/semgrep",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
            if settings.semgrep_extra_rules_volume.is_some() {
                cmd.extend(["--config".to_string(), EXTRA_RULES_DIR.to_string()]);
            }
            cmd.push("/work/src".into());
            Draft {
                entrypoint: vec!["semgrep".into()],
                cmd,
                env: vec![
                    "SEMGREP_SEND_METRICS=off".into(),
                    "SEMGREP_ENABLE_VERSION_CHECK=0".into(),
                    "XDG_CONFIG_HOME=/tmp".into(),
                ],
                extra_rules: settings.semgrep_extra_rules_volume.is_some(),
                output: OutputMode::Streamed,
                cap: 64 * MIB,
                home: "/tmp",
                ..Draft::new("semgrep", ImageRole::Semgrep)
            }
        }
        Step::Gitleaks => Draft {
            entrypoint: vec!["gitleaks".into()],
            cmd: [
                "dir",
                "/work/src",
                "--redact",
                "--no-banner",
                "--exit-code",
                "0",
                "--log-level",
                "warn",
                "--report-format",
                "json",
                "--report-path",
                "-",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            output: OutputMode::Streamed,
            cap: 64 * MIB,
            home: "/tmp",
            ..Draft::new("gitleaks", ImageRole::Gitleaks)
        },
        Step::Trivy => Draft {
            entrypoint: vec!["trivy".into()],
            cmd: [
                "fs",
                "--format",
                "json",
                "--quiet",
                "--skip-version-check",
                "--disable-telemetry",
                "--skip-db-update",
                "--skip-java-db-update",
                "--offline-scan",
                "--cache-dir",
                TRIVY_DIR,
                "--cache-backend",
                "memory",
                "--scanners",
                "vuln,misconfig",
                "/work/src",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            trivy: Some(false),
            output: OutputMode::Streamed,
            cap: 64 * MIB,
            home: "/tmp",
            ..Draft::new("trivy", ImageRole::Trivy)
        },
        Step::Gosec => Draft {
            cmd: script(&[GOSEC]),
            env: [
                // Modules downloaded by `prepare_go` (full scans; read-only), nothing fetched.
                "GOMODCACHE=/work/cache/gomod",
                "GOCACHE=/tmp/gocache",
                "GOPATH=/tmp/gopath",
                "GOFLAGS=-mod=mod",
                "GOPROXY=off",
                "GOTOOLCHAIN=local",
                "GOTELEMETRY=off",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            output: OutputMode::Streamed,
            cap: 64 * MIB,
            home: "/tmp",
            ..Draft::new("gosec", ImageRole::Gosec)
        },
        Step::OsvScanner => Draft {
            entrypoint: vec!["/osv-scanner".into()],
            cmd: [
                "scan",
                "source",
                "--offline",
                "--no-call-analysis=all",
                "--allow-no-lockfiles",
                "--format",
                "json",
                "--verbosity",
                "error",
                "--recursive",
                "/work/src",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            env: vec![format!("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY={OSV_DIR}/db")],
            osv: Some(false),
            output: OutputMode::Streamed,
            cap: 64 * MIB,
            home: "/tmp",
            ..Draft::new("osv_scanner", ImageRole::OsvScanner)
        },
        Step::TestRunNode {
            relative_dir,
            file_name,
            framework,
        } => {
            let body = match framework {
                TestFramework::Vitest => TEST_NODE_VITEST,
                TestFramework::Jest => TEST_NODE_JEST,
                TestFramework::Mocha => TEST_NODE_MOCHA,
                // `validate::step` refuses go_test for a Node run.
                TestFramework::NodeTest | TestFramework::GoTest => TEST_NODE_NODE,
            };
            let path = if relative_dir == "." {
                format!("./{file_name}")
            } else {
                format!("./{relative_dir}/{file_name}")
            };
            let mut d = Draft {
                work_rw: true,
                timeout: Duration::from_secs(120),
                ..Draft::new("test_run_node", ImageRole::Node)
            };
            d.cmd = script(&[BUILD_PRELUDE, body]);
            d.env = node_env();
            d.env.push(format!("CSS_TEST_PATH={path}"));
            d
        }
        Step::TestRunGo { package_dir } => {
            let mut d = Draft {
                work_rw: true,
                timeout: Duration::from_secs(120),
                ..Draft::new("test_run_go", ImageRole::Go)
            };
            d.cmd = script(&[BUILD_PRELUDE, TEST_GO]);
            d.env = go_env(true);
            d.env.push(format!("CSS_PACKAGE_PATH=./{package_dir}"));
            d
        }
        Step::TrivyDbUpdate => Draft {
            entrypoint: vec!["trivy".into()],
            cmd: [
                "image",
                "--download-db-only",
                "--no-progress",
                "--quiet",
                "--skip-version-check",
                "--disable-telemetry",
                "--cache-dir",
                TRIVY_DIR,
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            network: N::Trivy,
            work: false,
            trivy: Some(true),
            home: "/tmp",
            ..Draft::new("trivy_db_update", ImageRole::Trivy)
        },
        Step::OsvDbUpdate => Draft {
            cmd: script(&[OSV_DB_UPDATE]),
            env: vec![format!("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY={OSV_DIR}/db")],
            network: N::Trivy,
            work: false,
            osv: Some(true),
            home: "/tmp",
            ..Draft::new("osv_db_update", ImageRole::OsvScanner)
        },
    }
}

impl Draft {
    fn with_nonce(mut self, ctx: &StepContext) -> Self {
        if matches!(self.name, "test_run_node" | "test_run_go")
            && let Some(n) = &ctx.proof_nonce
        {
            self.env.push(format!("CSS_PROOF_NONCE={n}"));
        }
        self
    }
}

fn labels(settings: &Settings, ctx: &StepContext, step: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("css.scan".to_string(), ctx.scan_id.to_string()),
        ("css.step".to_string(), step.to_string()),
        ("css.step_id".to_string(), ctx.step_id.clone()),
        ("css.deployment".to_string(), settings.deployment.clone()),
    ])
}

fn volume_mount(source: &str, target: &str, read_only: bool) -> Mount {
    Mount {
        kind: "volume".into(),
        source: source.into(),
        target: target.into(),
        read_only,
        volume_options: VolumeOptions { no_copy: true },
    }
}

fn log_config(cap: u64) -> LogConfig {
    // json-file stores each line escaped with a timestamp: leave room for the overhead so a
    // step's capped stdout is still complete in the log while the worker streams it.
    let max = cap.saturating_mul(3) + 16 * MIB;
    LogConfig {
        kind: "json-file".into(),
        config: BTreeMap::from([
            ("max-size".to_string(), format!("{}k", max / 1024)),
            ("max-file".to_string(), "1".to_string()),
        ]),
    }
}

fn base_spec(
    settings: &Settings,
    image: &str,
    memory: i64,
    network_mode: String,
    mounts: Vec<Mount>,
    labels: BTreeMap<String, String>,
    cap: u64,
) -> ContainerSpec {
    ContainerSpec {
        image: image.into(),
        user: SANDBOX_USER.into(),
        entrypoint: vec![],
        cmd: vec![],
        env: vec![],
        working_dir: WORK.into(),
        labels,
        tty: false,
        open_stdin: false,
        attach_stdin: false,
        attach_stdout: false,
        attach_stderr: false,
        network_disabled: network_mode == "none",
        host_config: HostConfig {
            privileged: false,
            readonly_rootfs: true,
            cap_drop: vec!["ALL".into()],
            security_opt: vec!["no-new-privileges:true".into()],
            pids_limit: settings.limits.pids,
            memory,
            memory_swap: memory,
            nano_cpus: settings.limits.nano_cpus,
            tmpfs: BTreeMap::from([(
                "/tmp".to_string(),
                format!(
                    "rw,nosuid,nodev,exec,size={}k,mode=1777",
                    settings.limits.tmpfs_bytes / 1024
                ),
            )]),
            mounts,
            network_mode,
            ipc_mode: "private".into(),
            publish_all_ports: false,
            runtime: settings.runtime.clone(),
            log_config: log_config(cap),
            restart_policy: RestartPolicy { name: "no".into() },
            auto_remove: false,
        },
    }
}

/// Builds the plan of a validated step.
pub fn plan(
    step: &Step,
    settings: &Settings,
    ctx: &StepContext,
) -> Result<StepPlan, TemplateError> {
    let d = draft(step, settings, ctx);
    let image = settings
        .images
        .create_ref(d.role)
        .ok_or(TemplateError::ImageUnavailable(d.role.as_str()))?;
    let network_mode = match d.network {
        NetworkKind::None => "none".to_string(),
        NetworkKind::Scan => network_name(ctx.scan_id),
        NetworkKind::Trivy => settings.trivy_network.clone(),
    };
    let mut mounts = Vec::new();
    if d.work {
        mounts.push(volume_mount(&volume_name(ctx.scan_id), WORK, !d.work_rw));
    }
    if let Some(rw) = d.trivy {
        mounts.push(volume_mount(&settings.trivy_db_volume, TRIVY_DIR, !rw));
    }
    if let Some(rw) = d.osv {
        mounts.push(volume_mount(&settings.osv_db_volume, OSV_DIR, !rw));
    }
    if d.extra_rules
        && let Some(v) = &settings.semgrep_extra_rules_volume
    {
        mounts.push(volume_mount(v, EXTRA_RULES_DIR, true));
    }
    let memory = if d.memory_prepare {
        settings.limits.memory_prepare
    } else {
        settings.limits.memory
    };
    let mut spec = base_spec(
        settings,
        image,
        memory,
        network_mode,
        mounts,
        labels(settings, ctx, d.name),
        d.cap,
    );
    spec.entrypoint = d.entrypoint;
    spec.cmd = d.cmd;
    spec.env = vec![format!("HOME={}", d.home)];
    spec.env.extend(d.env);
    if d.network != NetworkKind::None {
        let url = ctx
            .proxy_url
            .as_deref()
            .ok_or(TemplateError::MissingProxy)?;
        spec.env.extend(proxy_env(url));
    }
    if !d.work {
        spec.working_dir = "/tmp".into();
    }
    check_invariants(&spec, settings, ctx.scan_id)?;
    Ok(StepPlan {
        name: d.name,
        spec,
        network: d.network,
        output: d.output,
        output_cap: d.cap,
        timeout: d.timeout,
        writes_volume: d.work && d.work_rw,
    })
}

/// The broker's own helper containers (Node image, network `none`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Helper {
    /// Never started: the target of the Docker archive upload of the source (§ 7.2 `PUT
    /// /source`), mounting the scan volume read-write.
    Loader,
    /// Never started: the archive target that initialises the trivy DB volume.
    TrivyLoader,
    /// Never started: the archive target that initialises the osv-scanner DB volume.
    OsvLoader,
    /// `du -sb /work` before a step (§ 7.7).
    VolumeSize,
    /// Places the isolated test file.
    WriteFile {
        relative_dir: String,
        file_name: String,
        content_b64: String,
    },
    /// Reads `/trivy/db/metadata.json` (`scanctl doctor`).
    TrivyMetadata,
    /// Lists the osv-scanner database archives and their modification times (`scanctl doctor`).
    OsvMetadata,
}

/// Builds a helper container (same hardening; checked like every step).
pub fn helper(
    h: &Helper,
    settings: &Settings,
    ctx: &StepContext,
) -> Result<ContainerSpec, TemplateError> {
    let image = settings
        .images
        .create_ref(ImageRole::Node)
        .ok_or(TemplateError::ImageUnavailable("node"))?;
    let (name, mounts, entrypoint, cmd, env) = match h {
        Helper::Loader => (
            "loader",
            vec![volume_mount(&volume_name(ctx.scan_id), WORK, false)],
            vec!["/bin/false".to_string()],
            vec![],
            vec![],
        ),
        Helper::TrivyLoader => (
            "trivy_loader",
            vec![volume_mount(&settings.trivy_db_volume, TRIVY_DIR, false)],
            vec!["/bin/false".to_string()],
            vec![],
            vec![],
        ),
        Helper::OsvLoader => (
            "osv_loader",
            vec![volume_mount(&settings.osv_db_volume, OSV_DIR, false)],
            vec!["/bin/false".to_string()],
            vec![],
            vec![],
        ),
        Helper::VolumeSize => (
            "volume_size",
            vec![volume_mount(&volume_name(ctx.scan_id), WORK, true)],
            vec!["du".to_string()],
            vec!["-sb".to_string(), WORK.to_string()],
            vec![],
        ),
        Helper::WriteFile {
            relative_dir,
            file_name,
            content_b64,
        } => (
            "write_file",
            vec![volume_mount(&volume_name(ctx.scan_id), WORK, false)],
            vec![SH.to_string()],
            vec!["-c".to_string(), WRITE_FILE.to_string()],
            vec![
                format!("CSS_DIR={relative_dir}"),
                format!("CSS_FILE={file_name}"),
                format!("CSS_CONTENT_B64={content_b64}"),
            ],
        ),
        Helper::TrivyMetadata => (
            "trivy_metadata",
            vec![volume_mount(&settings.trivy_db_volume, TRIVY_DIR, true)],
            vec!["cat".to_string()],
            vec![format!("{TRIVY_DIR}/db/metadata.json")],
            vec![],
        ),
        Helper::OsvMetadata => (
            "osv_metadata",
            vec![volume_mount(&settings.osv_db_volume, OSV_DIR, true)],
            vec![SH.to_string()],
            vec!["-c".to_string(), OSV_METADATA.to_string()],
            vec![],
        ),
    };
    let mut spec = base_spec(
        settings,
        image,
        settings.limits.memory.min(512 * MIB as i64),
        "none".into(),
        mounts,
        labels(settings, ctx, name),
        MIB,
    );
    spec.entrypoint = entrypoint;
    spec.cmd = cmd;
    spec.env = vec!["HOME=/tmp".to_string()];
    spec.env.extend(env);
    check_invariants(&spec, settings, ctx.scan_id)?;
    Ok(spec)
}

/// The invariants of § 7.2, checked for every create request before it is sent.
pub fn check_invariants(
    spec: &ContainerSpec,
    settings: &Settings,
    scan_id: Uuid,
) -> Result<(), TemplateError> {
    let fail = |m: &str| Err(TemplateError::Invariant(m.to_string()));
    let h = &spec.host_config;
    if spec.user != SANDBOX_USER {
        return fail("user must be 10001:10001");
    }
    if !settings
        .images
        .allowed_refs()
        .contains(&spec.image.as_str())
    {
        return fail("image not in the allow-list");
    }
    if h.privileged {
        return fail("privileged");
    }
    if !h.readonly_rootfs {
        return fail("root file system must be read-only");
    }
    if h.cap_drop != ["ALL"] {
        return fail("all capabilities must be dropped");
    }
    if h.security_opt != ["no-new-privileges:true"] {
        return fail("security options must be exactly no-new-privileges");
    }
    if h.pids_limit <= 0 || h.memory <= 0 || h.nano_cpus <= 0 {
        return fail("limits must be set");
    }
    if h.memory_swap != h.memory {
        return fail("swap must equal memory");
    }
    if h.tmpfs.len() != 1 || !h.tmpfs.get("/tmp").is_some_and(|o| o.contains("size=")) {
        return fail("only a size-limited /tmp tmpfs");
    }
    if h.ipc_mode != "private"
        || h.publish_all_ports
        || h.auto_remove
        || h.restart_policy.name != "no"
    {
        return fail("namespace, port or restart settings");
    }
    if h.runtime != settings.runtime {
        return fail("runtime differs from the broker configuration");
    }
    let scan_volume = volume_name(scan_id);
    for m in &h.mounts {
        let allowed = m.kind == "volume"
            && ((m.source == scan_volume && m.target == WORK)
                || (m.source == settings.trivy_db_volume && m.target == TRIVY_DIR)
                || (m.source == settings.osv_db_volume && m.target == OSV_DIR)
                || (Some(&m.source) == settings.semgrep_extra_rules_volume.as_ref()
                    && m.target == EXTRA_RULES_DIR
                    && m.read_only));
        if !allowed || m.source.starts_with('/') || m.source.contains("..") {
            return fail("only the scan, DB and extra rules volumes may be mounted");
        }
    }
    let nets = [
        "none".to_string(),
        network_name(scan_id),
        settings.trivy_network.clone(),
    ];
    if !nets.contains(&h.network_mode) {
        return fail("network must be none, the scan network or the trivy network");
    }
    if (h.network_mode == "none") != spec.network_disabled {
        return fail("network_disabled must match network none");
    }
    if h.network_mode == settings.trivy_network && h.mounts.iter().any(|m| m.target == WORK) {
        return fail("the trivy network never sees a scan volume");
    }
    if spec.tty || spec.open_stdin || spec.attach_stdin {
        return fail("no stdin or tty");
    }
    if spec.labels.get("css.scan") != Some(&scan_id.to_string()) {
        return fail("css.scan label");
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::type_complexity)]
mod tests {
    use super::*;
    use crate::client::{RegistryAuth, SecretToken};
    use crate::images::test_images;
    use app_core::domain::RegistryKind;

    pub(crate) fn settings() -> Settings {
        Settings {
            images: test_images(),
            limits: Limits::default(),
            runtime: None,
            deployment: "test".into(),
            trivy_db_volume: "css_trivy_db".into(),
            trivy_network: "css_trivy_egress".into(),
            osv_db_volume: "css_osv_db".into(),
            semgrep_extra_rules_volume: Some("css_semgrep_extra".into()),
        }
    }

    fn ctx() -> StepContext {
        StepContext {
            scan_id: Uuid::from_u128(0x1234),
            step_id: "0123456789abcdef".into(),
            proxy_url: Some("http://reg:secret@css-egress:3128".into()),
            proof_nonce: Some("f".repeat(32)),
        }
    }

    const EVIL: &str = "x; rm -rf / #\" --privileged $(id) `id` ' \n --volume=/:/host";

    fn evil_registry() -> RegistryAuth {
        RegistryAuth {
            kind: RegistryKind::Npm,
            url: "https://npm.pkg.example.com/acme".into(),
            scope: Some("@acme".into()),
            token: Some(SecretToken("npm_TOKEN_value".into())),
        }
    }

    /// Every template, with hostile values in each free-text field.
    pub(crate) fn every_step() -> Vec<Step> {
        let hosts = vec![
            "registry.npmjs.org".to_string(),
            "*.example.com".to_string(),
        ];
        let mut steps = vec![];
        for pm in [
            PackageManager::Npm,
            PackageManager::Pnpm,
            PackageManager::Yarn,
        ] {
            for ignore_scripts in [false, true] {
                steps.push(Step::PrepareNode {
                    package_manager: pm,
                    ignore_scripts,
                    egress_hosts: hosts.clone(),
                    registries: vec![evil_registry()],
                });
            }
            steps.push(Step::BuildNode {
                package_manager: pm,
                egress_hosts: hosts.clone(),
            });
        }
        steps.extend([
            Step::PrepareGo {
                egress_hosts: hosts.clone(),
                registries: vec![RegistryAuth {
                    kind: RegistryKind::GoProxy,
                    url: "https://go.acme.example".into(),
                    scope: Some("git.acme.example/*".into()),
                    token: Some(SecretToken("go_TOKEN_value".into())),
                }],
            },
            Step::PrepareCustom {
                command: EVIL.into(),
                egress_hosts: hosts.clone(),
                registries: vec![evil_registry()],
            },
            Step::BuildGo {
                egress_hosts: hosts.clone(),
            },
            Step::BuildCustom {
                command: EVIL.into(),
                egress_hosts: hosts,
            },
            Step::Index,
            Step::Semgrep,
            Step::Gitleaks,
            Step::Trivy,
            Step::Gosec,
            Step::OsvScanner,
            Step::TrivyDbUpdate,
            Step::OsvDbUpdate,
        ]);
        for framework in [
            TestFramework::Vitest,
            TestFramework::Jest,
            TestFramework::Mocha,
            TestFramework::NodeTest,
        ] {
            steps.push(Step::TestRunNode {
                relative_dir: "src/a b/$(id)".into(),
                file_name: "css_proof_0a1b2c3d.test.ts".into(),
                framework,
            });
        }
        steps.push(Step::TestRunGo {
            package_dir: "pkg/`id`".into(),
        });
        steps
    }

    /// Keys a create request may contain at all: anything else (Privileged true, CapAdd,
    /// Binds, Devices, PortBindings, PidMode, NetworkMode host, ...) cannot even be expressed.
    const CONTAINER_KEYS: [&str; 14] = [
        "Image",
        "User",
        "Entrypoint",
        "Cmd",
        "Env",
        "WorkingDir",
        "Labels",
        "Tty",
        "OpenStdin",
        "AttachStdin",
        "AttachStdout",
        "AttachStderr",
        "NetworkDisabled",
        "HostConfig",
    ];
    const HOST_KEYS: [&str; 18] = [
        "Privileged",
        "ReadonlyRootfs",
        "CapDrop",
        "SecurityOpt",
        "PidsLimit",
        "Memory",
        "MemorySwap",
        "NanoCpus",
        "Tmpfs",
        "Mounts",
        "NetworkMode",
        "IpcMode",
        "PublishAllPorts",
        "Runtime",
        "LogConfig",
        "RestartPolicy",
        "AutoRemove",
        "Init",
    ];

    fn assert_wire_shape(spec: &ContainerSpec) {
        let v = serde_json::to_value(spec).unwrap();
        for k in v.as_object().unwrap().keys() {
            assert!(CONTAINER_KEYS.contains(&k.as_str()), "unexpected key {k}");
        }
        let hc = v["HostConfig"].as_object().unwrap();
        for k in hc.keys() {
            assert!(HOST_KEYS.contains(&k.as_str()), "unexpected host key {k}");
        }
        assert_eq!(hc["Privileged"], false);
        assert_eq!(hc["ReadonlyRootfs"], true);
        assert_eq!(hc["CapDrop"], serde_json::json!(["ALL"]));
        assert_eq!(
            hc["SecurityOpt"],
            serde_json::json!(["no-new-privileges:true"])
        );
        assert_eq!(v["User"], "10001:10001");
        for m in hc["Mounts"].as_array().unwrap() {
            assert_eq!(m["Type"], "volume", "named volumes only, never a host path");
            assert!(!m["Source"].as_str().unwrap().starts_with('/'));
        }
    }

    #[test]
    fn every_template_satisfies_the_invariants() {
        let s = settings();
        let c = ctx();
        for step in every_step() {
            crate::validate::step(&step).ok(); // hostile values are tested for injection below
            let p = plan(&step, &s, &c).unwrap_or_else(|e| panic!("{step:?}: {e}"));
            check_invariants(&p.spec, &s, c.scan_id).unwrap();
            assert_wire_shape(&p.spec);
            let hc = &p.spec.host_config;
            assert!(hc.pids_limit == 1024 && hc.nano_cpus == 2_000_000_000);
            assert_eq!(hc.memory, hc.memory_swap);
            // Network per step: install/build on the scan's own network, the DB update on the
            // trivy network, everything else none.
            let expect_net = match p.name {
                n if n.starts_with("prepare_") || n.starts_with("build_") => {
                    network_name(c.scan_id)
                }
                "trivy_db_update" | "osv_db_update" => "css_trivy_egress".into(),
                _ => "none".into(),
            };
            assert_eq!(hc.network_mode, expect_net, "{}", p.name);
            if expect_net == "none" {
                assert!(p.spec.network_disabled);
                assert!(
                    !p.spec
                        .env
                        .iter()
                        .any(|e| e.to_ascii_uppercase().starts_with("HTTPS_PROXY=")
                            || e.to_ascii_uppercase().starts_with("HTTP_PROXY=")),
                    "{}",
                    p.name
                );
            } else {
                assert!(
                    p.spec
                        .env
                        .contains(&"HTTPS_PROXY=http://reg:secret@css-egress:3128".to_string())
                );
            }
            // The scan volume is writable only for install, build and test runs.
            let work = hc.mounts.iter().find(|m| m.target == WORK);
            let rw = p.name.starts_with("prepare_")
                || p.name.starts_with("build_")
                || p.name.starts_with("test_run_");
            match work {
                Some(m) => assert_eq!(m.read_only, !rw, "{}", p.name),
                None => assert!(
                    matches!(p.name, "trivy_db_update" | "osv_db_update"),
                    "{}",
                    p.name
                ),
            }
            // The osv-scanner database is writable only for its update, read-only for scans.
            let osv = hc.mounts.iter().find(|m| m.target == OSV_DIR);
            match p.name {
                "osv_db_update" => assert!(!osv.unwrap().read_only),
                "osv_scanner" => assert!(osv.unwrap().read_only),
                n => assert!(osv.is_none(), "{n}"),
            }
            assert_eq!(p.writes_volume, rw);
            // Memory: 4 GiB for install/build, 2 GiB otherwise.
            let mem = if p.name.starts_with("prepare_") || p.name.starts_with("build_") {
                4
            } else {
                2
            };
            assert_eq!(hc.memory, mem * 1024 * 1024 * 1024, "{}", p.name);
        }
    }

    #[test]
    fn request_values_never_reach_the_command_line() {
        let s = settings();
        let c = ctx();
        for step in every_step() {
            let p = plan(&step, &s, &c).unwrap();
            let argv = [p.spec.entrypoint.clone(), p.spec.cmd.clone()]
                .concat()
                .join("\u{1}");
            for needle in [
                EVIL,
                "$(id)",
                "`id`",
                "npm_TOKEN_value",
                "go_TOKEN_value",
                "npm.pkg.example.com",
                "registry.npmjs.org",
            ] {
                assert!(!argv.contains(needle), "{}: {needle} in argv", p.name);
            }
            // The fixed scripts quote every CSS_* variable they use.
            for part in &p.spec.cmd {
                for var in [
                    "CSS_COMMAND",
                    "CSS_TEST_PATH",
                    "CSS_PACKAGE_PATH",
                    "CSS_NPMRC",
                    "CSS_YARNRC",
                ] {
                    for (i, _) in part.match_indices(&format!("${var}")) {
                        assert_eq!(&part[i - 1..i], "\"", "{}: ${var} unquoted", p.name);
                    }
                }
            }
            // Hostile values sit in single environment entries, whole.
            if let Step::PrepareCustom { .. } | Step::BuildCustom { .. } = step {
                assert!(p.spec.env.contains(&format!("CSS_COMMAND={EVIL}")));
            }
        }
    }

    /// gosec must print its JSON report even when it finds nothing: `-quiet` ("only show output
    /// when issues are found") made a clean run print nothing, recorded as a failed analyser.
    #[test]
    fn gosec_always_prints_its_report() {
        let p = plan(&Step::Gosec, &settings(), &ctx()).unwrap();
        let cmd = p.spec.cmd.join(" ");
        assert!(
            cmd.contains("-fmt=json") && cmd.contains("-no-fail"),
            "{cmd}"
        );
        assert!(!cmd.contains("-quiet"), "{cmd}");
    }

    #[test]
    fn only_install_steps_receive_registry_tokens_and_hosts() {
        let s = settings();
        let c = ctx();
        for step in every_step() {
            let p = plan(&step, &s, &c).unwrap();
            let has_token = p
                .spec
                .env
                .iter()
                .any(|e| e.starts_with("CSS_REGISTRY_TOKEN_"));
            assert_eq!(has_token, p.name.starts_with("prepare_"), "{}", p.name);
            let hosts = egress_hosts(&step);
            match p.name {
                "prepare_node" | "prepare_custom" => {
                    assert!(hosts.unwrap().contains(&"npm.pkg.example.com".to_string()));
                    let npmrc = p
                        .spec
                        .env
                        .iter()
                        .find(|e| e.starts_with("CSS_NPMRC="))
                        .unwrap();
                    assert!(!npmrc.contains("npm_TOKEN_value"));
                }
                "prepare_go" => assert!(hosts.unwrap().contains(&"go.acme.example".to_string())),
                n if n.starts_with("build_") => {
                    let h = hosts.unwrap();
                    assert!(!h.iter().any(|x| x.contains("acme")), "{n}: {h:?}");
                }
                "trivy_db_update" => assert_eq!(hosts.unwrap().len(), TRIVY_DB_HOSTS.len()),
                "osv_db_update" => assert_eq!(
                    hosts.unwrap(),
                    vec!["osv-vulnerabilities.storage.googleapis.com".to_string()]
                ),
                _ => assert_eq!(hosts, None),
            }
            // Package-manager configuration is written to the tmpfs only.
            if p.name.starts_with("prepare_") {
                assert!(p.spec.env.contains(&"HOME=/tmp/home".to_string()));
                assert!(p.spec.cmd[1].contains("/tmp/home/.npmrc"));
                assert!(!p.spec.cmd[1].contains("/work/home/.npmrc"));
            }
        }
    }

    /// A custom install step with an npm and a Go registry: each token keeps its own variable,
    /// so the npm configuration never expands to the Go token (sent to the npm host) and the Go
    /// netrc never carries the npm token. Environment names are unique in every template.
    #[test]
    fn mixed_registries_never_share_a_token_variable() {
        let step = Step::PrepareCustom {
            command: "make deps".into(),
            egress_hosts: vec![],
            registries: vec![
                evil_registry(),
                RegistryAuth {
                    kind: RegistryKind::GoProxy,
                    url: "https://go.acme.example".into(),
                    scope: Some("git.acme.example/*".into()),
                    token: Some(SecretToken("go_TOKEN_value".into())),
                },
            ],
        };
        let p = plan(&step, &settings(), &ctx()).unwrap();
        let value_of = |name: &str| {
            p.spec
                .env
                .iter()
                .filter_map(|e| e.split_once('='))
                .filter(|(k, _)| *k == name)
                .map(|(_, v)| v.to_string())
                .collect::<Vec<_>>()
        };
        let npmrc = value_of("CSS_NPMRC").concat();
        let var = npmrc
            .split("${")
            .nth(1)
            .and_then(|r| r.split('}').next())
            .unwrap();
        assert_eq!(value_of(var), ["npm_TOKEN_value"], "{npmrc}");
        for step in every_step().into_iter().chain([step]) {
            let p = plan(&step, &settings(), &ctx()).unwrap();
            let mut names: Vec<&str> = p
                .spec
                .env
                .iter()
                .map(|e| e.split_once('=').unwrap().0)
                .collect();
            let n = names.len();
            names.sort();
            names.dedup();
            assert_eq!(names.len(), n, "{}: duplicate env names", p.name);
        }
    }

    #[test]
    fn the_proof_nonce_reaches_test_runs_only() {
        let s = settings();
        let c = ctx();
        for step in every_step() {
            let p = plan(&step, &s, &c).unwrap();
            let has = p.spec.env.iter().any(|e| e.starts_with("CSS_PROOF_NONCE="));
            assert_eq!(has, p.name.starts_with("test_run_"), "{}", p.name);
        }
    }

    #[test]
    fn output_caps_and_timeouts() {
        let s = settings();
        let c = ctx();
        for step in every_step() {
            let p = plan(&step, &s, &c).unwrap();
            let (cap, mode) = match p.name {
                "index" => (256 * MIB, OutputMode::Streamed),
                "semgrep" | "gitleaks" | "trivy" | "gosec" | "osv_scanner" => {
                    (64 * MIB, OutputMode::Streamed)
                }
                _ => (MIB, OutputMode::Buffered),
            };
            assert_eq!((p.output_cap, p.output), (cap, mode), "{}", p.name);
            if p.name.starts_with("test_run_") {
                assert_eq!(p.timeout, Duration::from_secs(120));
            }
        }
    }

    #[test]
    fn steps_with_network_need_a_registration() {
        let s = settings();
        let mut c = ctx();
        c.proxy_url = None;
        assert_eq!(
            plan(
                &Step::BuildGo {
                    egress_hosts: vec![]
                },
                &s,
                &c
            ),
            Err(TemplateError::MissingProxy)
        );
        assert!(plan(&Step::Index, &s, &c).is_ok());
    }

    #[test]
    fn helpers_satisfy_the_invariants() {
        let s = settings();
        let c = ctx();
        for h in [
            Helper::Loader,
            Helper::TrivyLoader,
            Helper::OsvLoader,
            Helper::VolumeSize,
            Helper::WriteFile {
                relative_dir: "src".into(),
                file_name: "css_proof_0a1b2c3d.test.ts".into(),
                content_b64: "YQ==".into(),
            },
            Helper::TrivyMetadata,
            Helper::OsvMetadata,
        ] {
            let spec = helper(&h, &s, &c).unwrap();
            assert_wire_shape(&spec);
            assert_eq!(spec.host_config.network_mode, "none");
            if let Helper::WriteFile { .. } = h {
                assert!(spec.cmd[1].contains("\"$CSS_FILE\""));
                assert!(!spec.cmd.concat().contains("css_proof_"));
            }
        }
    }

    #[test]
    fn invariant_check_rejects_every_weakening() {
        let s = settings();
        let c = ctx();
        let good = plan(&Step::Index, &s, &c).unwrap().spec;
        let mutations: Vec<(&str, Box<dyn Fn(&mut ContainerSpec)>)> = vec![
            ("root", Box::new(|x| x.user = "0:0".into())),
            ("no user", Box::new(|x| x.user = String::new())),
            ("privileged", Box::new(|x| x.host_config.privileged = true)),
            (
                "rw root",
                Box::new(|x| x.host_config.readonly_rootfs = false),
            ),
            ("caps", Box::new(|x| x.host_config.cap_drop = vec![])),
            (
                "seccomp",
                Box::new(|x| x.host_config.security_opt.push("seccomp=unconfined".into())),
            ),
            ("nnp", Box::new(|x| x.host_config.security_opt.clear())),
            ("pids", Box::new(|x| x.host_config.pids_limit = 0)),
            ("memory", Box::new(|x| x.host_config.memory = 0)),
            ("swap", Box::new(|x| x.host_config.memory_swap = -1)),
            ("cpu", Box::new(|x| x.host_config.nano_cpus = 0)),
            (
                "tmpfs",
                Box::new(|x| {
                    x.host_config.tmpfs.insert("/run".into(), "size=1k".into());
                }),
            ),
            (
                "host net",
                Box::new(|x| {
                    x.host_config.network_mode = "host".into();
                    x.network_disabled = false;
                }),
            ),
            (
                "other scan net",
                Box::new(|x| {
                    x.host_config.network_mode = network_name(Uuid::from_u128(9));
                    x.network_disabled = false;
                }),
            ),
            (
                "container net",
                Box::new(|x| {
                    x.host_config.network_mode = "container:abc".into();
                    x.network_disabled = false;
                }),
            ),
            (
                "ipc host",
                Box::new(|x| x.host_config.ipc_mode = "host".into()),
            ),
            (
                "ports",
                Box::new(|x| x.host_config.publish_all_ports = true),
            ),
            (
                "bind",
                Box::new(|x| {
                    x.host_config.mounts.push(Mount {
                        kind: "bind".into(),
                        source: "/".into(),
                        target: "/host".into(),
                        read_only: true,
                        volume_options: VolumeOptions { no_copy: true },
                    })
                }),
            ),
            (
                "foreign volume",
                Box::new(|x| x.host_config.mounts[0].source = volume_name(Uuid::from_u128(9))),
            ),
            (
                "rules rw",
                Box::new(|x| {
                    x.host_config.mounts.push(volume_mount(
                        "css_semgrep_extra",
                        EXTRA_RULES_DIR,
                        false,
                    ))
                }),
            ),
            ("image", Box::new(|x| x.image = "alpine:latest".into())),
            (
                "runtime",
                Box::new(|x| x.host_config.runtime = Some("runc-debug".into())),
            ),
            ("stdin", Box::new(|x| x.open_stdin = true)),
            ("tty", Box::new(|x| x.tty = true)),
            (
                "label",
                Box::new(|x| {
                    x.labels.remove("css.scan");
                }),
            ),
            (
                "restart",
                Box::new(|x| x.host_config.restart_policy.name = "always".into()),
            ),
        ];
        for (name, m) in mutations {
            let mut spec = good.clone();
            m(&mut spec);
            assert!(
                check_invariants(&spec, &s, c.scan_id).is_err(),
                "{name} accepted"
            );
        }
        // The trivy network never carries a scan volume.
        let mut t = plan(&Step::TrivyDbUpdate, &s, &c).unwrap().spec;
        t.host_config
            .mounts
            .push(volume_mount(&volume_name(c.scan_id), WORK, true));
        assert!(check_invariants(&t, &s, c.scan_id).is_err());
        let mut o = plan(&Step::OsvDbUpdate, &s, &c).unwrap().spec;
        o.host_config
            .mounts
            .push(volume_mount(&volume_name(c.scan_id), WORK, true));
        assert!(check_invariants(&o, &s, c.scan_id).is_err());
        // A foreign volume at the osv mount point is refused.
        let mut f = plan(&Step::OsvScanner, &s, &c).unwrap().spec;
        f.host_config.mounts[1].source = "css_other".into();
        assert!(check_invariants(&f, &s, c.scan_id).is_err());
    }

    #[test]
    fn gvisor_runtime_is_applied_to_every_container() {
        let mut s = settings();
        s.runtime = Some("runsc".into());
        let c = ctx();
        for step in every_step() {
            assert_eq!(
                plan(&step, &s, &c)
                    .unwrap()
                    .spec
                    .host_config
                    .runtime
                    .as_deref(),
                Some("runsc")
            );
        }
        assert_eq!(
            helper(&Helper::VolumeSize, &s, &c)
                .unwrap()
                .host_config
                .runtime
                .as_deref(),
            Some("runsc")
        );
    }
}
