#!/usr/bin/env python3
"""Deployment tests: docker-compose.yml invariants and runtime checks in throwaway containers.

Run from anywhere (needs Docker and curl; pulls nothing that compose does not already pin):

    python3 -I deploy/tests/test_deploy.py              # everything
    python3 -I deploy/tests/test_deploy.py Static       # only the docker compose config checks
    python3 -I deploy/tests/test_deploy.py Proxy Database Health

Every container, network and volume it starts is named css-deploytest-<pid>-* and removed at the
end. Environment: COMPOSE_FILE_UNDER_TEST overrides the compose file (to show a check failing on
an older version), BACKEND_IMAGE the image whose bash runs the API health check and whose
scan-broker/css-egress run the sandbox tests (default code-security-scan/backend:local),
INDEXER_IMAGE the indexer sandbox image (default code-security-scan/indexer:local). The sandbox
tests (SandboxRuntime) pull the pinned sandbox images, and the trivy and npm cases need internet
access through css-egress; their objects are named or labelled css-sbx-test-<pid>.
"""
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import uuid

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
COMPOSE_FILE = os.environ.get("COMPOSE_FILE_UNDER_TEST", os.path.join(ROOT, "docker-compose.yml"))
BACKEND_IMAGE = os.environ.get("BACKEND_IMAGE", "code-security-scan/backend:local")
PREFIX = f"css-deploytest-{os.getpid()}"
ROLES = {"scanner_owner", "scanner_app", "scanner_worker"}
PASSWORDS = {
    "POSTGRES_PASSWORD": "adminpw" + uuid.uuid4().hex[:12],
    "DB_OWNER_PASSWORD": "ownerpw" + uuid.uuid4().hex[:12],
    "DB_APP_PASSWORD": "apppw" + uuid.uuid4().hex[:12],
    "DB_WORKER_PASSWORD": "workerpw" + uuid.uuid4().hex[:12],
}


def sh(*args, check=True, input=None, timeout=300):
    p = subprocess.run(list(args), capture_output=True, text=True, input=input, timeout=timeout)
    if check and p.returncode != 0:
        raise AssertionError(f"{' '.join(args)} failed ({p.returncode}):\n{p.stdout}\n{p.stderr}")
    return p


_config = None


def compose_config():
    """`docker compose config` of the file under test, in a scratch copy of the project."""
    global _config
    if _config is None:
        tmp = tempfile.mkdtemp(prefix="css-compose-")
        try:
            shutil.copy(COMPOSE_FILE, os.path.join(tmp, "docker-compose.yml"))
            shutil.copytree(os.path.join(ROOT, "deploy"), os.path.join(tmp, "deploy"))
            with open(os.path.join(tmp, ".env"), "w") as f:
                f.write("PUBLIC_ORIGIN=http://localhost:18480\n")
                for k, v in PASSWORDS.items():
                    f.write(f"{k}={v}\n")
            os.mkdir(os.path.join(tmp, "secrets"))
            for name in ("master_key", "broker_token", "egress_token"):
                with open(os.path.join(tmp, "secrets", name), "w") as f:
                    f.write("x")
            out = sh("docker", "compose", "--project-directory", tmp, "-f",
                     os.path.join(tmp, "docker-compose.yml"), "config", "--format", "json").stdout
            _config = json.loads(out)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    return _config


def service(name):
    return compose_config()["services"][name]


def db_user(url):
    m = re.match(r"postgres(?:ql)?://([^:@/]+)", url or "")
    return m.group(1) if m else None


# --- static: docker compose config ----------------------------------------------------------


class Static(unittest.TestCase):
    def test_application_roles_are_not_the_superuser(self):
        """data-1: api/worker/migrate must not connect as the image's superuser."""
        admin = service("postgres")["environment"]["POSTGRES_USER"]
        users = {s: db_user(service(s)["environment"].get("DATABASE_URL")) for s in ("api", "worker", "migrate")}
        self.assertEqual(users, {"api": "scanner_app", "worker": "scanner_worker", "migrate": "scanner_owner"})
        self.assertNotIn(admin, users.values())
        # Each service sees only its own database password (env_file .env holds all of them);
        # only postgres and the one-shot db-roles service know the superuser's.
        roles_jobs = {"db-roles", "db-grants"}
        allowed = {
            "POSTGRES_PASSWORD": {"postgres"} | roles_jobs,
            "DB_OWNER_PASSWORD": {"migrate"} | roles_jobs,
            "DB_APP_PASSWORD": {"api"} | roles_jobs,
            "DB_WORKER_PASSWORD": {"worker"} | roles_jobs,
        }
        for name, svc in compose_config()["services"].items():
            env = json.dumps(svc.get("environment", {}))
            for var, services in allowed.items():
                if name not in services:
                    self.assertNotIn(PASSWORDS[var], env, f"{name} sees {var}")
        roles = service("db-roles")
        self.assertEqual(roles["depends_on"]["postgres"]["condition"], "service_healthy")
        self.assertEqual(service("migrate")["depends_on"]["db-roles"]["condition"], "service_completed_successfully")
        # The privileges are applied again after the migrations, before api and worker start.
        grants = service("db-grants")
        self.assertEqual(grants["command"], roles["command"])
        self.assertEqual(grants["depends_on"]["migrate"]["condition"], "service_completed_successfully")
        for s in ("api", "worker"):
            self.assertEqual(service(s)["depends_on"]["db-grants"]["condition"], "service_completed_successfully")

    def test_worker_networks_and_secrets(self):
        """Stage 2 (design § 7.6a, § 25): the worker gets the master key and the broker token, and
        reaches the database, the broker and the outbound egress network, never Docker."""
        w = service("worker")
        self.assertEqual(set(w["networks"]), {"db", "sandbox_ctl", "egress"})
        self.assertEqual({s["source"] for s in w.get("secrets", [])}, {"master_key", "broker_token"})
        env = w["environment"]
        self.assertEqual(env.get("MASTER_KEY_FILE"), "/run/secrets/master_key")
        self.assertEqual(env.get("MASTER_KEY"), "", "the file must win over .env")
        self.assertEqual(env.get("BROKER_URL"), "http://scan-broker:8090")
        self.assertNotIn("DOCKER_HOST", env)
        self.assertNotIn("/var/run/docker.sock", json.dumps(w.get("volumes", [])))
        self.assertEqual(w["depends_on"]["scan-broker"]["condition"], "service_healthy")
        nets = compose_config()["networks"]
        for n in ("db", "sandbox_ctl", "docker_socket", "egress_ctl", "trivy_egress"):
            self.assertTrue(nets[n].get("internal"), f"{n} must be internal")
        self.assertFalse(nets["egress"].get("internal"), "egress is the outbound network")
        self.assertEqual(nets["trivy_egress"].get("name"), "css_trivy_egress")
        limits = w["deploy"]["resources"]["limits"]
        self.assertEqual(limits["memory"], str(2 * 1024**3))

    def test_only_the_worker_knows_the_docker_host(self):
        """ADR 0056: the worker (the only service that dials LLM providers) gets the name
        host.docker.internal for a local provider on the machine that runs Docker; it stays on its
        own networks, and no other service gets an extra host name."""
        def hosts(svc):
            return {h.replace("=", ":", 1) for h in (svc.get("extra_hosts") or [])}
        self.assertEqual(hosts(service("worker")), {"host.docker.internal:host-gateway"})
        self.assertEqual(set(service("worker")["networks"]), {"db", "sandbox_ctl", "egress"})
        for name, svc in compose_config()["services"].items():
            if name != "worker":
                self.assertEqual(hosts(svc), set(), f"{name} must not get extra host names")

    def test_only_the_broker_reaches_docker(self):
        """§ 7.2: the socket proxy is on docker_socket only, and only the broker joins it; no other
        service mounts the Docker socket."""
        services = compose_config()["services"]
        on_socket = {n for n, s in services.items() if "docker_socket" in (s.get("networks") or {})}
        self.assertEqual(on_socket, {"scan-broker", "docker-socket-proxy"})
        mounts = {n for n, s in services.items() if "docker.sock" in json.dumps(s.get("volumes", []))}
        self.assertEqual(mounts, {"docker-socket-proxy"})
        proxy = service("docker-socket-proxy")
        self.assertEqual(set(proxy["networks"]), {"docker_socket"})
        self.assertNotIn("ports", proxy)
        vol = [v for v in proxy["volumes"] if v.get("target") == "/var/run/docker.sock"][0]
        self.assertTrue(vol.get("read_only"), "the socket is mounted read-only")
        self.assertRegex(proxy["image"], r"^ghcr\.io/tecnativa/docker-socket-proxy@sha256:[0-9a-f]{64}$")
        env = {k: str(v) for k, v in proxy["environment"].items()}
        for k in ("CONTAINERS", "POST", "IMAGES", "VOLUMES", "NETWORKS", "ALLOW_START", "ALLOW_STOP"):
            self.assertEqual(env.get(k), "1", k)
        for k in ("EXEC", "BUILD", "COMMIT", "SWARM", "SERVICES", "SECRETS", "CONFIGS", "PLUGINS",
                  "SYSTEM", "AUTH", "EVENTS", "NODES", "TASKS", "SESSION", "DISTRIBUTION", "ALLOW_RESTARTS"):
            self.assertEqual(env.get(k), "0", k)

    def test_broker_and_egress_isolation(self):
        """§ 7.2, § 7.5: the broker has no database, no internet and no .env; css-egress is the
        only service on the outbound network besides the worker and holds only its token."""
        b = service("scan-broker")
        self.assertEqual(set(b["networks"]), {"sandbox_ctl", "docker_socket", "egress_ctl"})
        self.assertNotIn("DATABASE_URL", b["environment"])
        self.assertEqual({s["source"] for s in b["secrets"]}, {"broker_token", "egress_token"})
        self.assertEqual(b["environment"]["DOCKER_HOST"], "tcp://docker-socket-proxy:2375")
        e = service("css-egress")
        self.assertEqual(set(e["networks"]), {"egress", "egress_ctl", "trivy_egress"})
        self.assertIn("css-egress-ctl", e["networks"]["egress_ctl"]["aliases"])
        self.assertEqual(e["environment"]["EGRESS_CTL_LISTEN"], "css-egress-ctl:3129")
        self.assertEqual({s["source"] for s in e["secrets"]}, {"egress_token"})
        for name, svc in compose_config()["services"].items():
            if "egress" in (svc.get("networks") or {}):
                self.assertIn(name, {"worker", "css-egress"}, f"{name} must not reach the internet")
            if name in ("scan-broker", "css-egress", "docker-socket-proxy"):
                self.assertNotIn("env_file", svc, f"{name} must not see .env (database passwords)")
                self.assertNotIn("ports", svc)
        for s in ("scan-broker", "css-egress"):
            svc = service(s)
            self.assertEqual(svc.get("read_only"), True, s)
            self.assertEqual(svc.get("cap_drop"), ["ALL"], s)
            self.assertIn("no-new-privileges:true", svc.get("security_opt", []), s)
        self.assertEqual(service("indexer-image")["deploy"]["replicas"], 0)
        self.assertEqual(service("indexer-image")["image"], "code-security-scan/indexer:local")

    def test_sandbox_images_are_pinned(self):
        """ADR 0010 / § 7.3: every sandbox image is pinned by digest, only the indexer is built
        locally, and the broker image ships the allow-list."""
        with open(os.path.join(ROOT, "deploy", "scan", "images.toml")) as f:
            text = f.read()
        sections = re.findall(r"^\[images\.([a-z_]+)\]$", text, re.M)
        self.assertEqual(set(sections), {"indexer", "node", "go", "semgrep", "gitleaks", "trivy",
                                         "gosec", "osv_scanner"})
        refs = re.findall(r'^ref\s*=\s*"([^"]+)"', text, re.M)
        self.assertEqual(len(refs), 8)
        for r in refs:
            if r != "code-security-scan/indexer:local":
                self.assertRegex(r, r"^[a-z0-9.\-/]+:[A-Za-z0-9._\-]+@sha256:[0-9a-f]{64}$")
        with open(os.path.join(ROOT, "deploy", "backend.Dockerfile")) as f:
            df = f.read()
        self.assertIn("COPY deploy/scan/images.toml /etc/css/images.toml", df)
        self.assertIn("-p broker", df)
        with open(os.path.join(ROOT, "deploy", "scan", "indexer.Dockerfile")) as f:
            idx = f.read()
        self.assertIn("FROM scratch", idx)
        self.assertIn("USER 10001:10001", idx)

    def test_proxy_is_not_root_and_has_no_capabilities(self):
        """frontend-deploy-4."""
        p = service("proxy")
        user = str(p.get("user", ""))
        self.assertTrue(user and not user.startswith("0") and not user.startswith("root"), f"user={user!r}")
        self.assertEqual(p.get("cap_drop"), ["ALL"])
        self.assertFalse(p.get("cap_add"), "the proxy needs no capability")
        self.assertTrue(p.get("read_only"))

    def test_postgres_is_hardened(self):
        """frontend-deploy-8."""
        p = service("postgres")
        self.assertEqual(p.get("cap_drop"), ["ALL"])
        self.assertTrue(set(p.get("cap_add", [])) <= {"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID"})
        self.assertTrue(p.get("read_only"))
        self.assertIn("no-new-privileges:true", p.get("security_opt", []))
        self.assertFalse(p.get("ports"))

    def test_api_healthcheck_requires_status_ok(self):
        """quality-health-degraded-200."""
        cmd = " ".join(service("api")["healthcheck"]["test"])
        self.assertIn('"status":"ok"', cmd)

    def test_key_setup_instructions_are_private(self):
        """data-5 / frontend-deploy-2: no world-readable key in the setup lines."""
        for path in ("docker-compose.yml", "README.md", "docs/deployment.md"):
            with open(os.path.join(ROOT, path) if path != "docker-compose.yml" else COMPOSE_FILE) as f:
                text = f.read()
            self.assertNotRegex(text, r"chmod\s+0?644\s+secrets/master_key", path)
            self.assertNotIn("mode 0644", text, path)
        with open(COMPOSE_FILE) as f:
            header = f.read().split("name:", 1)[0]
        self.assertIn("install -d -m 0700 secrets", header)
        self.assertIn("umask 077", header)

    def test_proxy_overwrites_request_id(self):
        """frontend-deploy-6 (static part; the runtime part is in Proxy)."""
        with open(os.path.join(ROOT, "deploy/proxy/Caddyfile")) as f:
            self.assertRegex(f.read(), r"header_up\s+X-Request-Id\s+\{http\.request\.uuid\}")

    def test_frontend_image_cannot_contain_the_mock(self):
        """The dev mock (web/mock) and the e2e scripts never reach the production image."""
        with open(os.path.join(ROOT, "deploy/frontend.Dockerfile")) as f:
            dockerfile = f.read()
        self.assertNotRegex(dockerfile, r"(?m)^COPY\s+(--\S+\s+)*web/?\s+\S+\s*$", "copy only the app's own inputs")
        for line in re.findall(r"(?m)^COPY\s.*$", dockerfile):
            self.assertNotIn("mock", line)
            self.assertNotRegex(line, r"\se2e|scripts/?\s", "no e2e scripts in the image")
        self.assertIn("0.0.0-mock", dockerfile, "the build must reject a bundle that contains the mock")
        with open(os.path.join(ROOT, ".dockerignore")) as f:
            ignored = f.read().split()
        self.assertIn("web/mock", ignored)
        self.assertIn("web/scripts", ignored)

    def test_frontend_build_is_pinned_and_frozen(self):
        """ADR 0010/0023: pinned base images, verified pnpm, frozen lockfile, non-root runtime."""
        with open(os.path.join(ROOT, "deploy/frontend.Dockerfile")) as f:
            dockerfile = f.read()
        images = re.findall(r"(?m)^ARG\s+\w+_IMAGE=(\S+)$", dockerfile)
        self.assertEqual(len(images), 2, images)
        for image in images:
            self.assertRegex(image, r"^[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}$", "pinned by digest")
        self.assertIn("pnpm install --frozen-lockfile", dockerfile)
        self.assertIn("sha512sum -c", dockerfile, "pnpm must be checked against package.json")
        self.assertIn("--ignore-scripts", dockerfile)
        code = re.sub(r"(?m)^\s*#.*$", "", dockerfile)
        self.assertNotRegex(code, r"(curl|wget)[^\n]*\|\s*(ba)?sh", "no curl | sh")
        self.assertRegex(dockerfile.rsplit("FROM", 1)[1], r"(?m)^USER\s+10001:10001$")
        with open(os.path.join(ROOT, "web", "pnpm-workspace.yaml")) as f:
            ws = f.read()
        self.assertRegex(ws, r"(?m)^minimumReleaseAge:\s*(\d+)$")
        self.assertGreaterEqual(int(re.search(r"(?m)^minimumReleaseAge:\s*(\d+)$", ws).group(1)), 7 * 24 * 60)
        self.assertRegex(ws, r"(?m)^strictDepBuilds:\s*true$")

    def test_tls_is_the_default(self):
        """ADR 0025: without SITE_ADDRESS in .env the proxy serves https://localhost:<HTTPS_PORT>."""
        p = service("proxy")
        self.assertEqual(p["environment"]["SITE_ADDRESS"], "localhost:443")
        targets = {str(port.get("target")) for port in p["ports"]}
        self.assertEqual(targets, {"80", "443"}, p["ports"])
        for port in p["ports"]:
            if str(port["target"]) != "80":
                self.assertEqual(str(port["published"]), str(port["target"]), "same HTTPS port inside and out")
        with open(os.path.join(ROOT, "deploy/proxy/Caddyfile")) as f:
            caddyfile = f.read()
        self.assertIn("{$SITE_ADDRESS:localhost}", caddyfile)
        self.assertNotIn("https_port", caddyfile, "Caddy would drop a non-443 port from its redirects")
        self.assertEqual(service("api")["environment"]["TRUST_PROXY_HEADERS"], "true")

    def test_content_security_policy_is_strict(self):
        """The CSP of the React app: same-origin scripts only, no eval, same-origin connections."""
        with open(os.path.join(ROOT, "deploy/proxy/Caddyfile")) as f:
            m = re.search(r'Content-Security-Policy\s+"([^"]+)"', f.read())
        self.assertTrue(m)
        csp = {d.split()[0]: d.split()[1:] for d in (x.strip() for x in m.group(1).split(";")) if d}
        self.assertEqual(csp["default-src"], ["'none'"])
        self.assertEqual(csp["script-src"], ["'self'"])
        self.assertEqual(csp["connect-src"], ["'self'"])
        self.assertEqual(csp["frame-ancestors"], ["'none'"])
        self.assertEqual(csp["object-src"], ["'none'"])
        self.assertEqual(csp["base-uri"], ["'none'"])
        self.assertNotIn("unsafe-eval", m.group(1))
        self.assertNotIn("wasm-unsafe-eval", m.group(1))
        self.assertNotIn("'unsafe-inline'", csp["style-src"])


# --- runtime helpers ------------------------------------------------------------------------


class Docker:
    """Tracks what a test starts, and removes it."""

    def __init__(self):
        self.containers, self.networks, self.volumes = [], [], []

    def network(self, name):
        full = f"{PREFIX}-{name}"
        sh("docker", "network", "create", full)
        self.networks.append(full)
        return full

    def volume(self, name):
        full = f"{PREFIX}-{name}"
        sh("docker", "volume", "create", full)
        self.volumes.append(full)
        return full

    def run(self, name, *args):
        full = f"{PREFIX}-{name}"
        self.containers.append(full)
        sh("docker", "run", "-d", "--name", full, *args)
        return full

    def cleanup(self):
        for c in reversed(self.containers):
            sh("docker", "rm", "-f", "-v", c, check=False)
        for n in self.networks:
            sh("docker", "network", "rm", n, check=False)
        for v in self.volumes:
            sh("docker", "volume", "rm", "-f", v, check=False)


def hardening_flags(svc):
    """docker run flags for the security settings of a compose service."""
    flags = []
    if svc.get("user"):
        flags += ["--user", str(svc["user"])]
    if svc.get("read_only"):
        flags.append("--read-only")
    for c in svc.get("cap_drop", []):
        flags += ["--cap-drop", c]
    for c in svc.get("cap_add", []):
        flags += ["--cap-add", c]
    for o in svc.get("security_opt", []):
        flags += ["--security-opt", o]
    for t in svc.get("tmpfs", []):
        flags += ["--tmpfs", t]
    for k, v in (svc.get("sysctls") or {}).items():
        flags += ["--sysctl", f"{k}={v}"]
    return flags


def wait_until(desc, fn, timeout=60):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        try:
            last = fn()
            if last:
                return last
        except Exception as e:  # noqa: BLE001 - keep polling
            last = e
        time.sleep(0.5)
    raise AssertionError(f"timeout waiting for {desc}: {last!r}")


# --- runtime: reverse proxy + frontend file server --------------------------------------------

FAKE_API = """{
\tadmin off
\tauto_https off
}
:8080 {
\theader Content-Type application/json
\trespond /api/v1/health `{"status":"%s","version":"0","database":%s}` 200
\trespond /api/v1/echo-request-id "{http.request.header.X-Request-Id}" 200
\trespond /api/v1/echo-proto "{http.request.header.X-Forwarded-Proto}" 200
}
"""


class Proxy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = Docker()
        cls.tmp = tempfile.mkdtemp(prefix="css-proxy-")
        try:
            cls._start()
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _start(cls):
        d, tmp = cls.d, cls.tmp
        proxy = service("proxy")
        fe = service("frontend")
        net = d.network("web")
        with open(os.path.join(tmp, "api.Caddyfile"), "w") as f:
            f.write(FAKE_API % ("ok", "true"))
        srv = os.path.join(tmp, "srv")
        os.mkdir(srv)
        with open(os.path.join(srv, "index.html"), "w") as f:
            f.write("<!doctype html><title>app</title>")
        os.mkdir(os.path.join(srv, "assets"))
        with open(os.path.join(srv, "assets", "index-B4x_9Zq-.js"), "w") as f:
            f.write("// asset")
        with open(os.path.join(srv, "theme-init.js"), "w") as f:
            f.write("// theme")
        os.chmod(tmp, 0o755)
        d.run("api", "--network", net, "--network-alias", "api",
              "-v", f"{tmp}/api.Caddyfile:/etc/caddy/Caddyfile:ro", proxy["image"])
        # The frontend file server: its Caddyfile with a stand-in bundle, as the image runs it.
        d.run("frontend", "--network", net, "--network-alias", "frontend", "--user", "10001:10001",
              *[f for f in hardening_flags(fe) if f != "--user"],
              "-v", f"{ROOT}/deploy/frontend/Caddyfile:/etc/caddy/Caddyfile:ro",
              "-v", f"{srv}:/srv:ro", proxy["image"])
        data, config = d.volume("caddy-data"), d.volume("caddy-config")
        cls.proxy = d.run("proxy", "--network", net, *hardening_flags(proxy),
                          "-e", "SITE_ADDRESS=:80", "-e", "CADDY_GLOBAL_OPTIONS=",
                          "-v", f"{ROOT}/deploy/proxy/Caddyfile:/etc/caddy/Caddyfile:ro",
                          "-v", f"{data}:/data", "-v", f"{config}:/config",
                          "-p", "127.0.0.1::80", proxy["image"])
        port = wait_until("published port", lambda: sh("docker", "port", cls.proxy, "80/tcp").stdout.strip())
        cls.base = "http://" + port.splitlines()[0].replace("0.0.0.0", "127.0.0.1")
        wait_until("proxy answering", lambda: cls.curl("/api/v1/health")[0] == 200)

    @classmethod
    def tearDownClass(cls):
        cls.d.cleanup()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def curl(cls, path, *headers):
        args = ["curl", "-s", "-o", "/dev/stderr", "-D", "-", "--max-time", "5"]
        for h in headers:
            args += ["-H", h]
        p = sh(*args, cls.base + path, check=False)
        lines = p.stdout.replace("\r", "").split("\n")
        status = int(lines[0].split()[1]) if lines and lines[0].startswith("HTTP/") else 0
        hdrs = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        return status, hdrs, p.stderr

    def test_proxy_runs_as_non_root_and_binds_80(self):
        """frontend-deploy-4: uid 10001, no capabilities, still serving on port 80."""
        uid = sh("docker", "exec", self.proxy, "id", "-u").stdout.strip()
        self.assertEqual(uid, "10001")
        caps = sh("docker", "exec", self.proxy, "sh", "-c", "grep CapEff /proc/1/status").stdout
        self.assertRegex(caps, r"CapEff:\s+0+\s*$")
        self.assertEqual(self.curl("/")[0], 200)

    def test_entry_document_is_never_cached(self):
        """frontend-deploy-9: index.html served for /, deep links and /index.html has no-cache."""
        for path in ("/", "/sign-in", "/projects/42", "/index.html"):
            status, h, body = self.curl(path)
            self.assertEqual(status, 200, path)
            self.assertIn("<title>app</title>", body, path)
            self.assertEqual(h.get("cache-control"), "no-cache", f"{path}: {h}")

    def test_frontend_liveness_endpoint(self):
        self.assertEqual(self.curl("/healthz")[0], 200)

    def test_hashed_assets_are_immutable(self):
        status, h, _ = self.curl("/assets/index-B4x_9Zq-.js")
        self.assertEqual(status, 200)
        self.assertEqual(h.get("cache-control"), "public, max-age=31536000, immutable")
        # Unhashed files next to index.html are revalidated on every load.
        status, h, _ = self.curl("/theme-init.js")
        self.assertEqual(status, 200)
        self.assertEqual(h.get("cache-control"), "no-cache")

    def test_security_headers(self):
        status, h, _ = self.curl("/")
        self.assertEqual(status, 200)
        self.assertIn("script-src 'self';", h.get("content-security-policy", ""))
        self.assertEqual(h.get("x-frame-options"), "DENY")
        self.assertEqual(h.get("x-content-type-options"), "nosniff")
        self.assertNotIn("strict-transport-security", h, "no HSTS over plain HTTP")

    def test_client_cannot_claim_https(self):
        """ADR 0025: the API trusts X-Forwarded-Proto, so a client-sent one must be replaced."""
        status, _, body = self.curl("/api/v1/echo-proto", "X-Forwarded-Proto: https")
        self.assertEqual(status, 200)
        self.assertEqual(body.strip(), "http")

    def test_client_request_id_is_replaced(self):
        """frontend-deploy-6: a client's X-Request-Id never reaches the API."""
        forged = "forged-request-id-of-someone-else"
        status, _, body = self.curl("/api/v1/echo-request-id", f"X-Request-Id: {forged}")
        self.assertEqual(status, 200)
        self.assertNotIn(forged, body)
        self.assertRegex(body.strip(), r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
        _, _, other = self.curl("/api/v1/echo-request-id")
        self.assertNotEqual(body.strip(), other.strip(), "each request gets its own id")


class ProxyTls(unittest.TestCase):
    """ADR 0025: SITE_ADDRESS=localhost:<HTTPS_PORT> (the compose default) serves HTTPS from Caddy's
    internal CA and redirects HTTP to that port; the API sees X-Forwarded-Proto: https."""

    HTTPS_PORT = "18443"

    @classmethod
    def setUpClass(cls):
        cls.d = Docker()
        cls.tmp = tempfile.mkdtemp(prefix="css-proxytls-")
        try:
            cls._start()
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _start(cls):
        d, tmp = cls.d, cls.tmp
        proxy = service("proxy")
        net = d.network("tls")
        with open(os.path.join(tmp, "api.Caddyfile"), "w") as f:
            f.write(FAKE_API % ("ok", "true"))
        with open(os.path.join(tmp, "fe.Caddyfile"), "w") as f:
            f.write("{\n\tadmin off\n\tauto_https off\n}\n:8080 {\n\trespond \"app\" 200\n}\n")
        os.chmod(tmp, 0o755)
        d.run("api", "--network", net, "--network-alias", "api",
              "-v", f"{tmp}/api.Caddyfile:/etc/caddy/Caddyfile:ro", proxy["image"])
        d.run("frontend", "--network", net, "--network-alias", "frontend",
              "-v", f"{tmp}/fe.Caddyfile:/etc/caddy/Caddyfile:ro", proxy["image"])
        data, config = d.volume("tls-data"), d.volume("tls-config")
        cls.proxy = d.run("proxy", "--network", net, *hardening_flags(proxy),
                          "-e", f"SITE_ADDRESS=localhost:{cls.HTTPS_PORT}",
                          "-e", "CADDY_GLOBAL_OPTIONS=",
                          "-v", f"{ROOT}/deploy/proxy/Caddyfile:/etc/caddy/Caddyfile:ro",
                          "-v", f"{data}:/data", "-v", f"{config}:/config",
                          "-p", "127.0.0.1::80", "-p", f"127.0.0.1::{cls.HTTPS_PORT}", proxy["image"])

        def port(p):
            out = sh("docker", "port", cls.proxy, f"{p}/tcp").stdout.strip()
            return out.splitlines()[0].rsplit(":", 1)[1] if out else None

        cls.http_port = wait_until("http port", lambda: port(80))
        cls.https_port = wait_until("https port", lambda: port(cls.HTTPS_PORT))
        wait_until("https answering", lambda: cls.curl("https", "/api/v1/health")[0] == 200)

    @classmethod
    def tearDownClass(cls):
        cls.d.cleanup()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def curl(cls, scheme, path, *headers):
        port = cls.https_port if scheme == "https" else cls.http_port
        # The certificate is for "localhost": resolve it to the published loopback port.
        args = ["curl", "-sk", "-o", "/dev/stderr", "-D", "-", "--max-time", "5",
                "--resolve", f"localhost:{port}:127.0.0.1"]
        for h in headers:
            args += ["-H", h]
        p = sh(*args, f"{scheme}://localhost:{port}{path}", check=False)
        lines = p.stdout.replace("\r", "").split("\n")
        status = int(lines[0].split()[1]) if lines and lines[0].startswith("HTTP/") else 0
        hdrs = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        return status, hdrs, p.stderr

    def test_https_with_internal_ca(self):
        status, h, body = self.curl("https", "/")
        self.assertEqual(status, 200)
        self.assertEqual(body, "app")
        self.assertIn("connect-src 'self'", h.get("content-security-policy", ""))
        self.assertNotIn("strict-transport-security", h, "no HSTS for localhost")
        issuer = sh("sh", "-c", f"curl -skv --resolve localhost:{self.https_port}:127.0.0.1 "
                    f"https://localhost:{self.https_port}/ -o /dev/null 2>&1 | grep -i 'issuer:'",
                    check=False).stdout
        self.assertIn("Caddy Local Authority", issuer)

    def test_http_redirects_to_the_published_https_port(self):
        status, h, _ = self.curl("http", "/projects/42")
        self.assertIn(status, (301, 302, 307, 308))
        self.assertEqual(h.get("location"), f"https://localhost:{self.HTTPS_PORT}/projects/42")
        # Nothing reaches the API over plain HTTP (no ws:// either: the upgrade is a GET).
        status, h, _ = self.curl("http", "/api/v1/ws", "Connection: Upgrade", "Upgrade: websocket")
        self.assertIn(status, (301, 302, 307, 308))

    def test_api_sees_https(self):
        status, _, body = self.curl("https", "/api/v1/echo-proto", "X-Forwarded-Proto: http")
        self.assertEqual(status, 200)
        self.assertEqual(body.strip(), "https")


# --- runtime: the built frontend image -----------------------------------------------------------


class FrontendImage(unittest.TestCase):
    """The production frontend image: no mock server, no e2e scripts, correct caching."""

    def test_image(self):
        image = service("frontend")["image"]
        if sh("docker", "image", "inspect", image, check=False).returncode != 0:
            self.skipTest(f"{image} not built")
        p = sh("docker", "run", "--rm", "--entrypoint", "sh", image, "-c",
               "find / -xdev -iname '*mock*' 2>/dev/null; grep -rl -e 0.0.0-mock -e 'mock backend' /srv /etc/caddy",
               check=False)
        self.assertEqual(p.stdout.strip(), "", "mock files or hooks in the image")
        d = Docker()
        try:
            c = d.run("fe-image", *hardening_flags(service("frontend")), "-p", "127.0.0.1::8080", image)
            port = wait_until("port", lambda: sh("docker", "port", c, "8080/tcp").stdout.strip())
            base = "http://" + port.splitlines()[0].replace("0.0.0.0", "127.0.0.1")
            wait_until("frontend", lambda: sh("curl", "-sf", base + "/healthz", check=False).returncode == 0)
            for path in ("/", "/projects/42", "/index.html"):
                h = sh("curl", "-sI", base + path).stdout.lower()
                self.assertIn("cache-control: no-cache", h, path)
            body = sh("curl", "-s", base + "/projects/42").stdout
            self.assertIn('<div id="root">', body, "deep links get the React entry document")
            asset = sh("docker", "exec", c, "sh", "-c", "cd /srv && ls assets/index-*.js | head -1").stdout.strip()
            self.assertTrue(asset, "no hashed entry chunk in /srv/assets")
            h = sh("curl", "-sI", f"{base}/{asset}").stdout.lower()
            self.assertIn("immutable", h)
        finally:
            d.cleanup()


# --- runtime: API health check ----------------------------------------------------------------


class Health(unittest.TestCase):
    def test_degraded_health_is_unhealthy(self):
        """quality-health-degraded-200: run compose's own health check against a fake API."""
        if sh("docker", "image", "inspect", BACKEND_IMAGE, check=False).returncode != 0:
            self.skipTest(f"{BACKEND_IMAGE} not built")
        test = service("api")["healthcheck"]["test"]
        self.assertEqual(test[0], "CMD")
        d = Docker()
        tmp = tempfile.mkdtemp(prefix="css-health-")
        os.chmod(tmp, 0o755)
        try:
            results = {}
            for status, db in (("ok", "true"), ("degraded", "false")):
                path = os.path.join(tmp, f"{status}.Caddyfile")
                with open(path, "w") as f:
                    f.write(FAKE_API % (status, db))
                api = d.run(f"health-{status}", "-v", f"{path}:/etc/caddy/Caddyfile:ro",
                            service("proxy")["image"])
                time.sleep(1.5)
                p = sh("docker", "run", "--rm", "--network", f"container:{api}", "--entrypoint", test[1],
                       BACKEND_IMAGE, *test[2:], check=False, timeout=30)
                results[status] = p.returncode
            self.assertEqual(results["ok"], 0, "a healthy API must pass")
            self.assertNotEqual(results["degraded"], 0, "status degraded (database down) must fail")
        finally:
            d.cleanup()
            shutil.rmtree(tmp, ignore_errors=True)


# --- runtime: scan sandbox (broker, css-egress, socket proxy) ---------------------------------

INDEXER_IMAGE = os.environ.get("INDEXER_IMAGE", "code-security-scan/indexer:local")
SBX = f"css-sbx-test-{os.getpid()}"

# HTTP/1.0 over bash's /dev/tcp from a client container: the broker is on internal networks only.
REQ_SH = r"""#!/bin/bash
# req.sh HOST PORT METHOD PATH [BODY_FILE] [CONTENT_TYPE] -> raw HTTP response on stdout
set -eu
exec 3<>"/dev/tcp/$1/$2"
len=0
if [ -n "${5:-}" ]; then len=$(stat -c %s "$5"); fi
printf '%s %s HTTP/1.0\r\nHost: broker\r\nAuthorization: Bearer %s\r\nContent-Type: %s\r\nContent-Length: %s\r\n\r\n' \
  "$3" "$4" "$(cat /t/token)" "${6:-application/json}" "$len" >&3
if [ -n "${5:-}" ]; then cat "$5" >&3; fi
cat <&3
"""

# Runs inside a prepare_custom step (Node image) of sandbox B: tries to reach sandbox A's
# container, a public address directly, and A through css-egress, and prints one word for each.
PROBE_JS = r"""
const net = require('net');
const tryConnect = (host, port) => new Promise((res) => {
  const s = net.connect({host, port, timeout: 3000});
  s.on('connect', () => { s.destroy(); res('REACHABLE'); });
  s.on('timeout', () => { s.destroy(); res('UNREACHABLE'); });
  s.on('error', () => res('UNREACHABLE'));
});
const viaProxy = (target) => new Promise((res) => {
  const u = new URL(process.env.HTTPS_PROXY);
  const s = net.connect({host: u.hostname, port: Number(u.port), timeout: 5000});
  const auth = Buffer.from(decodeURIComponent(u.username) + ':' + decodeURIComponent(u.password)).toString('base64');
  s.on('connect', () => s.write('CONNECT ' + target + ' HTTP/1.1\r\nHost: ' + target + '\r\nProxy-Authorization: Basic ' + auth + '\r\n\r\n'));
  s.on('data', (d) => { s.destroy(); res('PROXY-' + d.toString().split(' ')[1]); });
  s.on('timeout', () => { s.destroy(); res('PROXY-TIMEOUT'); });
  s.on('error', (e) => res('PROXY-ERROR'));
});
(async () => {
  const peer = process.env.PEER;
  console.log('PEER-' + await tryConnect(peer, 8080));
  console.log('DIRECT-' + await tryConnect('1.1.1.1', 443));
  console.log(await viaProxy(peer + ':8080'));
  console.log(await viaProxy('example.invalid:443'));
})();
"""


class SandboxRuntime(unittest.TestCase):
    """The stage-2 sandbox on the real Docker engine (design § 7, § 29 WP3): scan-broker behind
    docker-socket-proxy, css-egress, a sandbox run of `index` on a fixture, isolation between two
    concurrent prepare steps, output caps, the test-file endpoint, and a worker-like container
    that cannot reach Docker. Everything is named css-sbx-test-<pid>-* or labelled with that
    deployment name, and removed at the end. Needs BACKEND_IMAGE with scan-broker and
    INDEXER_IMAGE built, and pulls the pinned sandbox images on first use."""

    @classmethod
    def setUpClass(cls):
        for img in (BACKEND_IMAGE, INDEXER_IMAGE):
            if sh("docker", "image", "inspect", img, check=False).returncode != 0:
                raise unittest.SkipTest(f"{img} not built")
        if sh("docker", "run", "--rm", "--entrypoint", "test", BACKEND_IMAGE, "-x",
              "/usr/local/bin/scan-broker", check=False).returncode != 0:
            raise unittest.SkipTest(f"{BACKEND_IMAGE} has no scan-broker (stage-1 image)")
        cls.objs = {"containers": [], "networks": []}
        cls.tmp = tempfile.mkdtemp(prefix="css-sbx-")
        os.chmod(cls.tmp, 0o755)
        try:
            cls._start()
        except BaseException:
            cls._cleanup()
            raise

    @classmethod
    def _file(cls, name, data, mode=0o644):
        path = os.path.join(cls.tmp, name)
        with open(path, "wb" if isinstance(data, bytes) else "w") as f:
            f.write(data)
        os.chmod(path, mode)
        return path

    @classmethod
    def _net(cls, name, internal=True):
        full = f"{SBX}-{name}"
        sh("docker", "network", "create", *(["--internal"] if internal else []), full)
        cls.objs["networks"].append(full)
        return full

    @classmethod
    def _create(cls, name, nets, *args):
        """docker create on the first network, connect the others (name or (name, alias))."""
        full = f"{SBX}-{name}"
        cls.objs["containers"].append(full)
        first, rest = nets[0], nets[1:]
        sh("docker", "create", "--name", full, "--network", first, *args)
        for n in rest:
            if isinstance(n, tuple):
                sh("docker", "network", "connect", "--alias", n[1], n[0], full)
            else:
                sh("docker", "network", "connect", n, full)
        sh("docker", "start", full)
        return full

    @classmethod
    def _start(cls):
        with open(os.path.join(ROOT, "deploy", "scan", "images.toml")) as f:
            images = f.read().replace('"code-security-scan/indexer:local"', f'"{INDEXER_IMAGE}"')
        cls._file("images.toml", images)
        cls._file("token", "t" * 48 + "\n")
        cls._file("egress_token", "e" * 48 + "\n")
        cls._file("req.sh", REQ_SH, 0o755)
        ctl, sock, egctl = cls._net("ctl"), cls._net("sock"), cls._net("egctl")
        egress, trivy = cls._net("egress", internal=False), cls._net("trivy")
        proxy_svc = service("docker-socket-proxy")
        env = []
        for k, v in proxy_svc["environment"].items():
            env += ["-e", f"{k}={v}"]
        cls.socket_proxy = cls._create("socket-proxy", [sock], *env, *hardening_flags(proxy_svc),
                                       "-v", "/var/run/docker.sock:/var/run/docker.sock:ro",
                                       proxy_svc["image"])
        hard = hardening_flags(service("scan-broker"))
        cls.egress = cls._create(
            # Compose gives the service its name as an alias on every network; the trivy DB update
            # container reaches the proxy as css-egress:3128 on css_trivy_egress.
            "egress", [egress, (egctl, f"{SBX}-egress-ctl"), (trivy, "css-egress")], *hard,
            "-v", f"{cls.tmp}/egress_token:/run/secrets/egress_token:ro",
            "-e", f"EGRESS_CTL_LISTEN={SBX}-egress-ctl:3129", "-e", "RUST_LOG=info",
            BACKEND_IMAGE, "css-egress")
        cls.broker = cls._create(
            "broker", [ctl, sock, egctl], *hard,
            "-v", f"{cls.tmp}/token:/run/secrets/broker_token:ro",
            "-v", f"{cls.tmp}/egress_token:/run/secrets/egress_token:ro",
            "-v", f"{cls.tmp}/images.toml:/etc/css/test-images.toml:ro",
            "-e", f"DOCKER_HOST=tcp://{cls.socket_proxy}:2375",
            "-e", f"EGRESS_CTL_URL=http://{SBX}-egress-ctl:3129",
            "-e", f"EGRESS_CONTAINER={cls.egress}",
            "-e", f"SANDBOX_DEPLOYMENT={SBX}",
            "-e", f"SANDBOX_TRIVY_DB_VOLUME={SBX}-trivy-db",
            "-e", f"SANDBOX_TRIVY_NETWORK={trivy}",
            "-e", f"SANDBOX_OSV_DB_VOLUME={SBX}-osv-db",
            "-e", "SANDBOX_IMAGES_FILE=/etc/css/test-images.toml",
            "-e", "SANDBOX_MAX_VOLUME_BYTES=1g",
            BACKEND_IMAGE, "scan-broker")
        # The worker's view: the broker's network and the outbound network, never docker_socket.
        cls.client = cls._create(
            "worker", [ctl, egress], *hard, "-v", f"{cls.tmp}:/t:ro",
            "-e", f"BROKER_URL=http://{cls.broker}:8090", "-e", "BROKER_TOKEN_FILE=/t/token",
            BACKEND_IMAGE, "sleep", "infinity")
        # The first start pulls the sandbox images.
        wait_until("broker health", lambda: cls.req("GET", "/health")[0] == 200, timeout=900)
        cls.sandboxes = []

    @classmethod
    def req(cls, method, path, body=None, content_type="application/json"):
        args = ["docker", "exec", cls.client, "bash", "/t/req.sh", cls.broker, "8090", method, path]
        if body is not None:
            name = f"body-{uuid.uuid4().hex}"
            cls._file(name, body if isinstance(body, bytes) else json.dumps(body))
            args += [f"/t/{name}", content_type]
        p = subprocess.run(args, capture_output=True, timeout=600)
        raw = p.stdout
        if b"\r\n\r\n" not in raw:
            return 0, raw + p.stderr
        head, data = raw.split(b"\r\n\r\n", 1)
        return int(head.split()[1]), data

    def ok(self, method, path, body=None, content_type="application/json", expect=(200, 201, 204),
           raw=False):
        status, data = self.req(method, path, body, content_type)
        self.assertIn(status, expect, f"{method} {path}: {status} {data[:500]!r}")
        if raw:
            return data
        return json.loads(data) if data.strip().startswith(b"{") else data

    def output(self, sb, step_id):
        """The step's stdout, raw (the index is NDJSON)."""
        return self.ok("GET", f"/v1/sandboxes/{sb}/steps/{step_id}/output", raw=True)

    @classmethod
    def _cleanup(cls):
        for sb in getattr(cls, "sandboxes", []):
            try:
                cls.req("DELETE", f"/v1/sandboxes/{sb}")
            except Exception:  # noqa: BLE001 - best effort, the label sweep below follows
                pass
        label = f"label=css.deployment={SBX}"
        for c in sh("docker", "ps", "-aq", "--filter", label, check=False).stdout.split():
            sh("docker", "rm", "-f", "-v", c, check=False)
        for c in reversed(cls.objs["containers"]):
            sh("docker", "rm", "-f", "-v", c, check=False)
        for n in sh("docker", "network", "ls", "-q", "--filter", label, check=False).stdout.split():
            sh("docker", "network", "rm", n, check=False)
        for n in cls.objs["networks"]:
            sh("docker", "network", "rm", n, check=False)
        for v in sh("docker", "volume", "ls", "-q", "--filter", label, check=False).stdout.split():
            sh("docker", "volume", "rm", "-f", v, check=False)
        for v in (f"{SBX}-trivy-db", f"{SBX}-osv-db"):
            sh("docker", "volume", "rm", "-f", v, check=False)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def tearDownClass(cls):
        cls._cleanup()

    # helpers

    def sandbox(self, files):
        scan = str(uuid.uuid4())
        sb = self.ok("POST", "/v1/sandboxes", {"scan_id": scan, "profile": "default"})["sandbox_id"]
        type(self).sandboxes.append(sb)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                if isinstance(data, tuple):  # ("symlink", target)
                    info.type, info.linkname = tarfile.SYMTYPE, data[1]
                    t.addfile(info)
                else:
                    info.size = len(data)
                    t.addfile(info, io.BytesIO(data))
        self.ok("PUT", f"/v1/sandboxes/{sb}/source", buf.getvalue(), "application/x-tar")
        return scan, sb

    def step(self, sb, step, params=None):
        body = {"step": step} if params is None else {"step": step, "params": params}
        return self.ok("POST", f"/v1/sandboxes/{sb}/steps", body)["step_id"]

    def finish(self, sb, step_id, timeout=600):
        return wait_until(f"step {step_id}", lambda: (lambda s: s if s.get("state") == "exited" else None)(
            self.ok("GET", f"/v1/sandboxes/{sb}/steps/{step_id}")), timeout=timeout)

    def container(self, scan, step):
        ids = sh("docker", "ps", "-aq", "--filter", f"label=css.scan={scan}",
                 "--filter", f"label=css.step={step}").stdout.split()
        self.assertTrue(ids, f"no {step} container")
        return json.loads(sh("docker", "inspect", ids[0]).stdout)[0]

    # tests

    def test_doctor_from_the_worker(self):
        p = sh("docker", "exec", self.client, "scanctl", "doctor", check=False, timeout=120)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        for line in ("OK   docker", "OK   css-egress", "OK   image indexer", "OK   image node"):
            self.assertIn(line, p.stdout)

    def test_index_runs_in_the_sandbox(self):
        scan, sb = self.sandbox({
            "src/app.ts": b"export function handler(req: any) { return req.query.id; }\n",
            "package.json": b'{"name": "fixture", "version": "1.0.0"}\n',
        })
        sid = self.step(sb, "index")
        out = self.output(sb, sid)
        st = self.finish(sb, sid)
        self.assertEqual(st["exit_code"], 0, st)
        self.assertFalse(st["stdout_truncated"])
        records = [json.loads(line) for line in out.decode().splitlines() if line.strip()]
        self.assertIn({"type": "file", "path": "src/app.ts"},
                      [{"type": r["type"], "path": r.get("path")} for r in records if r["type"] == "file"])
        self.assertEqual(records[-1]["type"], "stats", records[-1])
        self.assertEqual(records[-1]["schema"], "index.v1")
        c = self.container(scan, "index")
        hc = c["HostConfig"]
        self.assertEqual(c["Config"]["User"], "10001:10001")
        self.assertFalse(hc["Privileged"])
        self.assertTrue(hc["ReadonlyRootfs"])
        self.assertEqual(hc["CapDrop"], ["ALL"])
        self.assertEqual(hc["NetworkMode"], "none")
        self.assertFalse(hc.get("Binds"))
        self.assertEqual([m["Type"] for m in c["Mounts"]], ["volume"])
        self.assertFalse(c["Mounts"][0]["RW"])

    def test_analysers_run_with_the_pinned_images(self):
        """The semgrep and gitleaks templates work with the pinned images, offline: semgrep with
        the bundled rules (copied into the volume at upload), gitleaks redacting what it finds."""
        # A made-up value in the shape of an AWS access key id (random letters, no account
        # behind it), assembled here so that the repository itself holds no key-shaped literal.
        fake_key = "AKIA" + "Z7VRSQ5QXHQ2XK4P"
        _, sb = self.sandbox({
            "src/run.js": b"const cp = require('child_process');\n"
                          b"function h(req, res) { cp.exec(req.query.cmd); }\nmodule.exports = h;\n",
            "config/key.txt": f"aws_secret = \"{fake_key}\"\n".encode(),
        })
        sem = self.step(sb, "semgrep")
        sem_out = self.output(sb, sem)
        st = self.finish(sb, sem, timeout=300)
        self.assertEqual(st["exit_code"], 0, st)
        report = json.loads(sem_out)
        # Local rules get their directory as an id prefix (work.rules.semgrep.css.js...).
        ids = [r["check_id"] for r in report["results"]]
        self.assertTrue(any(i.endswith("css.js.command-from-request") for i in ids), (ids, report.get("errors")))
        gl = self.step(sb, "gitleaks")
        gl_out = self.output(sb, gl)
        st = self.finish(sb, gl, timeout=300)
        self.assertEqual(st["exit_code"], 0, st)
        leaks = json.loads(gl_out)
        self.assertTrue(leaks, "gitleaks found nothing")
        self.assertNotIn(fake_key.encode(), gl_out, "gitleaks must redact")

    def test_trivy_database_update_and_offline_scan(self):
        """trivy_db_update fills css_trivy_db through css-egress (the only path to the internet);
        the trivy step then scans offline with the volume mounted read-only."""
        scan, sb = self.sandbox({
            "package-lock.json": json.dumps({
                "name": "fx", "version": "1.0.0", "lockfileVersion": 3, "requires": True,
                "packages": {"": {"name": "fx", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}},
                             "node_modules/lodash": {"version": "4.17.15"}}}).encode(),
            "package.json": b'{"name": "fx", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}}\n',
        })
        up = self.step(sb, "trivy_db_update")
        st = self.finish(sb, up, timeout=600)
        self.assertEqual(st["exit_code"], 0, st)
        tv = self.step(sb, "trivy")
        out = self.output(sb, tv)
        st = self.finish(sb, tv, timeout=300)
        self.assertEqual(st["exit_code"], 0, st)
        vulns = [v["VulnerabilityID"] for r in json.loads(out).get("Results", [])
                 for v in (r.get("Vulnerabilities") or [])]
        self.assertTrue(vulns, "lodash 4.17.15 has known vulnerabilities")
        c = self.container(scan, "trivy")
        self.assertEqual(c["HostConfig"]["NetworkMode"], "none")
        self.assertEqual({m["Destination"]: m["RW"] for m in c["Mounts"]}, {"/work": False, "/trivy": False})

    def test_osv_database_update_and_offline_scan(self):
        """osv_db_update fills css_osv_db through css-egress (one host only); the osv_scanner step
        then scans offline, network none, with the volume mounted read-only (ADR 0040)."""
        scan, sb = self.sandbox({
            "package-lock.json": json.dumps({
                "name": "fx", "version": "1.0.0", "lockfileVersion": 3, "requires": True,
                "packages": {"": {"name": "fx", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}},
                             "node_modules/lodash": {"version": "4.17.15"}}}).encode(),
            "package.json": b'{"name": "fx", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}}\n',
        })
        up = self.step(sb, "osv_db_update")
        st = self.finish(sb, up, timeout=900)
        self.assertEqual(st["exit_code"], 0, st)
        osv = self.step(sb, "osv_scanner")
        out = self.output(sb, osv)
        st = self.finish(sb, osv, timeout=300)
        self.assertIn(st["exit_code"], (0, 1), st)  # 1: vulnerabilities found
        ids = [v["id"] for r in json.loads(out).get("results", []) for p in r.get("packages", [])
               for v in p.get("vulnerabilities", [])]
        self.assertTrue(ids, "lodash 4.17.15 has known vulnerabilities")
        c = self.container(scan, "osv_scanner")
        self.assertEqual(c["HostConfig"]["NetworkMode"], "none")
        self.assertEqual({m["Destination"]: m["RW"] for m in c["Mounts"]}, {"/work": False, "/osv": False})

    def test_gosec_runs_offline_with_the_pinned_image(self):
        """The gosec template works offline (network none, GOPROXY=off) on a module without
        dependencies and reports a known rule (ADR 0040)."""
        scan, sb = self.sandbox({
            "go.mod": b"module example.com/fx\n\ngo 1.22\n",
            "main.go": b'package main\n\nimport (\n\t"database/sql"\n\t"net/http"\n)\n\n'
                       b"var db *sql.DB\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n"
                       b'\tdb.Query("SELECT * FROM t WHERE id = " + r.URL.Query().Get("id"))\n}\n\n'
                       b'func main() { http.HandleFunc("/", h); _ = http.ListenAndServe(":8080", nil) }\n',
        })
        g = self.step(sb, "gosec")
        out = self.output(sb, g)
        st = self.finish(sb, g, timeout=300)
        self.assertEqual(st["exit_code"], 0, st)
        rules = [i["rule_id"] for i in (json.loads(out).get("Issues") or [])]
        self.assertIn("G202", rules, out[:2000])  # SQL string concatenation
        c = self.container(scan, "gosec")
        self.assertEqual(c["HostConfig"]["NetworkMode"], "none")
        self.assertTrue(c["HostConfig"]["ReadonlyRootfs"])

    def test_install_goes_through_the_allow_list_and_build_gets_no_registry(self):
        """A real npm install through css-egress: allowed when registry.npmjs.org is on the step's
        list, refused when it is not; the build step sees the installed tree but no proxy
        credential of the install step and no registry token."""
        lock = {
            "name": "fx", "version": "1.0.0", "lockfileVersion": 3, "requires": True,
            "packages": {
                "": {"name": "fx", "version": "1.0.0", "dependencies": {"is-number": "7.0.0"}},
                "node_modules/is-number": {
                    "version": "7.0.0",
                    "resolved": "https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz",
                    "integrity": "sha512-41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng==",
                    "license": "MIT", "engines": {"node": ">=0.12.0"}}}}
        files = {"package.json": b'{"name": "fx", "version": "1.0.0", "dependencies": {"is-number": "7.0.0"}}\n',
                 "package-lock.json": json.dumps(lock).encode()}
        _, denied = self.sandbox(files)
        d = self.step(denied, "prepare_custom", {
            "command": "npm ci --fetch-retries=0 --fetch-timeout=20000", "egress_hosts": ["example.org"],
            "registries": []})
        st = self.finish(denied, d, timeout=300)
        self.assertNotEqual(st["exit_code"], 0, "npm must not reach a host that is not allowed")
        _, sb = self.sandbox(files)
        token = "npm_" + uuid.uuid4().hex
        p = self.step(sb, "prepare_node", {
            "package_manager": "npm", "ignore_scripts": True, "egress_hosts": ["registry.npmjs.org"],
            "registries": [{"kind": "npm", "url": "https://npm.registry.example.org/", "scope": "@acme",
                            "token": token}]})
        st = self.finish(sb, p, timeout=600)
        self.assertEqual(st["exit_code"], 0, st)
        self.assertNotIn(token, st["stderr_tail"])
        b = self.step(sb, "build_custom", {
            "command": "cat node_modules/is-number/package.json; env; ls -a /tmp/home $HOME 2>&1 || true",
            "egress_hosts": []})
        out = self.output(sb, b).decode()
        self.finish(sb, b)
        self.assertIn('"name": "is-number"', out)
        self.assertNotIn(token, out)
        self.assertNotIn("CSS_REGISTRY_TOKEN", out)
        self.assertNotIn(".npmrc", out)

    def test_concurrent_prepare_steps_cannot_reach_each_other(self):
        scan_a, a = self.sandbox({"README": b"a"})
        _, b = self.sandbox({"README": b"b"})
        server = ("node -e \"require('http').createServer((q, r) => r.end('hi')).listen(8080);"
                  " setTimeout(() => process.exit(0), 60000)\"")
        sa = self.step(a, "prepare_custom", {"command": server, "egress_hosts": [], "registries": []})

        def peer_ip():
            c = self.container(scan_a, "prepare_custom")
            nets = c["NetworkSettings"]["Networks"]
            return c["State"]["Running"] and nets.get(f"css-sbx-{scan_a}", {}).get("IPAddress")
        ip = wait_until("sandbox A running", peer_ip, timeout=120)
        probe = f"PEER={ip} node -e {shlex.quote(PROBE_JS)}"
        sb_ = self.step(b, "prepare_custom", {"command": probe, "egress_hosts": [], "registries": []})
        out = self.output(b, sb_).decode()
        self.finish(b, sb_)
        self.assertIn("PEER-UNREACHABLE", out)
        self.assertIn("DIRECT-UNREACHABLE", out)
        lines = out.split()
        self.assertEqual(lines.count("PROXY-403"), 2, out)  # IP literal and a host not allowed
        self.ok("POST", f"/v1/sandboxes/{a}/kill")
        self.finish(a, sa, timeout=60)

    def test_buffered_output_above_the_cap_is_truncated(self):
        _, sb = self.sandbox({"README": b"x"})
        sid = self.step(sb, "prepare_custom", {
            "command": "head -c 3000000 /dev/zero | tr '\\0' x", "egress_hosts": [], "registries": []})
        out = self.output(sb, sid)
        st = self.finish(sb, sid)
        self.assertEqual(len(out), 1024 * 1024)
        self.assertTrue(st["stdout_truncated"])

    def test_install_steps_cannot_alter_the_tree_the_analysers_read(self):
        """Design § 7.4: /work, /work/src and /work/rules are root-owned, so code run by an install
        or build step (uid 10001) can neither change, rename nor replace the pristine source or
        the bundled semgrep rules that index and the analysers read in parallel."""
        _, sb = self.sandbox({"src/app.ts": b"export const a = 1;\n"})
        attempts = " ; ".join(
            f"({cmd}) 2>/dev/null && echo DONE-{name} || echo REFUSED-{name}"
            for name, cmd in [
                ("write-src", "echo x >> /work/src/src/app.ts"),
                ("new-src", "touch /work/src/new.ts"),
                ("rename-src", "mv /work/src /work/src-old"),
                ("rules", "touch /work/rules/semgrep/x.yaml"),
                ("rename-rules", "mv /work/rules /work/rules-old"),
                ("work-root", "mkdir /work/other"),
            ])
        for step in ("prepare_custom", "build_custom"):
            params = {"command": attempts, "egress_hosts": []}
            if step == "prepare_custom":
                params["registries"] = []
            sid = self.step(sb, step, params)
            out = self.output(sb, sid).decode()
            self.assertEqual(self.finish(sb, sid)["exit_code"], 0, out)
            self.assertNotIn("DONE-", out, f"{step}: {out}")
            self.assertEqual(out.count("REFUSED-"), 6, f"{step}: {out}")

    def test_test_file_endpoint(self):
        _, sb = self.sandbox({"src/app/a.ts": b"x", "src/link": ("symlink", "/etc")})
        # The test file goes into /work/build, which the install step fills (design § 13).
        prep = self.step(sb, "prepare_custom", {"command": "true", "egress_hosts": [], "registries": []})
        self.assertEqual(self.finish(sb, prep)["exit_code"], 0)
        name = "css_proof_0a1b2c3d.test.ts"
        for q in (f"relative_dir=..&file_name={name}", f"relative_dir=src/app&file_name=evil.test.ts",
                  f"relative_dir=src/link&file_name={name}", f"relative_dir=src/app&file_name=../{name}"):
            status, data = self.req("PUT", f"/v1/sandboxes/{sb}/files?{q}", b"test()", "application/octet-stream")
            self.assertEqual(status, 400, f"{q}: {data!r}")
        self.ok("PUT", f"/v1/sandboxes/{sb}/files?relative_dir=src/app&file_name={name}", b"test()",
                "application/octet-stream")
        # A real isolated test run (§ 13): node --test, no network, the fresh proof nonce.
        js = "css_proof_9z8y7x6w.test.js"
        body = (b"require('node:test')('proof', () => { console.log('NONCE-' + process.env.CSS_PROOF_NONCE); });\n")
        self.ok("PUT", f"/v1/sandboxes/{sb}/files?relative_dir=src/app&file_name={js}", body,
                "application/octet-stream")
        started = self.ok("POST", f"/v1/sandboxes/{sb}/steps", {"step": "test_run_node", "params": {
            "relative_dir": "src/app", "file_name": js, "framework": "node_test"}})
        self.assertRegex(started["proof_nonce"], r"^[0-9a-f]{32}$")
        out = self.output(sb, started["step_id"]).decode()
        st = self.finish(sb, started["step_id"], timeout=180)
        self.assertEqual(st["exit_code"], 0, (st, out))
        self.assertIn("NONCE-" + started["proof_nonce"], out)

    def test_worker_cannot_reach_docker_and_egress_needs_a_registration(self):
        probe = (f"(exec 3<>/dev/tcp/{self.socket_proxy}/2375) 2>/dev/null && echo DOCKER || echo NODOCKER;"
                 f"exec 3<>/dev/tcp/{self.egress}/3128;"
                 "printf 'CONNECT registry.npmjs.org:443 HTTP/1.1\\r\\nHost: x\\r\\n"
                 "Proxy-Authorization: Basic Zm9vOmJhcg==\\r\\n\\r\\n' >&3; head -c 12 <&3")
        p = sh("docker", "exec", self.client, "bash", "-c", probe, check=False, timeout=60)
        self.assertIn("NODOCKER", p.stdout)
        self.assertIn("407", p.stdout, "an unregistered credential must be refused")
        on_socket = json.loads(sh("docker", "network", "inspect", f"{SBX}-sock").stdout)[0]["Containers"]
        self.assertEqual({c["Name"] for c in on_socket.values()}, {self.broker, self.socket_proxy})


# --- runtime: PostgreSQL roles and hardening --------------------------------------------------

SQLX_TABLE = """CREATE TABLE IF NOT EXISTS _sqlx_migrations (
    version BIGINT PRIMARY KEY, description TEXT NOT NULL,
    installed_on TIMESTAMPTZ NOT NULL DEFAULT now(), success BOOLEAN NOT NULL,
    checksum BYTEA NOT NULL, execution_time BIGINT NOT NULL);"""


def parse_privileges(text):
    """`"SELECT, UPDATE (a, b)"` -> `{"SELECT": None, "UPDATE": frozenset({"a", "b"})}`."""
    out, rest = {}, text.strip()
    while rest:
        word = re.match(r"[A-Z]+", rest).group(0)
        rest = rest[len(word):].lstrip()
        cols = None
        if rest.startswith("("):
            close = rest.index(")")
            cols = frozenset(c.strip() for c in rest[1:close].split(","))
            rest = rest[close + 1:].lstrip()
        out[word] = cols
        rest = rest.lstrip(",").lstrip()
    return out


class Database(unittest.TestCase):
    """data-1 and frontend-deploy-8 against postgres started with compose's own settings."""

    def setUp(self):
        self.d = Docker()
        self.net = self.d.network("db")

    def tearDown(self):
        self.d.cleanup()

    def start_postgres(self, name, admin_user):
        pg = service("postgres")
        env = ["-e", f"POSTGRES_USER={admin_user}", "-e", "POSTGRES_DB=scanner",
               "-e", f"POSTGRES_PASSWORD={PASSWORDS['POSTGRES_PASSWORD']}",
               "-e", "POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256"]
        vol = self.d.volume(f"{name}-data")
        c = self.d.run(name, "--network", self.net, "--network-alias", "postgres", *hardening_flags(pg),
                       *env, "-v", f"{vol}:/var/lib/postgresql/data", "--shm-size", "128m", pg["image"])
        hc = pg["healthcheck"]["test"]
        self.assertEqual(hc[0], "CMD-SHELL")
        wait_until("postgres healthy (compose health check)",
                   lambda: sh("docker", "exec", c, "sh", "-c", hc[1].replace("$$", "$"), check=False).returncode == 0
                   and sh("docker", "exec", c, "pg_isready", "-h", "127.0.0.1", check=False).returncode == 0,
                   timeout=90)
        time.sleep(1)
        return c

    def run_db_roles(self, admin_user):
        roles = service("db-roles")
        env = []
        for k, v in roles["environment"].items():
            if k == "PGUSER":
                v = admin_user
            env += ["-e", f"{k}={v}"]
        p = sh("docker", "run", "--rm", "--network", self.net, *hardening_flags(roles), *env,
               "-v", f"{ROOT}/deploy/postgres/db-roles.sh:/db-roles.sh:ro",
               roles["image"], *roles["command"], check=False)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def psql(self, pg, user, sql, password=None):
        """Runs SQL over TCP (scram) as `user`; returns (ok, output)."""
        pw = password or {"scanner_owner": PASSWORDS["DB_OWNER_PASSWORD"],
                          "scanner_app": PASSWORDS["DB_APP_PASSWORD"],
                          "scanner_worker": PASSWORDS["DB_WORKER_PASSWORD"]}.get(user, PASSWORDS["POSTGRES_PASSWORD"])
        p = sh("docker", "exec", "-i", "-e", f"PGPASSWORD={pw}", pg, "psql", "-X", "-q", "-At",
               "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1", "-U", user, "-d", "scanner",
               check=False, input=sql)
        return p.returncode == 0, (p.stdout + p.stderr).strip()

    def migrate(self, pg, user, before=None, after=None):
        """Applies the migrations (optionally only those named before `before` or from `after`
        on), recording them like sqlx does."""
        if after is None:
            ok, out = self.psql(pg, user, SQLX_TABLE)
            self.assertTrue(ok, out)
        for name in sorted(os.listdir(os.path.join(ROOT, "migrations"))):
            if not name.endswith(".sql"):
                continue
            if (before is not None and name >= before) or (after is not None and name < after):
                continue
            with open(os.path.join(ROOT, "migrations", name)) as f:
                sql = f.read()
            ok, out = self.psql(pg, user, "BEGIN;\n" + sql + "\nCOMMIT;\n")
            self.assertTrue(ok, f"{name} as {user}: {out}")
            ok, out = self.psql(pg, user, f"INSERT INTO _sqlx_migrations VALUES "
                                f"({name.split('_')[0]}, '{name}', now(), true, '\\x00', 0);")
            self.assertTrue(ok, out)

    def assert_least_privilege(self, pg):
        ok, out = self.psql(pg, "scanner_app",
                            "SELECT string_agg(rolname || '=' || rolsuper, ',' ORDER BY rolname) FROM pg_roles "
                            "WHERE rolname LIKE 'scanner\\_%';")
        self.assertTrue(ok, out)
        self.assertEqual(out, "scanner_app=false,scanner_owner=false,scanner_worker=false")

        # The application: data yes, audit log append-only by privilege, no superuser switches.
        ok, out = self.psql(pg, "scanner_app",
                            "INSERT INTO audit_log (actor_kind, action) VALUES ('cli', 'test.entry');"
                            "SELECT count(*) > 0 FROM audit_log; SELECT count(*) >= 0 FROM users;"
                            "UPDATE users SET display_name = display_name WHERE false;")
        self.assertTrue(ok, out)
        for sql in ("UPDATE audit_log SET action = 'x.y'",
                    "DELETE FROM audit_log",
                    "TRUNCATE audit_log",
                    "ALTER TABLE audit_log DISABLE TRIGGER USER",
                    "SET session_replication_role = replica",
                    "COPY (SELECT 1) TO PROGRAM 'id'",
                    "SELECT * FROM _sqlx_migrations",
                    "CREATE TABLE app_owned (x int)",
                    "DROP TABLE jobs",
                    # Stage 2: append-only and worker-written tables.
                    "UPDATE llm_calls SET outcome = outcome",
                    "UPDATE finding_events SET data = data",
                    "INSERT INTO scan_tasks (scan_id, kind) VALUES (gen_random_uuid(), 'hunt')",
                    "UPDATE scans SET status = status"):
            ok, out = self.psql(pg, "scanner_app", sql + ";")
            self.assertFalse(ok, f"scanner_app could run: {sql}")
            self.assertRegex(out, r"permission denied|must be owner|must be superuser|"
                             r"not allowed|only superuser", f"{sql}: {out}")
        ok, out = self.psql(pg, "scanner_app",
                            "BEGIN; SET LOCAL session_replication_role = replica; DELETE FROM audit_log; COMMIT;")
        self.assertFalse(ok, out)
        ok, out = self.psql(pg, "scanner_app", "SELECT count(*) > 0 FROM audit_log WHERE action = 'test.entry';")
        self.assertEqual((ok, out), (True, "t"), "the audit entries must survive")

        # The worker (stage 2, docs/design/stage2.md § 3.9): jobs, scan data, no user data.
        ok, out = self.psql(pg, "scanner_worker", "SELECT count(*) FROM jobs; UPDATE jobs SET attempts = attempts WHERE false;"
                            "INSERT INTO audit_log (actor_kind, action) VALUES ('system', 'worker.entry') RETURNING id;")
        self.assertTrue(ok, out)
        for sql in ("SELECT * FROM users", "SELECT * FROM totp_credentials", "SELECT * FROM audit_log",
                    "UPDATE secrets SET key_id = key_id", "DELETE FROM jobs", "DELETE FROM finding_events",
                    "UPDATE audit_log SET action = 'x.y'"):
            ok, out = self.psql(pg, "scanner_worker", sql + ";")
            self.assertFalse(ok, f"scanner_worker could run: {sql}")
        # Row-level security: the worker reads the GitHub, LLM and private registry tokens (ADR
        # 0038 D9), never the TOTP seeds.
        ok, out = self.psql(pg, "scanner_owner",
                            "INSERT INTO secrets (purpose, key_id, ciphertext) VALUES "
                            "('totp_seed', 'deploytest', decode(repeat('ab', 48), 'hex')), "
                            "('github_token', 'deploytest', decode(repeat('ab', 48), 'hex')), "
                            "('registry_token', 'deploytest', decode(repeat('ab', 48), 'hex'));")
        self.assertTrue(ok, out)
        ok, out = self.psql(pg, "scanner_worker",
                            "SELECT string_agg(DISTINCT purpose, ',' ORDER BY purpose) FROM secrets WHERE key_id = 'deploytest';")
        self.assertEqual((ok, out), (True, "github_token,registry_token"))
        ok, out = self.psql(pg, "scanner_app", "SELECT count(*) FROM secrets WHERE key_id = 'deploytest';")
        self.assertEqual((ok, out), (True, "3"))
        ok, out = self.psql(pg, "scanner_owner", "DELETE FROM secrets WHERE key_id = 'deploytest';")
        self.assertTrue(ok, out)
        # The worker cannot approve a threat model (trigger, D2).
        ok, out = self.psql(pg, "scanner_owner",
                            "INSERT INTO projects (slug, name, repo_url) VALUES "
                            "('deploytest', 'Deploy test', 'https://github.com/acme/deploytest') RETURNING id;")
        self.assertTrue(ok, out)
        project = out.splitlines()[-1]
        ok, out = self.psql(pg, "scanner_worker",
                            "INSERT INTO threat_model_versions (project_id, version_no, status, origin, content, content_hash) "
                            f"VALUES ('{project}', 1, 'approved', 'mapping', '{{}}', repeat('a', 64));")
        self.assertFalse(ok, "scanner_worker could insert an approved threat model")
        self.assertIn("may only insert proposed threat model versions", out)
        ok, out = self.psql(pg, "scanner_owner", f"DELETE FROM projects WHERE id = '{project}';")
        self.assertTrue(ok, out)
        self.assert_privilege_matrix(pg)

        # The migrator owns everything but is no superuser either.
        ok, out = self.psql(pg, "scanner_owner",
                            "SELECT count(*) FROM pg_tables WHERE schemaname = 'public' AND tableowner <> 'scanner_owner';")
        self.assertEqual((ok, out), (True, "0"))
        for sql in ("SET session_replication_role = replica", "COPY (SELECT 1) TO PROGRAM 'id'"):
            ok, out = self.psql(pg, "scanner_owner", sql + ";")
            self.assertFalse(ok, f"scanner_owner could run: {sql}")

    def assert_privilege_matrix(self, pg):
        """Effective table and column privileges equal deploy/tests/expected_privileges.json."""
        with open(os.path.join(ROOT, "deploy", "tests", "expected_privileges.json")) as f:
            expected = json.load(f)
        sql = """
            SELECT r.rolname || '|' || c.relname || '|' || p.priv || '|' ||
                   CASE WHEN has_table_privilege(r.rolname, c.oid, p.priv) THEN '*'
                        ELSE coalesce((SELECT string_agg(a.attname, ',' ORDER BY a.attname) FROM pg_attribute a
                                        WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                                          AND p.priv IN ('SELECT', 'INSERT', 'UPDATE', 'REFERENCES')
                                          AND has_column_privilege(r.rolname, c.oid, a.attnum, p.priv)), '') END
              FROM pg_roles r
              CROSS JOIN pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
              CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER']) AS p(priv)
             WHERE r.rolname IN ('scanner_app', 'scanner_worker') AND c.relkind IN ('r', 'p');"""
        ok, out = self.psql(pg, "scanner_owner", sql)
        self.assertTrue(ok, out)
        got = {}
        for line in out.splitlines():
            role, table, priv, cols = line.split("|")
            entry = got.setdefault(role, {}).setdefault(table, {})
            if cols == "*":
                entry[priv] = None
            elif cols:
                entry[priv] = frozenset(cols.split(","))
        problems = []
        for role in ("scanner_app", "scanner_worker"):
            want = {t: parse_privileges(v) for t, v in expected[role].items()}
            for table in sorted(set(want) | set(got.get(role, {}))):
                w, g = want.get(table), got.get(role, {}).get(table, {})
                if w != g:
                    problems.append(f"{role} on {table}: expected {w}, got {g}")
        self.assertEqual(problems, [])

    def test_fresh_install(self):
        admin = service("postgres")["environment"]["POSTGRES_USER"]
        self.assertNotIn(admin, ROLES)
        pg = self.start_postgres("pg-fresh", admin)
        # Read-only image filesystem, no capabilities beyond the entrypoint's five.
        p = sh("docker", "exec", pg, "sh", "-c", "touch /usr/local/x", check=False)
        self.assertNotEqual(p.returncode, 0, "the image filesystem must be read-only")
        caps = sh("docker", "exec", pg, "sh", "-c", "grep CapBnd /proc/1/status").stdout.split()[-1]
        self.assertEqual(int(caps, 16) & ~(1 << 0 | 1 << 1 | 1 << 3 | 1 << 6 | 1 << 7), 0, f"CapBnd {caps}")
        self.run_db_roles(admin)
        self.migrate(pg, "scanner_owner")
        # Even without the db-grants run the migration alone gives the right privileges ...
        self.assert_least_privilege(pg)
        # ... and db-grants (the same script after the migrations; every start) keeps them.
        self.run_db_roles(admin)
        self.assert_least_privilege(pg)
        # A privilege widened by hand, or the stage-1 defaults ("DML for scanner_app on every new
        # table"), never survive the next run: the script narrows, it does not only add.
        ok, out = self.psql(pg, "scanner_owner",
                            "GRANT DELETE, TRUNCATE ON findings, finding_events, llm_calls TO scanner_app;"
                            "GRANT SELECT ON users, totp_credentials TO scanner_worker;"
                            "GRANT UPDATE ON secrets, llm_connectors TO scanner_worker;"
                            "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO scanner_app, scanner_worker;"
                            "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO scanner_app;")
        self.assertTrue(ok, out)
        self.run_db_roles(admin)
        self.assert_least_privilege(pg)
        ok, out = self.psql(pg, "scanner_owner",
                            "SELECT count(*) FROM pg_default_acl d, aclexplode(d.defaclacl) a "
                            "WHERE a.grantee IN ('scanner_app'::regrole, 'scanner_worker'::regrole);")
        self.assertEqual((ok, out), (True, "0"), "default privileges must not grant the services anything")

    def test_upgrade_from_stage_1_in_deployment_order(self):
        """An installed stage 1 (roles, stage-1 schema, grants) upgraded the way compose starts
        it: db-roles with the new script while the stage-2 migrations are still pending (a
        column-level grant names columns those migrations add, e.g. projects.repo_visibility),
        then the migrations, then db-grants. The result equals expected_privileges.json."""
        admin = service("postgres")["environment"]["POSTGRES_USER"]
        pg = self.start_postgres("pg-stage1", admin)
        self.run_db_roles(admin)
        self.migrate(pg, "scanner_owner", before="20261220")
        self.run_db_roles(admin)
        ok, out = self.psql(pg, "scanner_owner",
                            "SELECT count(*) FROM pg_attribute WHERE attrelid = 'projects'::regclass "
                            "AND attname = 'repo_visibility';")
        self.assertEqual((ok, out), (True, "0"), "the fixture must start before stage 2")
        # The upgrade: db-roles, migrate, db-grants (compose's order of one-shot services).
        self.run_db_roles(admin)
        self.migrate(pg, "scanner_owner", after="20261220")
        self.run_db_roles(admin)
        self.assert_privilege_matrix(pg)
        self.assert_least_privilege(pg)

    def test_upgrade_of_a_single_superuser_install(self):
        # Before the role split everything ran as the superuser "scanner", which owned all tables.
        pg = self.start_postgres("pg-upgrade", "scanner")
        self.migrate(pg, "scanner")
        ok, out = self.psql(pg, "scanner", "INSERT INTO audit_log (actor_kind, action) VALUES ('cli', 'old.entry');")
        self.assertTrue(ok, out)
        self.run_db_roles("scanner")
        self.assert_least_privilege(pg)


if __name__ == "__main__":
    unittest.main(verbosity=2)
