#!/usr/bin/env python3
"""Deployment tests: docker-compose.yml invariants and runtime checks in throwaway containers.

Run from anywhere (needs Docker and curl; pulls nothing that compose does not already pin):

    python3 -I deploy/tests/test_deploy.py              # everything
    python3 -I deploy/tests/test_deploy.py Static       # only the docker compose config checks
    python3 -I deploy/tests/test_deploy.py Proxy Database Health

Every container, network and volume it starts is named css-deploytest-<pid>-* and removed at the
end. Environment: COMPOSE_FILE_UNDER_TEST overrides the compose file (to show a check failing on
an older version), BACKEND_IMAGE the image whose bash runs the API health check
(default code-security-scan/backend:local).
"""
import json
import os
import re
import shutil
import subprocess
import sys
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
            with open(os.path.join(tmp, "secrets", "master_key"), "w") as f:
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

    def test_worker_has_no_master_key_and_no_internet(self):
        """frontend-deploy-7 / data-1: stage-1 worker: database only, no key."""
        w = service("worker")
        self.assertEqual(set(w["networks"]), {"db"})
        self.assertFalse(w.get("secrets"), "worker must not mount the master key")
        self.assertNotIn("MASTER_KEY_FILE", w["environment"])
        self.assertEqual(w["environment"].get("MASTER_KEY"), "")
        self.assertTrue(compose_config()["networks"]["db"].get("internal"))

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
        """Mock server and its test hooks never reach the production image."""
        with open(os.path.join(ROOT, "deploy/frontend.Dockerfile")) as f:
            dockerfile = f.read()
        self.assertNotRegex(dockerfile, r"(?m)^COPY\s+frontend/?\s+\S+\s*$", "copy only the app's own inputs")
        for line in re.findall(r"(?m)^COPY\s.*$", dockerfile):
            self.assertNotIn("mock", line)
            self.assertNotRegex(line, r"\se2e|scripts/?\s", "no e2e scripts (mock test hooks) in the image")
        self.assertIn("__mock", dockerfile, "the build must reject a bundle that mentions the mock hooks")
        with open(os.path.join(ROOT, ".dockerignore")) as f:
            self.assertIn("frontend/mock-server", f.read())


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
        with open(os.path.join(srv, "app.0123abcdef.js"), "w") as f:
            f.write("// asset")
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
        for path in ("/", "/login", "/projects/42", "/index.html"):
            status, h, body = self.curl(path)
            self.assertEqual(status, 200, path)
            self.assertIn("<title>app</title>", body, path)
            self.assertEqual(h.get("cache-control"), "no-cache", f"{path}: {h}")

    def test_frontend_liveness_endpoint(self):
        self.assertEqual(self.curl("/healthz")[0], 200)

    def test_hashed_assets_are_immutable(self):
        status, h, _ = self.curl("/app.0123abcdef.js")
        self.assertEqual(status, 200)
        self.assertEqual(h.get("cache-control"), "public, max-age=31536000, immutable")

    def test_client_request_id_is_replaced(self):
        """frontend-deploy-6: a client's X-Request-Id never reaches the API."""
        forged = "forged-request-id-of-someone-else"
        status, _, body = self.curl("/api/v1/echo-request-id", f"X-Request-Id: {forged}")
        self.assertEqual(status, 200)
        self.assertNotIn(forged, body)
        self.assertRegex(body.strip(), r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
        _, _, other = self.curl("/api/v1/echo-request-id")
        self.assertNotEqual(body.strip(), other.strip(), "each request gets its own id")


# --- runtime: the built frontend image -----------------------------------------------------------


class FrontendImage(unittest.TestCase):
    """The production frontend image: no mock server, no test hooks, correct caching."""

    def test_image(self):
        image = service("frontend")["image"]
        if sh("docker", "image", "inspect", image, check=False).returncode != 0:
            self.skipTest(f"{image} not built")
        p = sh("docker", "run", "--rm", "--entrypoint", "sh", image, "-c",
               "find / -xdev -iname '*mock*' 2>/dev/null; grep -rl -e __mock -e css-mock-server /srv /etc/caddy",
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
            asset = sh("docker", "exec", c, "sh", "-c", "cd /srv && ls nsh.*.wasm | head -1").stdout.strip()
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


# --- runtime: PostgreSQL roles and hardening --------------------------------------------------

SQLX_TABLE = """CREATE TABLE IF NOT EXISTS _sqlx_migrations (
    version BIGINT PRIMARY KEY, description TEXT NOT NULL,
    installed_on TIMESTAMPTZ NOT NULL DEFAULT now(), success BOOLEAN NOT NULL,
    checksum BYTEA NOT NULL, execution_time BIGINT NOT NULL);"""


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

    def migrate(self, pg, user):
        ok, out = self.psql(pg, user, SQLX_TABLE)
        self.assertTrue(ok, out)
        for name in sorted(os.listdir(os.path.join(ROOT, "migrations"))):
            if not name.endswith(".sql"):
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
                    "DROP TABLE jobs"):
            ok, out = self.psql(pg, "scanner_app", sql + ";")
            self.assertFalse(ok, f"scanner_app could run: {sql}")
            self.assertRegex(out, r"permission denied|must be owner|must be superuser|"
                             r"not allowed|only superuser", f"{sql}: {out}")
        ok, out = self.psql(pg, "scanner_app",
                            "BEGIN; SET LOCAL session_replication_role = replica; DELETE FROM audit_log; COMMIT;")
        self.assertFalse(ok, out)
        ok, out = self.psql(pg, "scanner_app", "SELECT count(*) > 0 FROM audit_log WHERE action = 'test.entry';")
        self.assertEqual((ok, out), (True, "t"), "the audit entries must survive")

        # The worker: the jobs table only.
        ok, out = self.psql(pg, "scanner_worker", "SELECT count(*) FROM jobs; UPDATE jobs SET attempts = attempts WHERE false;")
        self.assertTrue(ok, out)
        for sql in ("SELECT * FROM users", "SELECT * FROM secrets", "SELECT * FROM audit_log",
                    "INSERT INTO audit_log (actor_kind, action) VALUES ('cli', 'x.y')", "DELETE FROM jobs"):
            ok, out = self.psql(pg, "scanner_worker", sql + ";")
            self.assertFalse(ok, f"scanner_worker could run: {sql}")

        # The migrator owns everything but is no superuser either.
        ok, out = self.psql(pg, "scanner_owner",
                            "SELECT count(*) FROM pg_tables WHERE schemaname = 'public' AND tableowner <> 'scanner_owner';")
        self.assertEqual((ok, out), (True, "0"))
        for sql in ("SET session_replication_role = replica", "COPY (SELECT 1) TO PROGRAM 'id'"):
            ok, out = self.psql(pg, "scanner_owner", sql + ";")
            self.assertFalse(ok, f"scanner_owner could run: {sql}")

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
