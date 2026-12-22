//! `scanctl doctor` (`docs/design/stage2.md` § 23; work package WP3): checks the scan broker,
//! the sandbox images by digest, the trivy and osv-scanner database ages and the connectors'
//! last test. Run it
//! where the worker runs (`docker compose exec worker scanctl doctor`): it uses the worker's
//! `BROKER_URL`, `BROKER_TOKEN_FILE` and, when set, `DATABASE_URL`.
//!
//! Prints one `OK` / `WARN` / `FAIL` line per check; exits non-zero when any check fails.

use std::time::Duration;

use anyhow::{Context as _, bail};
use serde_json::Value;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const TIMEOUT: Duration = Duration::from_secs(15);
/// The trivy DB is refreshed daily (§ 13); older than this is a warning, much older a failure.
const TRIVY_WARN_HOURS: i64 = 48;
const TRIVY_FAIL_HOURS: i64 = 7 * 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub level: Level,
    pub name: String,
    pub detail: String,
}

fn check(level: Level, name: &str, detail: impl Into<String>) -> Check {
    Check {
        level,
        name: name.into(),
        detail: detail.into(),
    }
}

/// Called from the synchronous command dispatch inside the CLI's multi-threaded runtime.
pub fn run() -> anyhow::Result<()> {
    let checks =
        tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(collect()));
    let mut worst = Level::Ok;
    for c in &checks {
        let tag = match c.level {
            Level::Ok => "OK  ",
            Level::Warn => "WARN",
            Level::Fail => "FAIL",
        };
        println!("{tag} {:<22} {}", c.name, c.detail);
        worst = worst.max(c.level);
    }
    if worst == Level::Fail {
        bail!("scanctl doctor: at least one check failed");
    }
    Ok(())
}

async fn collect() -> Vec<Check> {
    let mut out = Vec::new();
    let url = std::env::var("BROKER_URL").unwrap_or_else(|_| "http://scan-broker:8090".into());
    let token_file =
        std::env::var("BROKER_TOKEN_FILE").unwrap_or_else(|_| "/run/secrets/broker_token".into());
    match broker_report(&url, &token_file).await {
        Ok(report) => out.extend(evaluate_report(&report, time::OffsetDateTime::now_utc())),
        Err(e) => out.push(check(Level::Fail, "broker", format!("{url}: {e:#}"))),
    }
    out.extend(connectors().await);
    out
}

async fn broker_report(url: &str, token_file: &str) -> anyhow::Result<Value> {
    let token = tokio::fs::read_to_string(token_file)
        .await
        .with_context(|| format!("reading BROKER_TOKEN_FILE {token_file}"))?;
    let token = token.trim();
    let (status, body) = get(url, "/v1/doctor", Some(token)).await?;
    if status == 401 {
        bail!("the broker refused the token (BROKER_TOKEN_FILE differs from the broker's)");
    }
    if status != 200 {
        bail!(
            "HTTP {status}: {}",
            String::from_utf8_lossy(&body)
                .chars()
                .take(300)
                .collect::<String>()
        );
    }
    serde_json::from_slice(&body).context("broker doctor report is not JSON")
}

/// A minimal HTTP/1.0 GET over plain TCP: the broker is only reachable on the internal
/// `sandbox_ctl` network and speaks plain HTTP (§ 7.2).
async fn get(base: &str, path: &str, token: Option<&str>) -> anyhow::Result<(u16, Vec<u8>)> {
    let rest = base
        .strip_prefix("http://")
        .context("BROKER_URL must start with http://")?;
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        bail!("BROKER_URL has no usable host");
    }
    let addr = if authority
        .rsplit_once(':')
        .is_some_and(|(_, p)| p.parse::<u16>().is_ok())
    {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    let fut = async {
        let mut s = tokio::net::TcpStream::connect(&addr)
            .await
            .with_context(|| format!("connecting to {addr}"))?;
        let mut req =
            format!("GET {path} HTTP/1.0\r\nHost: {authority}\r\nAccept: application/json\r\n");
        if let Some(t) = token {
            req.push_str(&format!("Authorization: Bearer {t}\r\n"));
        }
        req.push_str("\r\n");
        s.write_all(req.as_bytes()).await?;
        let mut buf = Vec::new();
        s.take(16 * 1024 * 1024).read_to_end(&mut buf).await?;
        parse_response(&buf)
    };
    tokio::time::timeout(TIMEOUT, fut)
        .await
        .context("timed out")?
}

fn parse_response(buf: &[u8]) -> anyhow::Result<(u16, Vec<u8>)> {
    let end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("malformed HTTP response")?;
    let head = std::str::from_utf8(&buf[..end]).context("malformed HTTP response")?;
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .context("malformed HTTP status line")?;
    Ok((status, buf[end + 4..].to_vec()))
}

/// Turns the broker's `/v1/doctor` report into checks.
pub fn evaluate_report(r: &Value, now: time::OffsetDateTime) -> Vec<Check> {
    let mut out = Vec::new();
    out.push(check(Level::Ok, "broker", "reachable, token accepted"));
    out.push(if r["docker"] == true {
        check(Level::Ok, "docker", "reachable through the socket proxy")
    } else {
        check(
            Level::Fail,
            "docker",
            "the broker cannot reach Docker (docker-socket-proxy)",
        )
    });
    out.push(if r["egress"] == true {
        check(Level::Ok, "css-egress", "control API healthy")
    } else {
        check(
            Level::Fail,
            "css-egress",
            "control API unreachable (install/build steps cannot run)",
        )
    });
    let images = r["images"].as_array().cloned().unwrap_or_default();
    if images.is_empty() {
        out.push(check(
            Level::Fail,
            "images",
            "the broker reported no images",
        ));
    }
    for img in images {
        let role = img["role"].as_str().unwrap_or("?");
        let reference = img["ref"].as_str().unwrap_or("?");
        let name = format!("image {role}");
        out.push(if img["usable"] == true {
            let id = img["id"].as_str().unwrap_or_default();
            let short = id
                .strip_prefix("sha256:")
                .unwrap_or(id)
                .chars()
                .take(12)
                .collect::<String>();
            check(Level::Ok, &name, format!("{reference} ({short})"))
        } else if img["present"] == true {
            check(
                Level::Fail,
                &name,
                format!("{reference} present but not usable"),
            )
        } else if img["local"] == true {
            check(
                Level::Fail,
                &name,
                format!("{reference} missing: docker compose build indexer-image"),
            )
        } else {
            check(
                Level::Fail,
                &name,
                format!("{reference} missing: the broker could not pull it"),
            )
        });
    }
    out.push(trivy(&r["trivy_db"], now));
    out.push(osv(&r["osv_db"], now));
    out.push(match r["runtime"].as_str() {
        Some(rt) => check(Level::Ok, "runtime", rt.to_string()),
        None => check(
            Level::Warn,
            "runtime",
            "runc (gVisor not configured, docs/deployment.md)",
        ),
    });
    out
}

fn trivy(meta: &Value, now: time::OffsetDateTime) -> Check {
    let Some(updated) = meta
        .get("DownloadedAt")
        .or_else(|| meta.get("UpdatedAt"))
        .and_then(Value::as_str)
    else {
        return check(
            Level::Warn,
            "trivy DB",
            "not downloaded yet (the daily update job fetches it)",
        );
    };
    let Ok(at) =
        time::OffsetDateTime::parse(updated, &time::format_description::well_known::Rfc3339)
    else {
        return check(
            Level::Warn,
            "trivy DB",
            format!("unreadable timestamp {updated:?}"),
        );
    };
    let hours = (now - at).whole_hours();
    let detail = format!("downloaded {hours} h ago");
    if hours >= TRIVY_FAIL_HOURS {
        check(Level::Fail, "trivy DB", detail)
    } else if hours >= TRIVY_WARN_HOURS {
        check(Level::Warn, "trivy DB", detail)
    } else {
        check(Level::Ok, "trivy DB", detail)
    }
}

/// The ecosystems the daily `maintenance.osv_db` job downloads (broker `OSV_DB_UPDATE`).
const OSV_ECOSYSTEMS: [&str; 9] = [
    "npm",
    "Go",
    "crates.io",
    "PyPI",
    "Maven",
    "Packagist",
    "RubyGems",
    "NuGet",
    "SwiftURL",
];

/// The osv-scanner database (refreshed daily like trivy's, ADR 0040): the age of its oldest
/// ecosystem archive, with the trivy thresholds; a missing ecosystem is a warning.
fn osv(meta: &Value, now: time::OffsetDateTime) -> Check {
    const NAME: &str = "osv-scanner DB";
    let Some(map) = meta.as_object().filter(|m| !m.is_empty()) else {
        return check(
            Level::Warn,
            NAME,
            "not downloaded yet (the daily update job fetches it; until then only trivy reports \
             vulnerable dependencies)",
        );
    };
    let oldest = map.values().filter_map(Value::as_i64).min();
    let Some(oldest) = oldest.and_then(|t| time::OffsetDateTime::from_unix_timestamp(t).ok())
    else {
        return check(Level::Warn, NAME, "unreadable database state");
    };
    let missing: Vec<&str> = OSV_ECOSYSTEMS
        .iter()
        .copied()
        .filter(|e| !map.contains_key(*e))
        .collect();
    let hours = (now - oldest).whole_hours();
    let mut detail = format!(
        "{} of {} ecosystems, oldest downloaded {hours} h ago",
        OSV_ECOSYSTEMS.len() - missing.len(),
        OSV_ECOSYSTEMS.len()
    );
    if !missing.is_empty() {
        detail.push_str(&format!("; missing: {}", missing.join(", ")));
    }
    if hours >= TRIVY_FAIL_HOURS {
        check(Level::Fail, NAME, detail)
    } else if hours >= TRIVY_WARN_HOURS || !missing.is_empty() {
        check(Level::Warn, NAME, detail)
    } else {
        check(Level::Ok, NAME, detail)
    }
}

async fn connectors() -> Vec<Check> {
    if std::env::var("DATABASE_URL").map_or(true, |v| v.is_empty()) {
        return vec![check(
            Level::Warn,
            "connectors",
            "DATABASE_URL not set; skipped",
        )];
    }
    match connector_rows().await {
        Ok(rows) => evaluate_connectors(&rows),
        Err(e) => vec![check(Level::Fail, "connectors", format!("{e:#}"))],
    }
}

/// (name, last test status, tested at) of the enabled connectors.
type Row = (String, String, Option<time::OffsetDateTime>);

async fn connector_rows() -> anyhow::Result<Vec<Row>> {
    let cfg = app_core::config::DatabaseConfig::from_env()?;
    let pool = tokio::time::timeout(TIMEOUT, app_core::db::connect(&cfg))
        .await
        .context("database timed out")?
        .context("connecting to PostgreSQL")?;
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT name, last_test_status, last_tested_at FROM llm_connectors WHERE enabled ORDER BY lower(name)",
    )
    .fetch_all(&pool)
    .await
    .context("reading llm_connectors")?;
    pool.close().await;
    Ok(rows)
}

pub fn evaluate_connectors(rows: &[Row]) -> Vec<Check> {
    if rows.is_empty() {
        return vec![check(
            Level::Warn,
            "connectors",
            "no enabled LLM connector (scans cannot run their agents)",
        )];
    }
    rows.iter()
        .map(|(name, status, at)| {
            let name = format!("connector {name}");
            let when = at
                .map(|t| t.date().to_string())
                .unwrap_or_else(|| "never".into());
            match status.as_str() {
                "ok" => check(Level::Ok, &name, format!("last test ok ({when})")),
                "failed" => check(Level::Fail, &name, format!("last test failed ({when})")),
                _ => check(Level::Warn, &name, "never tested"),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn now() -> time::OffsetDateTime {
        time::OffsetDateTime::parse(
            "2026-12-20T12:00:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap()
    }

    #[test]
    fn a_healthy_report_has_no_failures() {
        let r = json!({
            "docker": true, "egress": true, "runtime": "runsc", "max_volume_bytes": 1,
            "images": [{"role": "indexer", "ref": "code-security-scan/indexer:local", "local": true,
                        "present": true, "usable": true, "id": "sha256:abcdef0123456789"}],
            "trivy_db": {"DownloadedAt": "2026-12-20T03:00:00.123456Z"},
            "osv_db": OSV_ECOSYSTEMS.iter().map(|e| ((*e).to_owned(), json!(now().unix_timestamp() - 3600))).collect::<serde_json::Map<_, _>>()
        });
        let c = evaluate_report(&r, now());
        assert!(c.iter().all(|c| c.level == Level::Ok), "{c:?}");
        assert!(c.iter().any(|c| c.detail.contains("abcdef012345")));
    }

    #[test]
    fn missing_pieces_fail_or_warn() {
        let r = json!({
            "docker": false, "egress": false, "runtime": null,
            "images": [{"role": "indexer", "ref": "x", "local": true, "present": false, "usable": false},
                       {"role": "node", "ref": "y", "local": false, "present": false, "usable": false}],
            "trivy_db": null
        });
        let c = evaluate_report(&r, now());
        let level = |n: &str| c.iter().find(|c| c.name == n).unwrap().level;
        assert_eq!(level("docker"), Level::Fail);
        assert_eq!(level("css-egress"), Level::Fail);
        assert_eq!(level("image indexer"), Level::Fail);
        assert_eq!(level("image node"), Level::Fail);
        assert_eq!(level("trivy DB"), Level::Warn);
        assert_eq!(level("osv-scanner DB"), Level::Warn);
        assert_eq!(level("runtime"), Level::Warn);
        assert_eq!(
            evaluate_report(&json!({"images": []}), now())[3].level,
            Level::Fail
        );
    }

    #[test]
    fn trivy_age_thresholds() {
        let at = |h: i64| json!({"UpdatedAt": (now() - time::Duration::hours(h)).format(&time::format_description::well_known::Rfc3339).unwrap()});
        assert_eq!(trivy(&at(1), now()).level, Level::Ok);
        assert_eq!(trivy(&at(50), now()).level, Level::Warn);
        assert_eq!(trivy(&at(8 * 24), now()).level, Level::Fail);
        assert_eq!(
            trivy(&json!({"UpdatedAt": "yesterday"}), now()).level,
            Level::Warn
        );
    }

    #[test]
    fn osv_database_state() {
        let at = |h: i64| now().unix_timestamp() - h * 3600;
        let all = |h: i64| {
            Value::Object(
                OSV_ECOSYSTEMS
                    .iter()
                    .map(|e| ((*e).to_owned(), json!(at(h))))
                    .collect(),
            )
        };
        assert_eq!(osv(&all(1), now()).level, Level::Ok);
        assert_eq!(osv(&all(50), now()).level, Level::Warn);
        assert_eq!(osv(&all(8 * 24), now()).level, Level::Fail);
        assert_eq!(osv(&json!({}), now()).level, Level::Warn);
        assert_eq!(osv(&Value::Null, now()).level, Level::Warn);
        let partial = osv(&json!({"npm": at(1)}), now());
        assert_eq!(partial.level, Level::Warn);
        assert!(partial.detail.contains("missing: Go"), "{}", partial.detail);
        // One stale ecosystem decides.
        let mut m = all(1);
        m["Go"] = json!(at(8 * 24));
        assert_eq!(osv(&m, now()).level, Level::Fail);
    }

    #[test]
    fn connector_results() {
        assert_eq!(evaluate_connectors(&[])[0].level, Level::Warn);
        let rows = vec![
            ("a".to_string(), "ok".to_string(), Some(now())),
            ("b".to_string(), "failed".to_string(), Some(now())),
            ("c".to_string(), "untested".to_string(), None),
        ];
        let c = evaluate_connectors(&rows);
        assert_eq!(
            c.iter().map(|c| c.level).collect::<Vec<_>>(),
            vec![Level::Ok, Level::Fail, Level::Warn]
        );
    }

    #[test]
    fn http_responses_are_parsed() {
        let (s, b) = parse_response(b"HTTP/1.1 401 Unauthorized\r\nX: y\r\n\r\n{\"a\":1}").unwrap();
        assert_eq!((s, b.as_slice()), (401, &b"{\"a\":1}"[..]));
        assert!(parse_response(b"garbage").is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn broker_report_is_fetched_with_the_token() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = if req.contains("Authorization: Bearer tok\r\n")
                && req.starts_with("GET /v1/doctor ")
            {
                "HTTP/1.0 200 OK\r\n\r\n{\"docker\":true}"
            } else {
                "HTTP/1.0 401 Unauthorized\r\n\r\n"
            };
            s.write_all(body.as_bytes()).await.unwrap();
        });
        let dir = std::env::temp_dir().join(format!("css-doctor-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("t");
        std::fs::write(&f, "tok\n").unwrap();
        let r = broker_report(&format!("http://{addr}"), f.to_str().unwrap())
            .await
            .unwrap();
        assert_eq!(r["docker"], true);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
