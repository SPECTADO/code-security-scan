#!/usr/bin/env python3
"""Fail if any crates.io package in a Cargo.lock was published less than N days ago, or is yanked.

Usage: python3 -I scripts/check-lock-age.py <Cargo.lock> [min_days=7] [today=YYYY-MM-DD]
Queries https://crates.io/api/v1/crates/<name>/<version> (one request per package, cached in
scripts/.crate-dates.json, or in $LOCK_AGE_CACHE). The publication date never changes and is
cached for good; the yanked flag can change and is asked again when the cached answer is older
than $LOCK_AGE_YANK_TTL_DAYS days (default 7, by the real clock).

Exceptions (ADR 0010, "Exceptions"): packages matching an entry of EXCEPTIONS at exactly the
listed version are reported as "EXCEPTION" and do not fail the check. Set LOCK_AGE_STRICT=1 to
ignore the exceptions.
"""
import datetime
import fnmatch
import json
import os
import sys
import time
import tomllib
import urllib.request

lock_path = sys.argv[1]
min_days = int(sys.argv[2]) if len(sys.argv) > 2 else 7
today = (
    datetime.date.fromisoformat(sys.argv[3])
    if len(sys.argv) > 3
    else datetime.date.today()
)
cache_path = os.environ.get("LOCK_AGE_CACHE") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), ".crate-dates.json"
)
cache = json.load(open(cache_path)) if os.path.exists(cache_path) else {}
real_today = datetime.date.today()
yank_ttl = int(os.environ.get("LOCK_AGE_YANK_TTL_DAYS", "7"))

# NSH 0.10.1 by explicit user decision of 2026-12-18 (ADR 0002, ADR 0010), plus what it pins
# exactly: nsh-js 0.10.1 requires quickjs-jit / quickjs-jit-stdlib "=0.15.1" (2026-12-17), which
# pull in the other quickjs-jit-* crates of the same release.
EXCEPTIONS = [
    ("nsh-*", "0.10.1"),
    ("quickjs-jit", "0.15.1"),
    ("quickjs-jit-*", "0.15.1"),
]
strict = os.environ.get("LOCK_AGE_STRICT") == "1"


def excepted(name, version):
    return not strict and any(
        fnmatch.fnmatchcase(name, pattern) and version == pinned for pattern, pinned in EXCEPTIONS
    )


with open(lock_path, "rb") as f:
    lock = tomllib.load(f)

def fresh(entry):
    """A cache entry that answers both questions (old entries hold only the date)."""
    if not isinstance(entry, dict) or "yanked" not in entry:
        return False
    checked = datetime.date.fromisoformat(entry.get("checked", "1970-01-01"))
    return (real_today - checked).days < yank_ttl


def lookup(name, version):
    req = urllib.request.Request(
        f"https://crates.io/api/v1/crates/{name}/{version}",
        headers={"User-Agent": "lock-age-check"},
    )
    with urllib.request.urlopen(req) as r:
        v = json.load(r)["version"]
    time.sleep(0.05)
    return {
        "created": v["created_at"][:10],
        "yanked": bool(v["yanked"]),
        "checked": real_today.isoformat(),
    }


bad = []
allowed = []
yanked = []
for pkg in lock.get("package", []):
    src = pkg.get("source", "")
    if not src.startswith("registry+"):
        continue
    key = f"{pkg['name']}@{pkg['version']}"
    if not fresh(cache.get(key)):
        cache[key] = lookup(pkg["name"], pkg["version"])
    entry = cache[key]
    if entry["yanked"]:
        # No exception covers a yanked release: pin another version.
        yanked.append((key, entry["created"]))
    published = datetime.date.fromisoformat(entry["created"])
    if (today - published).days < min_days:
        if excepted(pkg["name"], pkg["version"]):
            allowed.append((key, entry["created"]))
        else:
            bad.append((key, entry["created"]))

json.dump(cache, open(cache_path, "w"), indent=0, sort_keys=True)
for key, date in allowed:
    print(f"EXCEPTION: {key} published {date} (ADR 0010 exception)")
for key, date in bad:
    print(f"TOO NEW: {key} published {date}")
for key, date in yanked:
    print(f"YANKED: {key} (published {date}) is yanked on crates.io; pin a non-yanked version")
print(
    f"checked {lock_path}: {len(bad)} package(s) younger than {min_days} days"
    f" outside the exceptions, {len(allowed)} excepted, {len(yanked)} yanked"
)

if (bad or yanked) and os.environ.get("FIX") == "1":
    # Move each offender (too new or yanked) to the newest non-yanked version old
    # enough (`cargo update --precise` in the lockfile's directory). Re-run the
    # check afterwards: a change can pull in other packages.
    import subprocess

    cutoff = today - datetime.timedelta(days=min_days)
    for key, _ in bad + yanked:
        name, version = key.split("@", 1)
        req = urllib.request.Request(
            f"https://crates.io/api/v1/crates/{name}/versions",
            headers={"User-Agent": "lock-age-check"},
        )
        with urllib.request.urlopen(req) as r:
            versions = json.load(r)["versions"]
        major = version.split(".")[0] if not version.startswith("0.") else ".".join(version.split(".")[:2])
        candidates = [
            v["num"]
            for v in versions
            if not v["yanked"]
            and datetime.date.fromisoformat(v["created_at"][:10]) <= cutoff
            and v["num"].startswith(major + ".")
            and "-" not in v["num"].split("+")[0]
        ]
        if not candidates:
            print(f"NO OLD-ENOUGH VERSION for {key}")
            continue
        print(f"re-pinning {key} -> {candidates[0]}")
        subprocess.run(
            ["cargo", "update", "-p", key, "--precise", candidates[0]],
            cwd=os.path.dirname(os.path.abspath(lock_path)),
            check=False,
        )
sys.exit(1 if bad or yanked else 0)
