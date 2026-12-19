#!/usr/bin/env python3
"""Tests of check-lock-age.py, offline (a prepared cache answers every lookup).

Run: python3 -I scripts/test_check_lock_age.py
"""
import datetime
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "check-lock-age.py")
TODAY = datetime.date.today().isoformat()
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def run(packages, cache, min_days=7, date="2026-12-19", env=None):
    with tempfile.TemporaryDirectory() as tmp:
        lock = os.path.join(tmp, "Cargo.lock")
        with open(lock, "w") as f:
            f.write("version = 4\n")
            for name, version in packages:
                f.write(f'\n[[package]]\nname = "{name}"\nversion = "{version}"\nsource = "{REGISTRY}"\n')
            f.write('\n[[package]]\nname = "local-crate"\nversion = "0.1.0"\n')
        cache_path = os.path.join(tmp, "cache.json")
        with open(cache_path, "w") as f:
            json.dump(cache, f)
        full_env = dict(os.environ, LOCK_AGE_CACHE=cache_path, LOCK_AGE_STRICT="")
        full_env.update(env or {})
        p = subprocess.run(
            [sys.executable, "-I", SCRIPT, lock, str(min_days), date],
            capture_output=True,
            text=True,
            env=full_env,
            timeout=60,
        )
        return p.returncode, p.stdout + p.stderr


def entry(created, yanked=False):
    return {"created": created, "yanked": yanked, "checked": TODAY}


class CheckLockAge(unittest.TestCase):
    def test_old_enough_and_not_yanked_passes(self):
        code, out = run([("serde", "1.0.230")], {"serde@1.0.230": entry("2026-12-08")})
        self.assertEqual(code, 0, out)

    def test_yanked_release_fails_even_when_old(self):
        # serde/serde_core 1.0.229 (2026-07-18) were yanked: pinning them must fail the check.
        code, out = run(
            [("serde", "1.0.229"), ("serde_core", "1.0.229")],
            {
                "serde@1.0.229": entry("2026-07-18", yanked=True),
                "serde_core@1.0.229": entry("2026-07-18", yanked=True),
            },
        )
        self.assertEqual(code, 1, out)
        self.assertIn("YANKED: serde@1.0.229", out)
        self.assertIn("YANKED: serde_core@1.0.229", out)

    def test_too_new_fails(self):
        code, out = run([("serde", "1.0.230")], {"serde@1.0.230": entry("2026-12-15")})
        self.assertEqual(code, 1, out)
        self.assertIn("TOO NEW: serde@1.0.230", out)

    def test_nsh_exception_applies_but_not_to_yanked(self):
        code, out = run([("nsh-core", "0.10.1")], {"nsh-core@0.10.1": entry("2026-12-18")})
        self.assertEqual(code, 0, out)
        self.assertIn("EXCEPTION: nsh-core@0.10.1", out)
        code, out = run([("nsh-core", "0.10.1")], {"nsh-core@0.10.1": entry("2026-12-18", yanked=True)})
        self.assertEqual(code, 1, out)
        code, out = run(
            [("nsh-core", "0.10.1")],
            {"nsh-core@0.10.1": entry("2026-12-18")},
            env={"LOCK_AGE_STRICT": "1"},
        )
        self.assertEqual(code, 1, out)

    def test_the_committed_lockfiles_pin_no_yanked_serde(self):
        # The repository's lockfiles themselves (a regression guard for the yanked 1.0.229 pins).
        import tomllib

        for rel in ("../Cargo.lock", "../nsh-runner.Cargo.lock", "../mock-server/Cargo.lock"):
            with open(os.path.join(HERE, rel), "rb") as f:
                lock = tomllib.load(f)
            for p in lock.get("package", []):
                if p["name"] in ("serde", "serde_core", "serde_derive"):
                    self.assertNotEqual(p["version"], "1.0.229", f"{rel} pins yanked {p['name']} 1.0.229")


if __name__ == "__main__":
    unittest.main(verbosity=2)
