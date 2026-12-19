#!/usr/bin/env bash
# Tests of the supply-chain order in build-web.sh (ADR 0010), offline:
#   1. the 7-day/yanked checks of both pinned lockfiles run BEFORE `nsh package` compiles anything;
#   2. `nsh package` runs with scripts/locked-cargo first on PATH;
#   3. that wrapper makes cargo refuse to re-resolve a lockfile that does not satisfy the
#      workspace (instead of resolving, downloading and building), and tolerates a caller that
#      already passes --locked.
# Run: scripts/test_build_web.sh
set -euo pipefail
cd "$(dirname "$0")/.."
fail() { echo "FAIL: $*"; exit 1; }

script=scripts/build-web.sh
line_of() { grep -n -- "$1" "$script" | head -1 | cut -d: -f1; }
pkg=$(line_of 'nsh package --target web')
[[ -n "$pkg" ]] || fail "build-web.sh does not run nsh package"
for lock in nsh-runner.Cargo.lock 'check-lock-age.py Cargo.lock'; do
  at=$(line_of "check-lock-age.py.*${lock#check-lock-age.py }")
  [[ -n "$at" && "$at" -lt "$pkg" ]] || fail "the age check of ${lock#check-lock-age.py } must run before nsh package (line $pkg)"
done
grep -q 'PATH="$PWD/scripts/locked-cargo:$PATH" nsh package' "$script" \
  || fail "nsh package must run with scripts/locked-cargo first on PATH"
echo "ok: checks before the build, nsh package behind the --locked wrapper"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/app/src" "$tmp/dep/src"
printf '[package]\nname = "dep"\nversion = "0.1.0"\nedition = "2021"\n' >"$tmp/dep/Cargo.toml"
: >"$tmp/dep/src/lib.rs"
printf '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n[workspace]\n' >"$tmp/app/Cargo.toml"
: >"$tmp/app/src/lib.rs"
# A lockfile that satisfies the workspace...
(cd "$tmp/app" && cargo generate-lockfile --offline -q)
cp "$tmp/app/Cargo.lock" "$tmp/stale.lock"
# ...then the workspace changes (a new dependency), so that lock is stale.
printf '[dependencies]\ndep = { path = "../dep" }\n' >>"$tmp/app/Cargo.toml"

export LOCKED_CARGO_REAL
LOCKED_CARGO_REAL="$(command -v cargo)"
wrapped="$PWD/scripts/locked-cargo/cargo"
if (cd "$tmp/app" && "$wrapped" build --offline -q) >"$tmp/out" 2>&1; then
  fail "the wrapper let cargo re-resolve a stale lockfile"
fi
grep -q -- "--locked" "$tmp/out" || { cat "$tmp/out"; fail "cargo failed for another reason"; }
if [[ -d "$tmp/app/target/debug/deps" ]] && [[ -n "$(ls -A "$tmp/app/target/debug/deps")" ]]; then
  fail "something was compiled"
fi
cmp -s "$tmp/stale.lock" "$tmp/app/Cargo.lock" || fail "the lockfile was rewritten"
echo "ok: a stale lockfile fails before anything is built"

(cd "$tmp/app" && "$LOCKED_CARGO_REAL" generate-lockfile --offline -q)
(cd "$tmp/app" && "$wrapped" --locked metadata --offline --format-version 1 >/dev/null) \
  || fail "the wrapper must accept a caller's own --locked"
(cd "$tmp/app" && "$wrapped" build --offline -q) || fail "a matching lockfile must build"
echo "ok: a matching lockfile builds; a caller's own --locked is kept once"
echo "all build-web.sh order tests passed"
