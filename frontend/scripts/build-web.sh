#!/usr/bin/env bash
# Builds the web bundle into .nsh/out/CodeSecurityScan with the pinned toolchain.
#
# `nsh package` resolves its own Cargo workspace in .nsh/rust-describe (runner crates for every
# platform + this crate, ~640 packages) and would pick the newest crates.io versions. ADR 0010:
# nothing younger than 7 days (or yanked) may be downloaded, let alone have its build scripts and
# proc-macros run, so the order is:
#   1. vet the inputs: the 7-day/yanked check of both pinned lockfiles (Cargo.lock and
#      nsh-runner.Cargo.lock), and `cargo metadata --locked` of the app, BEFORE anything compiles;
#   2. seed .nsh/rust-describe with nsh-runner.Cargo.lock and run `nsh package` with every cargo
#      call forced to `--locked` (scripts/locked-cargo/cargo): if the seed does not satisfy the
#      generated workspace, cargo fails instead of resolving and building newer crates;
#   3. afterwards, check again that no registry package moved away from the pin.
# To change the runner pins on purpose, see frontend/README.md ("Updating the runner lockfile").
set -euo pipefail
cd "$(dirname "$0")/.."

NSH_VERSION=0.10.1
WASM_BINDGEN_VERSION=0.2.129

TOOLS="$PWD/.tools/bin"
# llvm-ar for cc-rs (zstd-sys) when targeting wasm32: rustup's llvm-tools component.
LLVM_TOOLS="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin"
export PATH="$TOOLS:$LLVM_TOOLS:$PATH"

command -v nsh >/dev/null || { echo "nsh missing: cargo install nsh-cli --version $NSH_VERSION --locked --root .tools"; exit 1; }
nsh --version | grep -q " $NSH_VERSION " || { echo "nsh must be $NSH_VERSION (found: $(nsh --version))"; exit 1; }
command -v wasm-bindgen >/dev/null || { echo "wasm-bindgen missing: cargo install wasm-bindgen-cli --version $WASM_BINDGEN_VERSION --locked --root .tools"; exit 1; }
wasm-bindgen --version | grep -q " $WASM_BINDGEN_VERSION" || { echo "wasm-bindgen CLI must be $WASM_BINDGEN_VERSION (found: $(wasm-bindgen --version))"; exit 1; }
command -v llvm-ar >/dev/null || { echo "llvm-ar missing: rustup component add llvm-tools"; exit 1; }

# 1. Vet the inputs before anything is downloaded or compiled.
python3 -I scripts/check-lock-age.py nsh-runner.Cargo.lock 7 "${LOCK_AGE_DATE:-2026-12-18}"
python3 -I scripts/check-lock-age.py Cargo.lock 7 "${LOCK_AGE_DATE:-2026-12-18}"
# The app's own lockfile must already be pinned: never let the build resolve it.
cargo metadata --locked --format-version 1 >/dev/null

# 2. Build with the vetted pins only.
mkdir -p .nsh/rust-describe
cp nsh-runner.Cargo.lock .nsh/rust-describe/Cargo.lock
export LOCKED_CARGO_REAL
LOCKED_CARGO_REAL="$(command -v cargo)"
if ! PATH="$PWD/scripts/locked-cargo:$PATH" nsh package --target web "$@"; then
  echo "nsh package failed. If cargo said it cannot update the lock file because --locked was"
  echo "passed, nsh-runner.Cargo.lock does not match the generated workspace any more: see"
  echo "frontend/README.md, \"Updating the runner lockfile\" (nothing new was downloaded or built)."
  exit 1
fi

# 3. Registry packages of the generated lockfile must equal the pinned ones (only the generated
# workspace's own path crates may differ). With --locked this cannot fail; it guards against a
# cargo call that bypassed the wrapper.
registry_pins() {
  python3 -I - "$1" <<'EOF'
import sys, tomllib
lock = tomllib.load(open(sys.argv[1], "rb"))
for p in sorted(lock.get("package", []), key=lambda p: (p["name"], p["version"])):
    if p.get("source", "").startswith("registry+"):
        print(f'{p["name"]} {p["version"]}')
EOF
}
if ! diff <(registry_pins nsh-runner.Cargo.lock) <(registry_pins .nsh/rust-describe/Cargo.lock); then
  echo "The build changed registry packages of the runner lockfile (diff above: < pinned, > built)."
  echo "See frontend/README.md, \"Updating the runner lockfile\"."
  exit 1
fi

