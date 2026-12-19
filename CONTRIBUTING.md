# Contributing

This is an early, experimental project. Issues and pull requests are welcome, but expect change.

- Licence: contributions are accepted under the Apache License 2.0 (see `LICENSE`).
- Language: English only in code, comments, commit messages and docs.
- Dependencies: follow [ADR 0010](docs/adr/0010-dependency-policy.md) (versions at least 7 days
  old, exact pins, committed lockfiles) and check the licence is compatible with Apache-2.0.
- Do not copy code or text (including prompts) from projects under copyleft licences such as
  AGPL or GPL; permissive sources only, with their notices kept ([ADR 0015](docs/adr/0015-apache-license-public-repository.md)).
- Never edit an existing file in `migrations/`; add a new migration.
- Significant decisions get an ADR in `docs/adr/`. Behaviour changes update the docs in the same
  pull request.
- Before opening a pull request: `cargo fmt --check`, `cargo clippy --workspace --all-targets
  --locked -- -D warnings`, `cargo test --workspace --locked`; for the web UI, in `web/`:
  `pnpm install --frozen-lockfile`, `pnpm typecheck`, `pnpm lint` (Biome: lint, format, import order; `pnpm format` applies fixes), `pnpm test`, `pnpm build`;
  for deployment changes `python3 -I deploy/tests/test_deploy.py`.
- npm packages: pnpm only, exact versions, at least 7 days old (enforced by `minimumReleaseAge`
  in `web/pnpm-workspace.yaml`); dependency build scripts only for packages named in
  `allowBuilds`.
- Report vulnerabilities privately, see [`SECURITY.md`](SECURITY.md).
