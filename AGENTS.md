# controlplane-identity

Standing operating rules live in [FyberLabs/infra/AGENTS.md](https://github.com/FyberLabs/infra/blob/main/AGENTS.md). Public roadmap, architecture, and design context are in [hyperme-sh/docs](https://github.com/hyperme-sh/docs) (including the [v0+ design paper](https://github.com/hyperme-sh/docs/blob/main/design/v0-plus-design-paper.md)).

## Identity development

Read README.md and docs/identity.md. Runtime code is in `src/controlplane_identity`. Public module contracts are in `contracts/identity.json`. The controlplane-core package owns the `api.*` module aliases.

Run `bash scripts/check-package.sh`. Source and fresh external-wheel tests must pass; wheel runtime files must match source. Keep authentication scope, token handling and wallet proof behavior unchanged when editing packaging or CI. Service configuration and legacy-alias integration require consumer suites.

CI uses ubuntu-24.04, exact action SHAs, read-only `contents` by default, and no deployment credentials. Keep internal migration planning and supporting documentation in hypermesh-docs.

## Package publication permission boundary

Source and package validation use the private debrunner runner policy and read-only `contents`. If a separate hosted package-publication job is added, it may use `contents: write` and `actions: read` on disposable `ubuntu-24.04` workers solely through the exact-pinned shared package publisher, and must not check out or execute this repository's code, install its packages, or receive private dependency or deployment credentials.

Chris approved a dedicated automated Git tag job on 2027-01-02 for #74 so consumers can use versioned Identity sources. Only the `tag` job in `.github/workflows/package.yml` may use `contents: write` directly for this purpose. Run it on a fresh hosted `ubuntu-24.04` worker after successful package qualification on a push to this repository’s main branch. It may only create the next patch tag for the qualified commit. No checkout, repository code execution, tag replacement, package installation, registry access or deployment credentials.

## GHCR consumer image

Main CI qualifies a non-root library consumer image at `ghcr.io/hyperme-sh/controlplane-identity/runtime`. When the push commit is the current `main` tip, CI publishes `:latest` and an immutable `sha-<full-git-revision>` tag for the qualified build. Details: `docs/publication/README.md`, `scripts/publish_container.py`, `.github/workflows/ghcr-test.yml`.