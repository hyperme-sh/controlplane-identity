# Release compatibility

This component's declared release line is **0.15**. Owner CI checks
the tracked version policy on pull requests, main updates and tag pushes.
Patch versions advance independently and preserve the accepted package contract.

Use the immutable version tag to identify a release and the whole-artifact digest
to verify the published bytes. See [Releasing](releasing.md) for GHCR tagging on main.

Spanopticon consumes published component artifacts in its own [release and
qualification flow](https://github.com/hyperme-sh/spanopticon/blob/main/docs/releases.md).

Standing collaboration and release rules: [FyberLabs/infra/AGENTS.md](https://github.com/FyberLabs/infra/blob/main/AGENTS.md).

## Artifact qualification

Package CI runs the session, import and wallet tests against the source, installed wheel and wheel rebuilt from the source distribution. Service configuration and live provider qualification belong to the consumers.

The archived release record preserves the original source revision and published asset digests. [Historical provenance](https://github.com/hyperme-sh/controlplane-identity/blob/3245089c92a87203c5d7759c6f0ed769e6b4c785/releases/accepted/provenance.json)
