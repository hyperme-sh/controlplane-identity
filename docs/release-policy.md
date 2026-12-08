# Release compatibility

This component's declared release line is **0.15**. Owner CI checks
the tracked version policy on pull requests, main updates and tag pushes.
Patch versions advance independently and preserve the accepted package contract.

Use the immutable version tag to identify a release and the whole-artifact digest
to verify the published bytes. See [Releasing](releasing.md) for this repository's
publication channels.

Spanopticon consumes published component artifacts in its own [release and
qualification flow](https://github.com/hyperme-sh/spanopticon/blob/main/docs/releases.md).

Do not add required reviewers, branch protections, approval rulesets, environment
approvals, CODEOWNERS approval requirements, or release/deployment approval gates
unless the user explicitly requests that specific change. This includes production
releases. Automated tests and advisory reviews are welcome; human approval
prerequisites are not. GitHub plan upgrades are not release-adoption prerequisites.

## Artifact qualification

Package CI runs the session, import and wallet tests against the source, installed wheel and wheel rebuilt from the source distribution. Service configuration and live provider qualification belong to the consumers.

The archived release record preserves the original source revision and published asset digests. [Historical provenance](https://github.com/hyperme-sh/controlplane-identity/blob/3245089c92a87203c5d7759c6f0ed769e6b4c785/releases/accepted/provenance.json)
