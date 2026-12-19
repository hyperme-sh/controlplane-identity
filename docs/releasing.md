# Releasing controlplane-identity

This repository has no package or wheel distribution. The prepared GHCR library image is tagged `:latest` and `sha-<revision>` on main; consuming services publish their own container images per shared infra rules.

Pull-request version policy still checks the declared version line. The owner version policy also runs on tag pushes. The former package release-channel workflow has been removed.

Public container publication and the remaining Apache repositories are tracked in [FyberLabs/infra#993](https://github.com/FyberLabs/infra/issues/993).
