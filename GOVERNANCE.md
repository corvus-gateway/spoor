# Governance

spoor is a small project with a single maintainer today. This document describes how decisions
are made, who does what, and how the project keeps going if the maintainer is unavailable.

## Roles

| Role | Who | Responsibilities |
|---|---|---|
| **Maintainer** | [moonjikwang](https://github.com/moonjikwang) (Jikwang Moon) | Sets direction and the [roadmap](ROADMAP.md); reviews and merges pull requests; cuts releases; handles security reports ([SECURITY.md](SECURITY.md)); enforces the [Code of Conduct](CODE_OF_CONDUCT.md); owns the GitHub organization, the GHCR image and the npm packages |
| **Contributor** | Anyone who opens an issue or a pull request | Follows [CONTRIBUTING.md](CONTRIBUTING.md) and the Code of Conduct |

A contributor who has made several good contributions over time may be invited to become a
maintainer with write access. New maintainers are added by the existing maintainers and listed
here. Finding a second maintainer is a goal for 1.0.

## Decisions

- Everyday changes are decided in issues and pull requests. Every change, including the
  maintainer's own, reaches `main` through a pull request with passing CI.
- Larger changes (a new kind of check, changes to grades, the JSON output, the baseline or
  alert behaviour) start as an issue so that users can comment before code is written.
- The maintainer makes the final decision. When a choice trades detection against false
  positives, fewer false positives wins.

## Releases

Releases follow semantic versioning; before 1.0, minor versions may change behaviour, and the
release notes say how. Releases are built and signed by GitHub Actions (keyless cosign
signature of `checksums.txt`, signed container image, SBOMs and build provenance). Release
notes list user-visible changes and credit the people who reported false positives and
security issues, unless they ask not to be named.

## Continuity

If the maintainer is unavailable, the project must still be able to publish a fix:

- The source, the issue tracker, the container image (GHCR) and the release workflow all live
  in the `corvus-gateway` GitHub organization. Releases are signed with keyless Sigstore
  signing, so publishing a release needs no personal key or machine.
- The only long-lived secret is the npm publishing token, kept as a repository secret.
- The project is licensed under Apache-2.0, so anyone can fork and continue it.

## Changes to this document

Changes to governance are made through a pull request.
