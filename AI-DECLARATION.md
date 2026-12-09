# AI declaration

spoor is developed with the help of an AI coding assistant, [Claude](https://www.anthropic.com/claude)
by Anthropic, used through Claude Code. Commits it worked on carry a `Co-Authored-By: Claude`
trailer, so its involvement is visible in the history. This page says where AI is used, how
much, and how its work is checked. The structure follows
[ai-declaration.md](https://ai-declaration.md/).

## Where AI is used

| Area | Involvement | What that means here |
|---|---|---|
| Design | Pair | Scope, product rules (false positives matter more than extra detections, never call a server "clean", never change the scanned system) and priorities are set by the maintainer. The design, the check list and the grading rules were worked out together and written down before the code. |
| Implementation | Generated | The maintainer describes the change; the assistant writes most of the code, including the checks; the maintainer reviews and corrects it before it is merged. |
| Testing | Generated | Unit tests, the fake file system used by check tests and the integration tests are mostly written by the assistant, to cases the maintainer asks for. Check tests use the real default files of the supported distributions. |
| Documentation | Generated | The README, its Korean version, the check pages and `docs/` are drafted by the assistant and edited by the maintainer. |
| Review | Pair | The maintainer reviews every pull request. Adversarial reviews by several AI agents (looking for false positives, evasions and security problems in spoor itself) are used in addition, and their findings become fixes and tests. |
| Deployment | Generated | CI, the release workflow (signing, SBOMs, provenance), packages, the npm launcher and the install scripts were written by the assistant and checked by the maintainer. |

Levels: *Hint* (AI suggests, a person does the work), *Assisted* (AI does part, a person most),
*Pair* (about half each), *Generated* (a person directs and reviews, AI writes it).

## How changes are checked

AI-written code is held to the same bar as any other code. Nothing reaches `main` directly, the
maintainer's own changes included:

- Every change is a pull request that must pass the required checks: gofmt, go vet, Go tests
  with the race detector, govulncheck, shellcheck, static builds for amd64 and arm64, and
  smoke tests of the `.deb`/`.rpm` packages, the npm packages and the install scripts.
- An **integration test** runs spoor on clean Debian 12, Ubuntu 24.04, Rocky Linux 9 and
  AlmaLinux 9 containers, with and without a typical server package set. Any Suspicious or
  Known malicious finding on these, or too many Needs review findings, fails the build. The
  same test plants harmless stand-ins of common intrusion traces and fails if a check misses
  one. It also runs weekly, because the distribution images change.
- CodeQL runs on every pull request; the OpenSSF Scorecard runs on `main` and on a schedule.
- The code base gets adversarial reviews by multiple AI agents, each told to
  break one part (find false positives on real software, hide a trace from a check, make spoor
  write outside its own files or leak a secret). Confirmed findings are fixed with a regression
  test.
- Releases are built in CI and signed (cosign, keyless), with SBOMs and build provenance, so you
  can verify that a download was built from this repository (see the README).

## Contributions

Contributions written with AI help are welcome under the same rules: open a pull request, make
the checks pass, sign off your commits, and say in the description if AI wrote a significant
part. You are responsible for code you submit, however it was written. See
[CONTRIBUTING.md](CONTRIBUTING.md).

Questions about this page are welcome in the
[issues](https://github.com/corvus-gateway/spoor/issues).
