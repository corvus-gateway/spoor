## What does this change?

<!-- A sentence or two is enough. Link the issue if there is one (e.g. "Fixes #12"). -->

## Tests

<!-- How was it tested? New and changed checks need unit tests with both a malicious and a
     benign example (internal/checktest), and should pass `make fp-test` (clean debian, ubuntu,
     rocky and alma images must give no suspicious or malicious findings). -->

- [ ] `make lint test` passes
- [ ] Tests added or updated for the change

## False positives

<!-- For checks and heuristics: which normal software could trigger this (packages, cloud
     images, control panels, configuration tools), and how is it kept quiet? Write "n/a" when
     nothing that spoor reports changes. -->

<!-- Each commit needs a sign-off (`git commit -s`): it states that you have the right to
     contribute the change under the project's license (Developer Certificate of Origin,
     https://developercertificate.org/). The "dco" check lists commits without one. -->
