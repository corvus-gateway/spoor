#!/bin/sh
# Checks that every commit in a range carries a Developer Certificate of Origin sign-off
# (https://developercertificate.org/): a "Signed-off-by: Name <email>" trailer whose email is
# the commit author's (or committer's) email. See CONTRIBUTING.md.
#
#   .github/scripts/dco-check.sh <base>..<head>      e.g. origin/main..HEAD
#
# Skipped: merge commits (GitHub's "Update branch") and commits authored by bots ("name[bot]").
# Exit status 1 lists the commits that need a sign-off and how to add one.
set -eu

range=${1:?usage: dco-check.sh <base>..<head>}
missing=0
total=0

for c in $(git rev-list --no-merges "$range"); do
  author=$(git log -1 --format='%an' "$c")
  case "$author" in *"[bot]") continue ;; esac
  total=$((total + 1))
  ae=$(git log -1 --format='%ae' "$c" | tr '[:upper:]' '[:lower:]')
  ce=$(git log -1 --format='%ce' "$c" | tr '[:upper:]' '[:lower:]')
  ok=0
  # one "Name <email>" per line; the trailer parser ignores "Signed-off-by" text in the body
  signers=$(git log -1 --format='%(trailers:key=Signed-off-by,valueonly,unfold)' "$c" | tr '[:upper:]' '[:lower:]')
  for e in $(printf '%s\n' "$signers" | sed -n 's/.*<\([^<>]*\)>[[:space:]]*$/\1/p'); do
    if [ "$e" = "$ae" ] || [ "$e" = "$ce" ]; then ok=1; fi
  done
  if [ "$ok" -eq 0 ]; then
    missing=$((missing + 1))
    echo "missing sign-off: $(git log -1 --format='%h %s (%an <%ae>)' "$c")"
  fi
done

if [ "$missing" -gt 0 ]; then
  cat <<'EOF'

Each commit needs a line like

    Signed-off-by: Your Name <you@example.com>

with the same email address as the commit author. It states that you have the right to
contribute the change (Developer Certificate of Origin, https://developercertificate.org/).

  the last commit:       git commit --amend --signoff --no-edit && git push --force-with-lease
  every commit of a PR:  git rebase --signoff origin/main && git push --force-with-lease

Details: CONTRIBUTING.md, "Developer Certificate of Origin".
EOF
  exit 1
fi
echo "DCO: all $total commit(s) are signed off."
