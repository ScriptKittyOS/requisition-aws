#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
# Checks the release tag before anything is built. Fails closed: exit 0 only when every check below holds.
#   1. TAG is "v" followed by VERSION (the version the package files declare), and is an ANNOTATED tag object.
#   2. The tag points at the commit that is checked out (HEAD), and at EXPECT_COMMIT when that is given.
#   3. The tag carries an OpenPGP signature that verifies against the keys in RELEASE-SIGNERS.asc, made by a key whose
#      primary fingerprint is listed in RELEASE-SIGNERS with the status "release". A key with the status "test" is
#      accepted only with --allow-test-keys, which the release workflow never passes.
#   4. With --release-signers "FPR [FPR...]" (the accepted fingerprints, obtained outside the repository: the publish job
#      passes the release environment's variable RELEASE_OPENPGP_FPRS): the signer is one of them, and RELEASE-SIGNERS
#      lists exactly them, each with the status "release", and nothing else. A list that is empty, names a key twice or
#      holds anything but 40-digit upper-case fingerprints (separated by blanks) is a usage error; so is
#      --release-signers beside --allow-test-keys. RELEASE-SIGNERS and RELEASE-SIGNERS.asc are read from the checkout,
#      so without this option the tree being released names its own trust root.
# The keys are imported into a new, empty keyring for this check alone; the caller's keyring is never read.
# Usage: verify-tag.sh [--allow-test-keys | --release-signers "FPR [FPR...]"] TAG VERSION [EXPECT_COMMIT]
set -euo pipefail

usage() {
  echo "usage: verify-tag.sh [--allow-test-keys | --release-signers \"FPR [FPR...]\"] TAG VERSION [EXPECT_COMMIT]" >&2
  exit 2
}
allow_test=0
release_signers=""
expect_signers=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --allow-test-keys) [ "$allow_test" = 0 ] || usage; allow_test=1; shift ;;
    --release-signers)
      [ "$#" -ge 2 ] && [ "$expect_signers" = 0 ] || usage
      expect_signers=1
      release_signers=$2
      shift 2
      ;;
    --*) usage ;;
    *) break ;;
  esac
done
[ "$#" -ge 2 ] && [ "$#" -le 3 ] || usage
if [ "$expect_signers" = 1 ]; then
  [ "$allow_test" = 0 ] || { echo "verify-tag.sh: --release-signers is never given beside --allow-test-keys" >&2; exit 2; }
  # one fingerprint per word, blanks (spaces or tabs) between them; sorted, each once
  expected=$(printf '%s\n' "$release_signers" | tr ' \t' '\n\n' | awk 'NF' | LC_ALL=C sort)
  # an empty list is one empty line here, refused as no fingerprint
  while IFS= read -r fpr; do
    [[ "$fpr" =~ ^[0-9A-F]{40}$ ]] || { echo "verify-tag.sh: --release-signers: '$fpr' is not a 40-digit upper-case fingerprint" >&2; exit 2; }
  done <<<"$expected"
  [ -z "$(printf '%s\n' "$expected" | uniq -d)" ] || { echo "verify-tag.sh: --release-signers names a key twice" >&2; exit 2; }
fi
tag=$1
version=$2
expect_commit=${3:-}
fail() { echo "verify-tag: FAIL: $*" >&2; exit 1; }

root=$(git rev-parse --show-toplevel) || fail "not inside a git checkout"
cd "$root"
signers=RELEASE-SIGNERS
keyring=RELEASE-SIGNERS.asc
[ -f "$signers" ] || fail "$signers is missing"
[ -f "$keyring" ] || fail "$keyring is missing"

[ "$tag" = "v$version" ] || fail "tag '$tag' is not 'v$version' (the version the package files declare)"
kind=$(git cat-file -t "refs/tags/$tag" 2>/dev/null) || fail "no tag refs/tags/$tag in this checkout"
[ "$kind" = "tag" ] || fail "refs/tags/$tag is a $kind, not an annotated tag object"
tagged=$(git rev-parse "refs/tags/$tag^{commit}") || fail "the tag does not point at a commit"
head=$(git rev-parse HEAD)
[ "$tagged" = "$head" ] || fail "the tag points at $tagged, the checkout is $head"
if [ -n "$expect_commit" ] && [ "$tagged" != "$expect_commit" ]; then
  fail "the tag points at $tagged, the workflow was started for $expect_commit"
fi

# RELEASE-SIGNERS: lines "openpgp <40 hex digits> <release|test> <label...>"; "#" lines and blank lines are comments.
allowed=""
listed=""
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in ''|'#'*) continue ;; esac
  read -r kind_word fpr status _label <<<"$line"
  [ "$kind_word" = "openpgp" ] || fail "$signers: unknown entry kind '$kind_word'"
  [[ "$fpr" =~ ^[0-9A-F]{40}$ ]] || fail "$signers: '$fpr' is not a 40-digit upper-case fingerprint"
  listed="$listed$fpr $status
"
  case "$status" in
    release) allowed="$allowed $fpr" ;;
    test) [ "$allow_test" = 1 ] && allowed="$allowed $fpr" ;;
    *) fail "$signers: unknown status '$status' for $fpr" ;;
  esac
done < "$signers"
[ -n "$allowed" ] || fail "$signers lists no key this check may accept (a test key needs --allow-test-keys)"
if [ "$expect_signers" = 1 ]; then
  # the tree's list must be exactly the accepted keys given from outside it, each a release key
  have=$(printf '%s' "$listed" | LC_ALL=C sort)
  want=$(printf '%s\n' "$expected" | sed 's/$/ release/')
  if [ "$have" != "$want" ]; then
    diff <(printf '%s\n' "$want") <(printf '%s\n' "$have") >&2 || true
    fail "$signers does not list exactly the release keys given by --release-signers (< given only, > listed only)"
  fi
  # the keys accepted below are then exactly the ones given (the test status is refused beside this option)
fi

home=$(mktemp -d "${RUNNER_TEMP:-$root/..}/verify-tag-gnupg.XXXXXX")
trap 'rm -rf "$home"' EXIT
chmod 700 "$home"
export GNUPGHOME="$home"
gpg --batch --quiet --import "$keyring" 2>/dev/null || fail "$keyring could not be imported"

status_out=$(git -c gpg.program=gpg verify-tag --raw "refs/tags/$tag" 2>&1) || {
  printf '%s\n' "$status_out" >&2
  fail "git verify-tag refused the tag"
}
for bad in BADSIG ERRSIG EXPSIG EXPKEYSIG REVKEYSIG NO_PUBKEY; do
  if printf '%s\n' "$status_out" | grep -q "^\[GNUPG:\] $bad "; then fail "gpg reported $bad"; fi
done
[ "$(printf '%s\n' "$status_out" | grep -c '^\[GNUPG:\] GOODSIG ')" = 1 ] || fail "not exactly one good signature"
validsig=$(printf '%s\n' "$status_out" | grep '^\[GNUPG:\] VALIDSIG ') || fail "no VALIDSIG line"
[ "$(printf '%s\n' "$validsig" | wc -l)" = 1 ] || fail "more than one VALIDSIG line"
# VALIDSIG <signing key fpr> <date> <time> <expiry> <version> <reserved> <pk algo> <hash algo> <class> <primary fpr>
primary=$(printf '%s\n' "$validsig" | awk '{print $12}')
[[ "$primary" =~ ^[0-9A-F]{40}$ ]] || fail "could not read the primary key fingerprint of the signature"
case " $allowed " in
  *" $primary "*) ;;
  *) fail "the tag is signed by $primary, which RELEASE-SIGNERS does not accept" ;;
esac
if [ "$expect_signers" = 1 ]; then
  echo "verify-tag: PASS: $tag is an annotated tag on $tagged, signed by OpenPGP key $primary (listed in $signers, which lists exactly the release keys given)"
else
  echo "verify-tag: PASS: $tag is an annotated tag on $tagged, signed by OpenPGP key $primary (listed in $signers)"
fi
