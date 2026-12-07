#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
# Checks the release tag's OpenPGP signature before anything is built. OpenPGP is the second line of a release's tag
# check and is classical (Ed25519 or ECDSA P-384, no post-quantum algorithm); the first line is the release key's
# ML-DSA-87 signature over the tag (RELEASE-TAG.json, checked by the ML-DSA-87 release checker of this repository).
# Fails closed: exit 0 only when every check below holds.
#   0. git reads the repository as its objects are: the caller's GIT_* variables are dropped, every git command runs
#      with GIT_NO_REPLACE_OBJECTS=1, and a repository is refused when it holds a ref under refs/replace/ (git shows,
#      and a checkout writes, the replacement instead of the object), a grafts file (git walks other parents than the
#      commits name) or a shallow history (a clone made with --depth: fetch the whole history). The ML-DSA-87 tag
#      checker applies the same rule. The tag object and the commit it names are read from git's objects; the files
#      RELEASE-SIGNERS and RELEASE-SIGNERS.asc (items 3 and 5) and the transition statement and its signature (item 6)
#      are read from the checkout's folder, as they are there.
#   1. TAG is "v" followed by VERSION (the version the package files declare), and is an ANNOTATED tag object whose
#      own header names it: its `tag` line is TAG and its `type` line is commit. A signed tag object made for another
#      name and placed under refs/tags/TAG is refused. With --tag-object OID (the tag object id the caller resolved
#      once, before any check), refs/tags/TAG must still name exactly that object; every later read uses the object id,
#      never the name again.
#   2. The tag points at the commit that is checked out (HEAD), and at EXPECT_COMMIT when that is given.
#   3. The tag carries an OpenPGP signature that verifies against the keys in RELEASE-SIGNERS.asc, made by a key whose
#      primary fingerprint is listed in RELEASE-SIGNERS with the status "release". A key with the status "test" is
#      accepted only with --allow-test-keys, which the release workflow never passes; a key with the status "retired"
#      signs no tag.
#   4. The signing key and its signature are of one of two kinds: Ed25519 (public-key algorithm 22 on the curve
#      ed25519) with SHA-256, SHA-384 or SHA-512, or ECDSA (algorithm 19) on NIST P-384 with SHA-384 or SHA-512; the
#      signing key's primary key, when the signature is made by a subkey, is Ed25519 or ECDSA P-384 too. Any other kind
#      (RSA, DSA, ECDSA on another curve, a shorter hash) is refused. The signature may be made by the primary key
#      itself (a key whose primary key signs, as on the hardware tag keys) or by a signing subkey.
#   4a. A signature by a key that has expired since is accepted when it was made before the signing key and its primary
#      key expired, so that a release tag still checks after its key's expiry date. The time of a signature is set by
#      the signer: whoever holds an expired key's secret can still date a signature before the expiry. That is why the
#      tag's first line is the ML-DSA-87 signature, and why an expired tag key is moved to the status "retired" (item 6)
#      rather than kept as "release". A revoked key, a signature that has itself expired, or a key that gpg reports
#      expired with no expiry time it can read, is refused.
#   5. With --release-signers "FPR [FPR...]" (the accepted fingerprints, obtained outside the repository: the publish job
#      passes the release environment's variable RELEASE_OPENPGP_FPRS, which may name several keys, any one of which may
#      sign): the signer is one of them, and the keys RELEASE-SIGNERS lists with the status "release" or "test" are
#      exactly them, each with the status "release". A list that is empty, names a key twice or holds anything but
#      40-digit upper-case fingerprints (separated by blanks) is a usage error; so is --release-signers beside
#      --allow-test-keys. RELEASE-SIGNERS and RELEASE-SIGNERS.asc are read from the checkout, so without this option the
#      tree being released names its own trust root.
#   6. When RELEASE-SIGNERS lists keys with the status "retired" (tag keys that signed earlier releases; when a pair
#      of keys is replaced, both are listed), the tree holds the key transition statement RELEASE-SIGNERS-TRANSITION
#      and its detached signature RELEASE-SIGNERS-TRANSITION.asc, made by one of those retired keys, the one the
#      statement names (of a kind item 4 accepts), naming as the new keys
#      exactly the keys RELEASE-SIGNERS lists with the status "release". The statement is checked whenever the tree
#      holds it. It is text, every line ending in a newline, printable ASCII only:
#        requisition-release-openpgp-transition/v1
#        retired <40-digit upper-case fingerprint>
#        new <40-digit upper-case fingerprint>          (one line per new key, in ascending order, each once)
#        date <YYYY-MM-DD>
#      With --retired-signer FPR (the old tag key's fingerprint you trusted, obtained another way), the statement must
#      be present and signed by that key.
# The keys are imported into a new, empty keyring for this check alone; the caller's keyring is never read, and the
# new keyring's gpg-agent is stopped (gpgconf --kill all) before its folder is removed, on every exit.
# Usage: verify-tag.sh [--allow-test-keys | --release-signers "FPR [FPR...]"] [--retired-signer FPR]
#            [--tag-object OID] TAG VERSION [EXPECT_COMMIT]
set -euo pipefail

usage() {
  echo "usage: verify-tag.sh [--allow-test-keys | --release-signers \"FPR [FPR...]\"] [--retired-signer FPR] [--tag-object OID] TAG VERSION [EXPECT_COMMIT]" >&2
  exit 2
}
allow_test=0
release_signers=""
expect_signers=0
retired_signer=""
tag_object=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --allow-test-keys) [ "$allow_test" = 0 ] || usage; allow_test=1; shift ;;
    --retired-signer)
      [ "$#" -ge 2 ] && [ -z "$retired_signer" ] || usage
      [[ "$2" =~ ^[0-9A-F]{40}$ ]] || { echo "verify-tag.sh: --retired-signer: '$2' is not a 40-digit upper-case fingerprint" >&2; exit 2; }
      retired_signer=$2
      shift 2
      ;;
    --tag-object)
      [ "$#" -ge 2 ] && [ -z "$tag_object" ] || usage
      [[ "$2" =~ ^[0-9a-f]{40}$ ]] || { echo "verify-tag.sh: --tag-object: '$2' is not a 40-digit lower-case object id" >&2; exit 2; }
      tag_object=$2
      shift 2
      ;;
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

# item 0: none of the caller's GIT_* variables (GIT_DIR, GIT_GRAFT_FILE, GIT_REPLACE_REF_BASE, ...) reaches git
for var in $(compgen -e); do
  case "$var" in GIT_*) unset "$var" ;; esac
done
export GIT_NO_REPLACE_OBJECTS=1
root=$(git rev-parse --show-toplevel) || fail "not inside a git checkout"
cd "$root"
replace_refs=$(git for-each-ref --format='%(refname)' refs/replace/) || fail "the repository's replace refs could not be listed"
[ -z "$replace_refs" ] || fail "the repository holds replace refs ($(printf '%s\n' "$replace_refs" | head -n 5 | tr '\n' ' ')...): git would show, and a checkout would write, other objects than the tag's; remove them (git replace -d) or check a new clone"
# the grafts file is info/grafts in the common git folder; the path is built here, not resolved by git, so that a
# symbolic link there is seen even when it leads nowhere
common=$(git rev-parse --path-format=absolute --git-common-dir) || fail "the repository's git folder could not be read"
case "$common" in
  *$'\n'*) fail "the repository's git folder could not be read" ;;
  /*|[A-Za-z]:/*) ;;
  *) fail "the repository's git folder could not be read" ;;
esac
grafts=$common/info/grafts
if [ -e "$grafts" ] || [ -L "$grafts" ]; then
  fail "the repository has a grafts file ($grafts): git would walk other parents than the commits name; remove it or check a new clone"
fi
[ "$(git rev-parse --is-shallow-repository)" = false ] || fail "the repository is a shallow clone (its history is cut): fetch the whole history (git fetch --unshallow) or check a full clone"
signers=RELEASE-SIGNERS
keyring=RELEASE-SIGNERS.asc
[ -f "$signers" ] || fail "$signers is missing"
[ -f "$keyring" ] || fail "$keyring is missing"

[ "$tag" = "v$version" ] || fail "tag '$tag' is not 'v$version' (the version the package files declare)"
object=$(git rev-parse --verify --quiet "refs/tags/$tag") || fail "no tag refs/tags/$tag in this checkout"
if [ -n "$tag_object" ] && [ "$object" != "$tag_object" ]; then
  fail "refs/tags/$tag names the object $object, not the tag object $tag_object resolved before the checks"
fi
kind=$(git cat-file -t "$object" 2>/dev/null) || fail "no tag refs/tags/$tag in this checkout"
[ "$kind" = "tag" ] || fail "refs/tags/$tag is a $kind, not an annotated tag object"
# the tag object's own header (git writes it in this order: object, type, tag, tagger) must name it TAG, as a commit
header=$(git cat-file tag "$object" | sed -n '2,3p') || fail "the tag object $object could not be read"
[ "$header" = "type commit
tag $tag" ] || fail "the tag object $object is not a tag of a commit named $tag (its header says: $(printf '%s' "$header" | tr '\n' ' ')); a signed tag object of another name under refs/tags/$tag is refused"
tagged=$(git rev-parse --verify "$object^{commit}") || fail "the tag does not point at a commit"
head=$(git rev-parse HEAD)
[ "$tagged" = "$head" ] || fail "the tag points at $tagged, the checkout is $head"
if [ -n "$expect_commit" ] && [ "$tagged" != "$expect_commit" ]; then
  fail "the tag points at $tagged, the workflow was started for $expect_commit"
fi

# RELEASE-SIGNERS: lines "openpgp <40 hex digits> <release|test|retired> <label...>"; "#" lines and blank lines are
# comments.
allowed=""
listed=""
release_listed=""
retired_listed=""
seen=" "
# bash's read drops a NUL byte without a word (a status "re<NUL>lease" would read as release): refuse the file instead
[ "$(LC_ALL=C tr -cd '\000' < "$signers" | wc -c)" -eq 0 ] || fail "$signers: holds a NUL byte"
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in ''|'#'*) continue ;; esac
  read -r kind_word fpr status _label <<<"$line"
  [ "$kind_word" = "openpgp" ] || fail "$signers: unknown entry kind '$kind_word'"
  [[ "$fpr" =~ ^[0-9A-F]{40}$ ]] || fail "$signers: '$fpr' is not a 40-digit upper-case fingerprint"
  case "$seen" in *" $fpr "*) fail "$signers: lists $fpr twice" ;; esac
  seen="$seen$fpr "
  case "$status" in
    release) allowed="$allowed $fpr"; release_listed="$release_listed$fpr
"; listed="$listed$fpr $status
" ;;
    test) [ "$allow_test" = 1 ] && allowed="$allowed $fpr"; listed="$listed$fpr $status
" ;;
    retired) retired_listed="$retired_listed $fpr" ;;
    *) fail "$signers: unknown status '$status' for $fpr" ;;
  esac
done < "$signers"
[ -n "$allowed" ] || fail "$signers lists no key this check may accept (a test key needs --allow-test-keys)"
if [ "$expect_signers" = 1 ]; then
  # the tree's release and test keys must be exactly the accepted keys given from outside it, each a release key
  # (a retired key signs no tag; item 6 checks its transition statement)
  have=$(printf '%s' "$listed" | LC_ALL=C sort)
  want=$(printf '%s\n' "$expected" | sed 's/$/ release/')
  if [ "$have" != "$want" ]; then
    diff <(printf '%s\n' "$want") <(printf '%s\n' "$have") >&2 || true
    fail "$signers does not list exactly the release keys given by --release-signers (< given only, > listed only)"
  fi
  # the keys accepted below are then exactly the ones given (the test status is refused beside this option)
fi

home=$(mktemp -d "${RUNNER_TEMP:-$root/..}/verify-tag-gnupg.XXXXXX")
trap 'gpgconf --homedir "$home" --kill all 2>/dev/null || true; rm -rf "$home"' EXIT
chmod 700 "$home"
export GNUPGHOME="$home"
gpg --batch --quiet --import "$keyring" 2>/dev/null || fail "$keyring could not be imported"

one_signature() { # one_signature WHAT STATUS_LINES: prints "<primary fpr> <kind>" of the one good signature, or fails
  local what=$1 out=$2 bad validsig signing primary pkalgo hash colons kind primary_kind
  local expired=0 sigtime when expiry
  for bad in BADSIG ERRSIG EXPSIG REVKEYSIG NO_PUBKEY; do
    if printf '%s\n' "$out" | grep -q "^\[GNUPG:\] $bad "; then fail "$what: gpg reported $bad"; fi
  done
  # GOODSIG, or EXPKEYSIG: a good signature by a key that has expired since (item 4a decides on it below)
  [ "$(printf '%s\n' "$out" | grep -c -E '^\[GNUPG:\] (GOODSIG|EXPKEYSIG) ')" = 1 ] || fail "$what: not exactly one good signature"
  if grep -q '^\[GNUPG:\] EXPKEYSIG ' <<<"$out"; then expired=1; fi
  validsig=$(printf '%s\n' "$out" | grep '^\[GNUPG:\] VALIDSIG ') || fail "$what: no VALIDSIG line"
  [ "$(printf '%s\n' "$validsig" | wc -l)" = 1 ] || fail "$what: more than one VALIDSIG line"
  # VALIDSIG <signing key fpr> <date> <time> <expiry> <version> <reserved> <pk algo> <hash algo> <class> <primary fpr>
  read -r _ _ signing _ sigtime _ _ _ pkalgo hash _ primary _ <<<"$validsig"
  [[ "$primary" =~ ^[0-9A-F]{40}$ ]] || fail "$what: could not read the primary key fingerprint of the signature"
  [[ "$signing" =~ ^[0-9A-F]{40}$ ]] || fail "$what: could not read the signing key's fingerprint"
  # the signing key's and the primary key's records: public-key algorithm and curve (fields 4 and 17), from the keyring
  # made above; the primary key binds the signing subkey, so it must be of an accepted kind too
  local keys
  keys=$(gpg --batch --with-colons --fixed-list-mode --list-keys -- "$primary" 2>/dev/null)
  colons=$(printf '%s\n' "$keys" |
    awk -F: -v want="$signing" '$1 == "pub" || $1 == "sub" { a = $4; c = $17; next } $1 == "fpr" && $10 == want { print a " " c; exit }')
  primary_kind=$(printf '%s\n' "$keys" |
    awk -F: -v want="$primary" '$1 == "pub" || $1 == "sub" { a = $4; c = $17; next } $1 == "fpr" && $10 == want { print a " " c; exit }')
  case "$primary_kind" in
    "22 ed25519"|"19 nistp384") ;;
    *) fail "$what: the primary key $primary is of the kind '${primary_kind:-unknown}'; only Ed25519 and ECDSA P-384 keys are accepted" ;;
  esac
  case "$pkalgo:$colons:$hash" in
    "22:22 ed25519:"8|"22:22 ed25519:"9|"22:22 ed25519:"10) kind="Ed25519" ;;
    "19:19 nistp384:"9|"19:19 nistp384:"10) kind="ECDSA-P-384" ;;
    *) fail "$what: signed with OpenPGP public-key algorithm $pkalgo (key: ${colons:-unknown}) and hash algorithm $hash; only Ed25519 (with SHA-256, SHA-384 or SHA-512) and ECDSA P-384 (with SHA-384 or SHA-512) are accepted" ;;
  esac
  if [ "$expired" = 1 ]; then
    # item 4a: made before the signing key and its primary key expired (field 7 of their records: the expiry time)
    [[ "$sigtime" =~ ^[0-9]{1,12}$ ]] || fail "$what: could not read the time of the signature"
    for when in "$signing" "$primary"; do
      expiry=$(printf '%s\n' "$keys" |
        awk -F: -v want="$when" '$1 == "pub" || $1 == "sub" { e = $7; next } $1 == "fpr" && $10 == want { print e; exit }')
      [ -z "$expiry" ] && continue
      [[ "$expiry" =~ ^[0-9]{1,12}$ ]] || fail "$what: could not read the expiry time of the key $when"
      [ "$sigtime" -lt "$expiry" ] || fail "$what: made at $sigtime, not before the key $when expired at $expiry"
      expired=2
    done
    [ "$expired" = 2 ] || fail "$what: gpg reports the key expired, but neither the signing key nor its primary key has an expiry time"
    kind="$kind, made before its key expired"
  fi
  echo "$primary $kind"
}

# git refuses a signature by a key that has expired since; only then is its answer left to one_signature (item 4a)
status_out=$(git -c gpg.program=gpg verify-tag --raw "$object" 2>&1) ||
  grep -q '^\[GNUPG:\] EXPKEYSIG ' <<<"$status_out" || {
    printf '%s\n' "$status_out" >&2
    fail "git verify-tag refused the tag"
  }
read -r primary kind <<<"$(one_signature "the tag" "$status_out")"
[ -n "$primary" ] || exit 1
case " $allowed " in
  *" $primary "*) ;;
  *) fail "the tag is signed by $primary, which RELEASE-SIGNERS does not accept" ;;
esac

# the transition statement by which a retired tag key names the release keys (item 6)
statement=RELEASE-SIGNERS-TRANSITION
transition=""
if [ -n "$retired_listed" ] || [ -e "$statement" ] || [ -e "$statement.asc" ] || [ -n "$retired_signer" ]; then
  [ -f "$statement" ] && [ -f "$statement.asc" ] || fail "$signers lists a retired key, or a transition statement is asked for or partly present: $statement and $statement.asc are both required"
  # counted, not captured: a command substitution drops a NUL byte as bash's read does
  [ "$(LC_ALL=C tr -d '\n -~' < "$statement" | wc -c)" -eq 0 ] || fail "$statement: holds a character that is not printable ASCII or a newline"
  [ -s "$statement" ] && [ "$(tail -c 1 "$statement" | od -An -c | tr -d ' ')" = '\n' ] || fail "$statement: empty, or its last line has no newline"
  st_lines=()
  while IFS= read -r st_line; do st_lines+=("$st_line"); done < "$statement"
  n=${#st_lines[@]}
  [ "$n" -ge 4 ] || fail "$statement: fewer than four lines"
  [ "${st_lines[0]}" = "requisition-release-openpgp-transition/v1" ] || fail "$statement: the first line is not requisition-release-openpgp-transition/v1"
  [[ "${st_lines[1]}" =~ ^retired\ ([0-9A-F]{40})$ ]] || fail "$statement: the second line is not 'retired <40-digit upper-case fingerprint>'"
  st_retired=${BASH_REMATCH[1]}
  [[ "${st_lines[$((n - 1))]}" =~ ^date\ ([0-9]{4})-([0-9]{2})-([0-9]{2})$ ]] || fail "$statement: the last line is not 'date YYYY-MM-DD'"
  y=$((10#${BASH_REMATCH[1]})); m=$((10#${BASH_REMATCH[2]})); d=$((10#${BASH_REMATCH[3]}))
  days=(0 31 28 31 30 31 30 31 31 30 31 30 31)
  if [ $((y % 4)) = 0 ] && { [ $((y % 100)) != 0 ] || [ $((y % 400)) = 0 ]; }; then days[2]=29; fi
  [ "$y" -ge 1 ] && [ "$m" -ge 1 ] && [ "$m" -le 12 ] && [ "$d" -ge 1 ] && [ "$d" -le "${days[$m]}" ] || fail "$statement: the date is not a calendar date"
  st_new=""
  prev=""
  for ((i = 2; i < n - 1; i++)); do
    [[ "${st_lines[$i]}" =~ ^new\ ([0-9A-F]{40})$ ]] || fail "$statement: line $((i + 1)) is not 'new <40-digit upper-case fingerprint>'"
    [[ -z "$prev" || "$prev" < "${BASH_REMATCH[1]}" ]] || fail "$statement: the new keys are not in ascending order, each once"
    prev=${BASH_REMATCH[1]}
    st_new="$st_new$prev
"
  done
  [ -n "$st_new" ] || fail "$statement: names no new key"
  case "$st_new" in *"$st_retired"*) fail "$statement: names the retired key as a new key" ;; esac
  sig_out=$(gpg --batch --status-fd 1 --verify "$statement.asc" "$statement" 2>/dev/null) ||
    grep -q '^\[GNUPG:\] EXPKEYSIG ' <<<"$sig_out" || {
      printf '%s\n' "$sig_out" >&2
      fail "$statement.asc: gpg refused the signature"
    }
  read -r st_signer st_kind <<<"$(one_signature "$statement.asc" "$sig_out")"
  [ -n "$st_signer" ] || exit 1
  [ "$st_signer" = "$st_retired" ] || fail "$statement is signed by $st_signer, not by the retired key $st_retired it names"
  case " $retired_listed " in
    *" $st_retired "*) ;;
    *) fail "$signers does not list the statement's signer $st_retired with the status retired" ;;
  esac
  [ "$(printf '%s' "$st_new" | LC_ALL=C sort)" = "$(printf '%s' "$release_listed" | LC_ALL=C sort)" ] || fail "$statement does not name exactly the keys $signers lists with the status release"
  if [ -n "$retired_signer" ] && [ "$st_retired" != "$retired_signer" ]; then
    fail "$statement is signed by $st_retired, not the expected retired key $retired_signer"
  fi
  transition="; the retired key $st_retired ($st_kind) names it in $statement"
fi

if [ "$expect_signers" = 1 ]; then
  echo "verify-tag: PASS: $tag is an annotated tag on $tagged, signed by OpenPGP key $primary ($kind, classical; listed in $signers, which lists exactly the release keys given)$transition"
else
  echo "verify-tag: PASS: $tag is an annotated tag on $tagged, signed by OpenPGP key $primary ($kind, classical; listed in $signers)$transition"
fi
