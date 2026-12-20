#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
# Tests the release workflow's checks: verify-tag.sh (the tag's OpenPGP signature, the classical second line: Ed25519 or
# ECDSA P-384, and the statement by which a retired tag key names the new ones), check-sums.sh, the ML-DSA-87 checks of
# the release tag (the first line), of the digest lists, of the key transition statement and of the revocation by the
# standby key, the wrap tool, the order of the build and publish jobs' checks, and section 6 of RELEASING.md; then
# runs the steps of SECURITY.md ("Verify this release") as they are written (the section at the end says which).
# Each case states the expected answer; any other answer fails the run. The OpenPGP keys are made here, in new
# keyrings in a new folder, and are thrown away at the end; no other keyring is read. The ML-DSA-87 case files in
# tests/mldsa/ were made once with a test key (OpenSSL 3.5.9): its public key, a digest list and its signature.
# tests/mldsa-v2/ were made once with three test keys (OpenSSL 3.5.9): a key file v2, both digest lists, the
# transition statement and their signatures. tests/mldsa-tag/ were made once with those keys and a fourth: a release
# tag test repository, its two OpenPGP-signed tag objects, the tag statements, the revocation statements and their
# signatures.
# Offline. Usage: [RELEASE_FILES=DIR] [KIT_DIR=DIR] [REBUILD=1] test-release-scripts.sh
# Exit status 0 only if every case answers as expected.
set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(git -C "$here" rev-parse --show-toplevel)
work=$(mktemp -d "${RUNNER_TEMP:-$root/..}/release-scripts-test.XXXXXX") || exit 2
stop_agents() { # stop_agents DIR: the gpg-agent (and the daemons gpgconf knows) of every key home under DIR
  find "$1" -xdev \( -name pubring.kbx -o -name pubring.gpg -o -name trustdb.gpg -o -name private-keys-v1.d \) \
    -printf '%h\n' 2>/dev/null | LC_ALL=C sort -u | while IFS= read -r h; do
    gpgconf --homedir "$h" --kill all 2>/dev/null || true
  done
}
# on every exit (a signal ends the run through exit, so the EXIT trap runs then too): the key homes' agents are
# stopped before their folders are removed, so that no gpg-agent of the run outlives it
trap 'stop_agents "$work"; rm -rf "$work"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
failures=0
cases=0
expect() { # expect pass|fail|usage NAME COMMAND...   (fail: any exit but 0, not a crash; usage: exit 2)
  local want=$1 name=$2 got rc
  shift 2
  cases=$((cases + 1))
  if "$@" > "$work/out" 2>&1; then got=pass; else rc=$?; got=fail; [ "$want" = usage ] && [ "$rc" = 2 ] && got=usage; fi
  # a refusal is a checked answer; an uncaught exception (a Python traceback, a Node stack) is not one
  if [ "$got" = fail ] && grep -q -E '^Traceback \(most recent call last\)|^    at ' "$work/out"; then got=crash; fi
  if [ "$got" = "$want" ]; then
    echo "ok   $name ($got)"
  else
    failures=$((failures + 1))
    echo "FAIL $name: expected $want, got $got"
    sed 's/^/     | /' "$work/out"
  fi
}

# ---- verify-tag.sh -----------------------------------------------------------------------------------------------
# No step that a later case depends on runs silently: gpg's messages while the test keys and signatures are made go to
# $keylog, which the run prints when it cannot make a key or a signature and at the end when a case failed; each step
# that makes a test tag is a case of its own, so a tag that could not be made fails there with git's and gpg's output.
keylog="$work/gpg-setup.log"
: > "$keylog"
setup_failed() { # setup_failed WHAT: the run cannot go on; print gpg's messages and stop
  echo "could not $1; gpg's messages while the test keys and signatures were made:"
  sed 's/^/     | /' "$keylog"
  exit 2
}
# Every gpg call names one of the test's own key homes. GNUPGHOME points at an empty guard home for the whole run, so a
# call that names none (and would otherwise use the runner's own gpg home) writes there instead, and the last case of
# the run, which requires the guard home to be still empty, fails.
mkdir -p "$work/gnupg-guard" "$work/k-listing" && chmod 700 "$work/gnupg-guard" "$work/k-listing" || exit 2
export GNUPGHOME="$work/gnupg-guard"
export_keys() { # export_keys FILE HOME...: the public keys of each key home, armored, into FILE; FILE must then hold
  # every key and subkey of those homes (gpg --export answers 0 when it exports nothing)
  local h want have
  for h in "${@:2}"; do GNUPGHOME=$h gpg --batch --armor --export 2>> "$keylog" || setup_failed "export the keys of $h"; done > "$1"
  want=$(for h in "${@:2}"; do GNUPGHOME=$h gpg --batch --with-colons --list-keys 2>> "$keylog"; done | awk -F: '/^fpr:/ {print $10}' | LC_ALL=C sort)
  have=$(GNUPGHOME="$work/k-listing" gpg --batch --with-colons --import-options show-only --import "$1" 2>> "$keylog" |
    awk -F: '/^fpr:/ {print $10}' | LC_ALL=C sort)
  [ -n "$want" ] && [ "$want" = "$have" ] || setup_failed "export every key of the key homes ${*:2} to $1"
}
newkey() { # newkey HOME UID -> prints fingerprint
  mkdir -p "$1" && chmod 700 "$1"
  GNUPGHOME=$1 gpg --batch --quiet --passphrase '' --quick-gen-key "$2" ed25519 sign never 2>> "$keylog"
  GNUPGHOME=$1 gpg --batch --with-colons --list-keys 2>> "$keylog" | awk -F: '/^fpr/ {print $10; exit}'
}
release_fpr=$(newkey "$work/k-release" "Release Test Key (test only)")
test_fpr=$(newkey "$work/k-test" "Test-Status Key (test only)")
other_fpr=$(newkey "$work/k-other" "Unlisted Key (test only)")
missing_fpr=$(newkey "$work/k-missing" "Key Absent From The Keyring (test only)")
[ -n "$release_fpr" ] && [ -n "$test_fpr" ] && [ -n "$other_fpr" ] && [ -n "$missing_fpr" ] || setup_failed "make test keys"

repo="$work/repo"
git init --quiet "$repo"
git -C "$repo" config user.name "Release Test"
git -C "$repo" config user.email "release-test@example.invalid"
git -C "$repo" config commit.gpgsign false
git -C "$repo" config tag.gpgsign false
cp "$here/verify-tag.sh" "$repo/verify-tag.sh"
{
  echo "# test keys only"
  echo "openpgp $release_fpr release Release Test Key"
  echo "openpgp $test_fpr test Test-Status Key"
  echo "openpgp $missing_fpr release Key Absent From The Keyring"
} > "$repo/RELEASE-SIGNERS"
export_keys "$repo/RELEASE-SIGNERS.asc" "$work/k-release" "$work/k-test" "$work/k-other"
git -C "$repo" add verify-tag.sh RELEASE-SIGNERS RELEASE-SIGNERS.asc
git -C "$repo" commit --quiet -m one
first=$(git -C "$repo" rev-parse HEAD)
tag_made() { # tag_made REPO NAME: the tag's ref exists after the step that makes it answered 0
  git -C "$1" rev-parse --verify --quiet "refs/tags/$2" > /dev/null || { echo "no tag $2 after the step that makes it"; return 1; }
}
signtag() { # signtag KEYHOME NAME
  GNUPGHOME=$1 git -C "$repo" -c gpg.program=gpg -c "user.signingkey=$(GNUPGHOME=$1 gpg --with-colons --list-keys | awk -F: '/^fpr/ {print $10; exit}')" \
    tag -s -m "release $2" "$2" && tag_made "$repo" "$2"
}
expect pass "tag: the test tag v1.0.0 was made" signtag "$work/k-release" v1.0.0
expect pass "tag: the test tag v1.0.1 was made" signtag "$work/k-test" v1.0.1
expect pass "tag: the test tag v1.0.2 was made" signtag "$work/k-other" v1.0.2
expect pass "tag: the test tag v1.0.3 was made" signtag "$work/k-missing" v1.0.3
git -C "$repo" tag -a -m "unsigned" v1.0.4
git -C "$repo" tag v1.0.5
expect pass "tag: the test tag v2.0.0 was made" signtag "$work/k-release" v2.0.0
vt() { (cd "$repo" && ./verify-tag.sh "$@"); }

expect pass "tag: annotated, signed by a release key, on HEAD" vt v1.0.0 1.0.0
expect pass "tag: and on the expected commit" vt v1.0.0 1.0.0 "$first"
expect fail "tag: on another commit than the one the workflow was started for" vt v1.0.0 1.0.0 0000000000000000000000000000000000000000
expect fail "tag: name is not v<version>" vt v1.0.0 1.0.1
expect fail "tag: version given for another tag" vt v2.0.0 1.0.0
expect fail "tag: signed by a test key" vt v1.0.1 1.0.1
expect pass "tag: signed by a test key, test keys allowed" vt --allow-test-keys v1.0.1 1.0.1
expect fail "tag: signed by a key in the keyring that RELEASE-SIGNERS does not list" vt v1.0.2 1.0.2
expect fail "tag: signed by a listed key that the keyring does not hold" vt v1.0.3 1.0.3
expect fail "tag: annotated but unsigned" vt v1.0.4 1.0.4
expect fail "tag: lightweight" vt v1.0.5 1.0.5
expect fail "tag: does not exist" vt v9.9.9 9.9.9
git -C "$repo" commit --quiet --allow-empty -m two
expect fail "tag: not on the commit checked out" vt v1.0.0 1.0.0
git -C "$repo" checkout --quiet "$first"
cp "$repo/RELEASE-SIGNERS" "$work/signers.good"
sed -i "s/^openpgp $release_fpr /openpgp $(echo "$release_fpr" | tr 'A-F' 'a-f') /" "$repo/RELEASE-SIGNERS"
expect fail "tag: RELEASE-SIGNERS holds a lower-case fingerprint" vt v1.0.0 1.0.0
sed "s/ release Release Test Key/ trusted Release Test Key/" "$work/signers.good" > "$repo/RELEASE-SIGNERS"
expect fail "tag: RELEASE-SIGNERS holds an unknown status" vt v1.0.0 1.0.0
(cat "$work/signers.good"; echo "openpgp $other_fpr trusted Unlisted Key") > "$repo/RELEASE-SIGNERS"
expect fail "tag: RELEASE-SIGNERS holds an unknown status on another line" vt v1.0.0 1.0.0
# bash's read drops a NUL byte without a word: "re<NUL>lease" would read as "release"
python3 -I -c 'import sys; d = open(sys.argv[1], "rb").read(); open(sys.argv[2], "wb").write(d.replace(b" release Release", b" re\0lease Release", 1))' "$work/signers.good" "$repo/RELEASE-SIGNERS"
expect pass "tag: the RELEASE-SIGNERS of the next case holds a NUL byte" grep -q -a -P '\x00' "$repo/RELEASE-SIGNERS"
expect fail "tag: RELEASE-SIGNERS holds a NUL byte (in a status that would read as release)" vt v1.0.0 1.0.0
grep -v "^openpgp $release_fpr " "$work/signers.good" > "$repo/RELEASE-SIGNERS"
expect fail "tag: the signer is no longer listed" vt v1.0.0 1.0.0
cp "$work/signers.good" "$repo/RELEASE-SIGNERS"
mv "$repo/RELEASE-SIGNERS.asc" "$work/asc"
expect fail "tag: RELEASE-SIGNERS.asc missing" vt v1.0.0 1.0.0
mv "$work/asc" "$repo/RELEASE-SIGNERS.asc"
expect pass "tag: restored" vt v1.0.0 1.0.0

# git reads the repository as its objects are (the rule the ML-DSA-87 checker applies too): a ref under refs/replace/
# (git shows the replacement, and a checkout writes it), a grafts file (git walks other parents) or a shallow history
# is refused; the caller's GIT_* variables are not read, and every git command runs with GIT_NO_REPLACE_OBJECTS=1
refused_for() { # refused_for TEXT COMMAND...: the command fails and its output names TEXT
  ! "${@:2}" > "$work/refused.out" 2>&1 && grep -q -F -- "$1" "$work/refused.out"
}
# the tag object's own header names the tag: a validly signed tag object made for another name and placed under
# refs/tags/<name> (git update-ref, as a push can) is refused; --tag-object OID, the tag object the caller resolved once
# before its checks, must be the object refs/tags/<name> names
v100_object=$(git -C "$repo" rev-parse refs/tags/v1.0.0)
v200_object=$(git -C "$repo" rev-parse refs/tags/v2.0.0)
git -C "$repo" update-ref refs/tags/v2.0.1 "$v100_object"
expect fail "tag: the signed tag object named v1.0.0, placed under refs/tags/v2.0.1" vt v2.0.1 2.0.1
expect pass "tag: the same, refused for the name in the tag object's header" refused_for "tag v1.0.0" vt v2.0.1 2.0.1
git -C "$repo" update-ref -d refs/tags/v2.0.1
expect pass "tag: --tag-object, the object refs/tags/v1.0.0 names" vt --tag-object "$v100_object" v1.0.0 1.0.0
expect pass "tag: --tag-object, another signed tag object on the same commit: refused" refused_for "not the tag object $v200_object" vt --tag-object "$v200_object" v1.0.0 1.0.0
expect usage "tag: --tag-object, 39 hex digits" vt --tag-object "${v100_object:0:39}" v1.0.0 1.0.0
expect usage "tag: --tag-object, upper-case hex" vt --tag-object "$(printf '%s' "$v100_object" | tr 'a-f' 'A-F')" v1.0.0 1.0.0
expect usage "tag: --tag-object given twice" vt --tag-object "$v100_object" --tag-object "$v100_object" v1.0.0 1.0.0
signers_blob=$(git -C "$repo" rev-parse HEAD:RELEASE-SIGNERS)
git -C "$repo" replace "$signers_blob" "$(printf 'not the released file\n' | git -C "$repo" hash-object -w --stdin)"
expect fail "tag: the repository holds a replace ref (of a file of the tagged tree)" vt v1.0.0 1.0.0
expect pass "tag: the same, refused for the replace ref" refused_for "replace ref" vt v1.0.0 1.0.0
git -C "$repo" pack-refs --all
expect fail "tag: the repository holds a replace ref, packed" vt v1.0.0 1.0.0
git -C "$repo" replace -d "$signers_blob" > /dev/null
expect pass "tag: the replace ref removed" vt v1.0.0 1.0.0
git -C "$repo" update-ref refs/replace/not-an-object-id "$first"
expect fail "tag: a ref under refs/replace/ that git itself would not use (any is refused)" vt v1.0.0 1.0.0
git -C "$repo" update-ref -d refs/replace/not-an-object-id
vt_grafts=$(git -C "$repo" rev-parse --path-format=absolute --git-path info/grafts)
mkdir -p "$(dirname "$vt_grafts")"
echo "$first" > "$vt_grafts"
expect fail "tag: the repository has a grafts file" vt v1.0.0 1.0.0
expect pass "tag: the same, refused for the grafts file" refused_for "grafts file" vt v1.0.0 1.0.0
rm -f "$vt_grafts"
ln -s "$work/no-such-grafts-file" "$vt_grafts"
expect fail "tag: the repository's grafts file is a symbolic link to nothing" vt v1.0.0 1.0.0
rm -f "$vt_grafts"
expect pass "tag: the grafts file removed" vt v1.0.0 1.0.0
git -c advice.detachedHead=false clone --quiet --branch v1.0.0 "file://$repo" "$work/vt-full"
git -c advice.detachedHead=false clone --quiet --depth 1 --branch v1.0.0 "file://$repo" "$work/vt-shallow"
vt_in() { (cd "$1" && ./verify-tag.sh "${@:2}"); }
vt_is_shallow() { [ "$(git -C "$work/vt-shallow" rev-parse --is-shallow-repository)" = true ] && [ "$(git -C "$work/vt-full" rev-parse --is-shallow-repository)" = false ]; }
expect pass "tag: the next two clones are a shallow one and a full one, of the same tag" vt_is_shallow
expect pass "tag: a full clone of the tag" vt_in "$work/vt-full" v1.0.0 1.0.0
expect fail "tag: a shallow clone of the tag" vt_in "$work/vt-shallow" v1.0.0 1.0.0
expect pass "tag: the same, refused as shallow" refused_for "shallow" vt_in "$work/vt-shallow" v1.0.0 1.0.0
# a linked worktree: git reads the grafts file of the common git folder, not one of the worktree's own
git -C "$repo" worktree add --quiet --detach "$work/vt-worktree" v1.0.0
expect pass "tag: a linked worktree of the tag" vt_in "$work/vt-worktree" v1.0.0 1.0.0
echo "$first" > "$vt_grafts"
expect fail "tag: a linked worktree, the grafts file in the common git folder" vt_in "$work/vt-worktree" v1.0.0 1.0.0
expect pass "tag: the same, refused for the grafts file" refused_for "grafts file" vt_in "$work/vt-worktree" v1.0.0 1.0.0
rm -f "$vt_grafts"
vt_gitdir() { (cd "$repo" && GIT_DIR="$work/vt-shallow/.git" ./verify-tag.sh v1.0.0 1.0.0); }
expect pass "tag: GIT_DIR naming another repository (a shallow clone) is not read" vt_gitdir
# a git on PATH that writes down the GIT_* variables each git command of verify-tag.sh runs with
fake_git="$work/fake-git"
mkdir -p "$fake_git"
real_git=$(command -v git)
cat > "$fake_git/git" <<EOF
#!/usr/bin/env bash
{ printf '%s|' "\$1"; env | grep '^GIT_' | LC_ALL=C sort | tr '\n' ' '; echo; } >> "$work/fake-git.log"
exec "$real_git" "\$@"
EOF
chmod +x "$fake_git/git"
vt_env() { # each git command of verify-tag.sh ran with GIT_NO_REPLACE_OBJECTS=1 and no other GIT_* variable
  : > "$work/fake-git.log"
  (cd "$repo" && PATH="$fake_git:$PATH" GIT_GRAFT_FILE="$work/no-such-grafts-file" GIT_REPLACE_REF_BASE=refs/other/ \
    GIT_CONFIG_PARAMETERS="'core.bare=false'" GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.bare GIT_CONFIG_VALUE_0=false \
    ./verify-tag.sh v1.0.0 1.0.0) > "$work/vt_env.out" 2>&1 || { cat "$work/vt_env.out"; return 1; }
  [ "$(wc -l < "$work/fake-git.log")" -ge 5 ] && ! cut -d'|' -f2- "$work/fake-git.log" | grep -v -x -F 'GIT_NO_REPLACE_OBJECTS=1 '
}
expect pass "tag: every git command of verify-tag.sh runs with GIT_NO_REPLACE_OBJECTS=1 and none of the caller's GIT_* variables" vt_env

# --release-signers: the accepted fingerprints held outside the tree (the publish job passes the release environment's
# variable); the tag's signer must be one of them and RELEASE-SIGNERS must list exactly them, each with status release
rs() { vt --release-signers "$@"; }
expect fail "tag: --release-signers, RELEASE-SIGNERS lists other keys too" rs "$release_fpr" v1.0.0 1.0.0
echo "openpgp $release_fpr release Release Test Key" > "$repo/RELEASE-SIGNERS"
expect pass "tag: --release-signers names exactly the one listed release key" rs "$release_fpr" v1.0.0 1.0.0
expect pass "tag: --release-signers, and the expected commit" rs "$release_fpr" v1.0.0 1.0.0 "$first"
expect fail "tag: --release-signers, on another commit" rs "$release_fpr" v1.0.0 1.0.0 0000000000000000000000000000000000000000
expect fail "tag: --release-signers names another key than the listed one" rs "$other_fpr" v1.0.0 1.0.0
expect fail "tag: --release-signers names the listed key and one more" rs "$release_fpr $other_fpr" v1.0.0 1.0.0
expect usage "tag: --release-signers empty" rs "" v1.0.0 1.0.0
expect usage "tag: --release-signers only blanks" rs "   " v1.0.0 1.0.0
expect usage "tag: --release-signers names a key twice" rs "$release_fpr $release_fpr" v1.0.0 1.0.0
expect usage "tag: --release-signers lower-case" rs "$(echo "$release_fpr" | tr 'A-F' 'a-f')" v1.0.0 1.0.0
expect usage "tag: --release-signers not a fingerprint" rs "${release_fpr}0" v1.0.0 1.0.0
expect usage "tag: --release-signers given twice" vt --release-signers "$release_fpr" --release-signers "$release_fpr" v1.0.0 1.0.0
expect usage "tag: --release-signers with --allow-test-keys" vt --allow-test-keys --release-signers "$release_fpr" v1.0.0 1.0.0
expect usage "tag: --release-signers with --allow-test-keys after it" vt --release-signers "$release_fpr" --allow-test-keys v1.0.0 1.0.0
expect usage "tag: --release-signers with no value" vt --release-signers
(echo "openpgp $release_fpr release Release Test Key"; echo "openpgp $test_fpr test Test-Status Key") > "$repo/RELEASE-SIGNERS"
expect fail "tag: --release-signers, RELEASE-SIGNERS also lists a test key" rs "$release_fpr" v1.0.0 1.0.0
# a commit that lists another key as a release key, and a tag that key signed: the tree alone accepts it
echo "openpgp $other_fpr release Unlisted Key" > "$repo/RELEASE-SIGNERS"
expect pass "tag: the tree lists the signer as release, no --release-signers (why the publish job passes it)" vt v1.0.2 1.0.2
expect fail "tag: the same, --release-signers names the accepted key" rs "$release_fpr" v1.0.2 1.0.2
expect fail "tag: the same, --release-signers names both keys" rs "$release_fpr $other_fpr" v1.0.2 1.0.2
(echo "openpgp $other_fpr release Unlisted Key"; echo "openpgp $release_fpr release Release Test Key") > "$repo/RELEASE-SIGNERS"
expect pass "tag: two release keys listed and named, in another order" rs "$release_fpr $other_fpr" v1.0.0 1.0.0
expect pass "tag: two release keys listed and named, a tab between them" rs "$other_fpr	$release_fpr" v1.0.2 1.0.2
expect fail "tag: two release keys listed, one named" rs "$release_fpr" v1.0.0 1.0.0
cp "$work/signers.good" "$repo/RELEASE-SIGNERS"
expect pass "tag: restored again" vt v1.0.0 1.0.0

# The OpenPGP line is classical and is the second line of the tag check: Ed25519 or ECDSA P-384 only, with a hash of
# at least SHA-256 (Ed25519) or SHA-384 (P-384), on the signing key and on its primary key.
newkey_alg() { # newkey_alg HOME UID ALGO [DIGEST] -> prints fingerprint; DIGEST, when given, is the key home's digest-algo
  mkdir -p "$1" && chmod 700 "$1"
  GNUPGHOME=$1 gpg --batch --quiet --passphrase '' --quick-gen-key "$2" "$3" sign never 2>> "$keylog"
  [ -z "${4:-}" ] || echo "digest-algo $4" > "$1/gpg.conf"
  GNUPGHOME=$1 gpg --batch --with-colons --list-keys 2>> "$keylog" | awk -F: '/^fpr/ {print $10; exit}'
}
p384_fpr=$(newkey_alg "$work/k-p384" "P-384 Key (test only)" nistp384)
p256_fpr=$(newkey_alg "$work/k-p256" "P-256 Key (test only)" nistp256)
rsa_fpr=$(newkey_alg "$work/k-rsa" "RSA Key (test only)" rsa3072)
edsha1_fpr=$(newkey_alg "$work/k-edsha1" "Ed25519 SHA-1 Key (test only)" ed25519 SHA1)
edsha256_fpr=$(newkey_alg "$work/k-edsha256" "Ed25519 SHA-256 Key (test only)" ed25519 SHA256)
# a P-384 primary key whose signing subkey is P-256, and a P-256 primary key whose signing subkey is P-384
p384sub_fpr=$(newkey_alg "$work/k-p384sub" "P-384 Primary, P-256 Subkey (test only)" nistp384)
GNUPGHOME="$work/k-p384sub" gpg --batch --quiet --passphrase '' --quick-add-key "$p384sub_fpr" nistp256/ecdsa sign never 2>> "$keylog" ||
  setup_failed "add the P-256 subkey of k-p384sub"
p384sub_sub=$(GNUPGHOME="$work/k-p384sub" gpg --batch --with-colons --list-keys 2>> "$keylog" | awk -F: '/^fpr/ {n++; if (n == 2) {print $10; exit}}')
p256sub_fpr=$(newkey_alg "$work/k-p256sub" "P-256 Primary, P-384 Subkey (test only)" nistp256)
GNUPGHOME="$work/k-p256sub" gpg --batch --quiet --passphrase '' --quick-add-key "$p256sub_fpr" nistp384/ecdsa sign never 2>> "$keylog" ||
  setup_failed "add the P-384 subkey of k-p256sub"
p256sub_sub=$(GNUPGHOME="$work/k-p256sub" gpg --batch --with-colons --list-keys 2>> "$keylog" | awk -F: '/^fpr/ {n++; if (n == 2) {print $10; exit}}')
for f in p384_fpr p256_fpr rsa_fpr edsha1_fpr edsha256_fpr p384sub_fpr p384sub_sub p256sub_fpr p256sub_sub; do
  [ -n "${!f}" ] || setup_failed "make the test key $f"
done
signtag_with() { # signtag_with KEYHOME SIGNING_KEY NAME
  GNUPGHOME=$1 git -C "$repo" -c gpg.program=gpg -c "user.signingkey=$2!" tag -s -m "release $3" "$3" && tag_made "$repo" "$3"
}
cp "$repo/RELEASE-SIGNERS" "$work/signers.before-kinds"
cp "$repo/RELEASE-SIGNERS.asc" "$work/asc.before-kinds"
{
  echo "openpgp $release_fpr release Release Test Key"
  for f in "$p384_fpr" "$p256_fpr" "$rsa_fpr" "$edsha1_fpr" "$edsha256_fpr" "$p384sub_fpr" "$p256sub_fpr"; do echo "openpgp $f release Key Of A Kind"; done
} > "$repo/RELEASE-SIGNERS"
export_keys "$repo/RELEASE-SIGNERS.asc" "$work/k-release" "$work/k-p384" "$work/k-p256" "$work/k-rsa" "$work/k-edsha1" \
  "$work/k-edsha256" "$work/k-p384sub" "$work/k-p256sub"
git -C "$repo" add RELEASE-SIGNERS RELEASE-SIGNERS.asc && git -C "$repo" commit --quiet -m kinds
expect pass "tag kind: the test tag v3.0.0 was made" signtag_with "$work/k-p384" "$p384_fpr" v3.0.0
expect pass "tag kind: the test tag v3.0.1 was made" signtag_with "$work/k-p256" "$p256_fpr" v3.0.1
expect pass "tag kind: the test tag v3.0.2 was made" signtag_with "$work/k-rsa" "$rsa_fpr" v3.0.2
expect pass "tag kind: the test tag v3.0.3 was made" signtag_with "$work/k-edsha1" "$edsha1_fpr" v3.0.3
expect pass "tag kind: the test tag v3.0.4 was made" signtag_with "$work/k-edsha256" "$edsha256_fpr" v3.0.4
expect pass "tag kind: the test tag v3.0.5 was made" signtag_with "$work/k-p384sub" "$p384sub_sub" v3.0.5
expect pass "tag kind: the test tag v3.0.6 was made" signtag_with "$work/k-p256sub" "$p256sub_sub" v3.0.6
expect pass "tag kind: the test tag v3.0.7 was made" signtag_with "$work/k-release" "$release_fpr" v3.0.7
expect pass "tag kind: ECDSA P-384 with SHA-384" vt v3.0.0 3.0.0
expect fail "tag kind: ECDSA P-256" vt v3.0.1 3.0.1
expect fail "tag kind: RSA" vt v3.0.2 3.0.2
expect fail "tag kind: Ed25519 with SHA-1" vt v3.0.3 3.0.3
expect pass "tag kind: Ed25519 with SHA-256" vt v3.0.4 3.0.4
expect fail "tag kind: a P-384 primary key, signed by its P-256 subkey" vt v3.0.5 3.0.5
expect fail "tag kind: a P-256 primary key, signed by its P-384 subkey" vt v3.0.6 3.0.6
expect pass "tag kind: Ed25519 with SHA-512 (the release key's kind)" vt v3.0.7 3.0.7
echo "openpgp $p384_fpr release P-384 Key" > "$work/two"; echo "openpgp $release_fpr release Release Test Key" >> "$work/two"
cp "$work/two" "$repo/RELEASE-SIGNERS"
expect pass "tag kind: --release-signers names an Ed25519 and a P-384 key; the P-384 key signed" rs "$release_fpr $p384_fpr" v3.0.0 3.0.0
expect pass "tag kind: the same; the Ed25519 key signed" rs "$p384_fpr $release_fpr" v3.0.7 3.0.7
expect fail "tag kind: the same; a P-256 key that is not listed signed" rs "$release_fpr $p384_fpr" v3.0.1 3.0.1

# The key shapes and lifetimes of the hardware tag keys: an ECDSA P-384 primary key that signs itself (with an
# authentication subkey and an ECDH encryption subkey beside it), a P-384 signing subkey, and keys that expire.
# Times are set with gpg's faked system time, through $work/faked-gpg only (the tags' gpg.program and every key step);
# the check itself runs at the real time. The faked clock is FROZEN (the time ends in "!"): a running faked clock starts
# at the given second when each gpg process starts and moves on with the real clock, so a key made in one process can
# carry the next second and a tag signed in another process the given one; gpg then refuses the key ("created 1 second
# in the future") and the tag is not made.
xr="$work/expiry-repo"
git init --quiet "$xr"
git -C "$xr" config user.name "Release Test"
git -C "$xr" config user.email "release-test@example.invalid"
git -C "$xr" config commit.gpgsign false
git -C "$xr" config tag.gpgsign false
cp "$here/verify-tag.sh" "$xr/verify-tag.sh"
printf '#!/usr/bin/env bash\nexec gpg --faked-system-time "$FAKED!" "$@"\n' > "$work/faked-gpg" && chmod +x "$work/faked-gpg"
fgpg() { # fgpg HOME FAKED ARGS...: gpg in key home HOME, its clock frozen at FAKED
  GNUPGHOME=$1 FAKED=$2 "$work/faked-gpg" "${@:3}"
}
xkey() { # xkey HOME UID ALGO USAGE EXPIRE FAKED -> prints the primary fingerprint
  mkdir -p "$1" && chmod 700 "$1"
  fgpg "$1" "$6" --batch --quiet --passphrase '' --quick-gen-key "$2" "$3" "$4" "$5" 2>> "$keylog"
  GNUPGHOME=$1 gpg --batch --with-colons --list-keys 2>> "$keylog" | awk -F: '/^fpr/ {print $10; exit}'
}
nth_fpr() { GNUPGHOME=$1 gpg --batch --with-colons --list-keys 2>> "$keylog" | awk -F: -v n="$2" '/^fpr/ {i++; if (i == n) {print $10; exit}}'; }
# like the hardware keys: primary P-384 signs and certifies, an authentication subkey, an ECDH encryption subkey
hw_fpr=$(xkey "$work/x-hw" "Hardware-Shaped Key (test only)" nistp384 sign,cert never 20261204T000000)
fgpg "$work/x-hw" 20261204T000000 --batch --quiet --passphrase '' --quick-add-key "$hw_fpr" nistp384/ecdsa auth never 2>> "$keylog" ||
  setup_failed "add the authentication subkey of x-hw"
fgpg "$work/x-hw" 20261204T000000 --batch --quiet --passphrase '' --quick-add-key "$hw_fpr" nistp384 encr never 2>> "$keylog" ||
  setup_failed "add the encryption subkey of x-hw"
# a P-384 primary key with a P-384 signing subkey
ps_fpr=$(xkey "$work/x-ps" "P-384 Signing Subkey (test only)" nistp384 cert never 20261204T000000)
fgpg "$work/x-ps" 20261204T000000 --batch --quiet --passphrase '' --quick-add-key "$ps_fpr" nistp384/ecdsa sign never 2>> "$keylog" ||
  setup_failed "add the signing subkey of x-ps"
ps_sub=$(nth_fpr "$work/x-ps" 2)
# made 2026-01-01, expires 2026-06-01; a tag signed 2026-03-01
ex_fpr=$(xkey "$work/x-ex" "Expired Key (test only)" nistp384 sign,cert 2026-06-01 20260101T000000)
# a signing subkey made 2026-01-01 that expires 2026-06-01, its primary key without expiry; a tag signed 2026-03-01
es_fpr=$(xkey "$work/x-es" "Expired Subkey (test only)" nistp384 cert never 20260101T000000)
fgpg "$work/x-es" 20260101T000000 --batch --quiet --passphrase '' --quick-add-key "$es_fpr" nistp384/ecdsa sign 2026-06-01 2>> "$keylog" ||
  setup_failed "add the signing subkey of x-es"
es_sub=$(nth_fpr "$work/x-es" 2)
# made 2026-01-01 without expiry; a tag signed 2026-05-01; a later self-signature (dated 2026-02-01) ends it 2026-03-01
# (the published key, RELEASE-SIGNERS.asc, carries that self-signature): signed after its expiry
la_fpr=$(xkey "$work/x-la" "Expiry Set Earlier (test only)" nistp384 sign,cert never 20260101T000000)
GNUPGHOME="$work/x-la" gpgconf --kill gpg-agent 2>> "$keylog" ||
  setup_failed "stop the gpg-agent of x-la"
cp -r "$work/x-la" "$work/x-la2"
fgpg "$work/x-la2" 20260201T000000 --batch --quiet --passphrase '' --quick-set-expire "$la_fpr" 2026-03-01 2>> "$keylog" ||
  setup_failed "set the expiry of x-la2"
# a primary key without expiry and a signing subkey that expires 2026-06-01, both made 2026-01-01; a tag signed
# 2026-04-01 by the subkey; a later self-signature (dated 2026-02-01, in the published copy) ends the primary key
# 2026-03-01: signed after the primary key's expiry, before the subkey's
pe_fpr=$(xkey "$work/x-pe" "Primary Expired Before (test only)" nistp384 cert never 20260101T000000)
fgpg "$work/x-pe" 20260101T000000 --batch --quiet --passphrase '' --quick-add-key "$pe_fpr" nistp384/ecdsa sign 2026-06-01 2>> "$keylog" ||
  setup_failed "add the signing subkey of x-pe"
pe_sub=$(nth_fpr "$work/x-pe" 2)
GNUPGHOME="$work/x-pe" gpgconf --kill gpg-agent 2>> "$keylog" ||
  setup_failed "stop the gpg-agent of x-pe"
cp -r "$work/x-pe" "$work/x-pe2"
fgpg "$work/x-pe2" 20260201T000000 --batch --quiet --passphrase '' --quick-set-expire "$pe_fpr" 2026-03-01 2>> "$keylog" ||
  setup_failed "set the expiry of x-pe2"
# revoked (its revocation certificate, made with the key, imported into the published copy)
rv_fpr=$(xkey "$work/x-rv" "Revoked Key (test only)" nistp384 sign,cert never 20261204T000000)
mkdir -p "$work/x-rv2" && chmod 700 "$work/x-rv2"
export_keys "$work/x-rv.pub" "$work/x-rv"
sed 's/^:-----BEGIN/-----BEGIN/' "$work/x-rv/openpgp-revocs.d/$rv_fpr.rev" > "$work/x-rv.rev"
GNUPGHOME="$work/x-rv2" gpg --batch --quiet --import "$work/x-rv.pub" "$work/x-rv.rev" 2>> "$keylog" ||
  setup_failed "import the revoked key into x-rv2"
for f in hw_fpr ps_fpr ps_sub ex_fpr es_fpr es_sub la_fpr rv_fpr pe_fpr pe_sub; do
  [ -n "${!f}" ] || setup_failed "make the test key $f"
done
{
  for f in "$hw_fpr" "$ps_fpr" "$ex_fpr" "$es_fpr" "$la_fpr" "$rv_fpr" "$pe_fpr"; do echo "openpgp $f release Key Of A Shape"; done
} > "$xr/RELEASE-SIGNERS"
export_keys "$xr/RELEASE-SIGNERS.asc" "$work/x-hw" "$work/x-ps" "$work/x-ex" "$work/x-es" "$work/x-la2" "$work/x-rv2" "$work/x-pe2"
git -C "$xr" add verify-tag.sh RELEASE-SIGNERS RELEASE-SIGNERS.asc && git -C "$xr" commit --quiet -m shapes
# the keys as made: each one's entries, creation times and own usage (the cases below rely on them; the expiry dates
# are not compared: gpg sets a date given to --quick-set-expire at noon local time, and the expiry cases check them)
key_shapes() {
  local k
  for k in x-hw x-ps x-ex x-es x-la x-la2 x-rv x-pe x-pe2; do
    printf '%s' "$k"
    GNUPGHOME="$work/$k" gpg --batch --with-colons --list-keys 2>> "$keylog" |
      awk -F: '/^(pub|sub):/ {u = $12; gsub(/[A-Z]/, "", u); printf " %s/%s/%s", $1, $6, u}'
    echo
  done
}
shapes_as_made() { # 1796342400 = 2026-12-04T00:00:00Z, 1767225600 = 2026-01-01T00:00:00Z
  key_shapes | diff - <(printf '%s\n' \
    "x-hw pub/1796342400/sc sub/1796342400/a sub/1796342400/e" "x-ps pub/1796342400/c sub/1796342400/s" \
    "x-ex pub/1767225600/sc" "x-es pub/1767225600/c sub/1767225600/s" "x-la pub/1767225600/sc" "x-la2 pub/1767225600/sc" \
    "x-rv pub/1796342400/sc" "x-pe pub/1767225600/c sub/1767225600/s" "x-pe2 pub/1767225600/c sub/1767225600/s")
}
expect pass "tag shape: the test keys have the parts, creation times and usages the cases below rely on" shapes_as_made
frozen_clock() { # a signature made 1.3 s after gpg starts carries the second the wrapper was given
  (sleep 1.3; echo x) | fgpg "$work/x-hw" 20261204T000000 --batch --quiet --local-user "$hw_fpr!" --sign 2>> "$keylog" |
    GNUPGHOME="$work/x-hw" gpg --batch --list-packets > "$work/frozen.out" 2>&1
  awk '/^:signature packet:/ {s = 1} s && / created / {print; exit}' "$work/frozen.out" | grep -q -F ' created 1796342400,' ||
    { cat "$work/frozen.out"; return 1; }
}
expect pass "tag shape: the faked clock is frozen (a signature made 1.3 s after gpg starts carries the given second)" frozen_clock
one_wrapper() { # the faked time is given in one place only: the wrapper (outside comments)
  [ "$(grep -v '^ *#' "$here/test-release-scripts.sh" | grep -c -F -e '--faked-system''-time')" = 1 ]
}
expect pass "tag shape: gpg is given a faked time only through the wrapper that freezes it" one_wrapper
xsign() { # xsign KEYHOME SIGNING_KEY NAME FAKED
  FAKED=$4 GNUPGHOME=$1 git -C "$xr" -c "gpg.program=$work/faked-gpg" -c "user.signingkey=$2!" tag -s -m "release $3" "$3" && tag_made "$xr" "$3"
}
expect pass "tag shape: the test tag v4.0.0 was made" xsign "$work/x-hw" "$hw_fpr" v4.0.0 20261204T000000
expect pass "tag shape: the test tag v4.0.1 was made" xsign "$work/x-ps" "$ps_sub" v4.0.1 20261204T000000
expect pass "tag shape: the test tag v4.0.2 was made" xsign "$work/x-ex" "$ex_fpr" v4.0.2 20260301T000000
expect pass "tag shape: the test tag v4.0.3 was made" xsign "$work/x-es" "$es_sub" v4.0.3 20260301T000000
expect pass "tag shape: the test tag v4.0.4 was made" xsign "$work/x-la" "$la_fpr" v4.0.4 20260501T000000
expect pass "tag shape: the test tag v4.0.5 was made" xsign "$work/x-rv" "$rv_fpr" v4.0.5 20261204T000000
expect pass "tag shape: the test tag v4.0.6 was made" xsign "$work/x-pe" "$pe_sub" v4.0.6 20260401T000000
xv() { (cd "$xr" && ./verify-tag.sh "$@"); }
expect pass "tag shape: a hardware-shaped key (P-384 primary signs; auth and ECDH subkeys beside it)" xv v4.0.0 4.0.0
expect pass "tag shape: the same, its fingerprint the one --release-signers names among others" \
  xv --release-signers "$hw_fpr $ps_fpr $ex_fpr $es_fpr $la_fpr $rv_fpr $pe_fpr" v4.0.0 4.0.0
expect pass "tag shape: signed by a P-384 signing subkey of a P-384 primary key" xv v4.0.1 4.0.1
expect pass "tag expiry: signed 2026-03-01 by a key that expired 2026-06-01" xv v4.0.2 4.0.2
expect pass "tag expiry: signed 2026-03-01 by a signing subkey that expired 2026-06-01" xv v4.0.3 4.0.3
expect fail "tag expiry: signed 2026-05-01 by a key whose published self-signature ends it 2026-03-01" xv v4.0.4 4.0.4
expect fail "tag expiry: signed by a revoked key" xv v4.0.5 4.0.5
expect fail "tag expiry: signed 2026-04-01 by a subkey valid to 2026-06-01, its primary key ended 2026-03-01" xv v4.0.6 4.0.6

# A retired tag key, and the statement by which it names the new tag keys (RELEASE-SIGNERS-TRANSITION, its detached
# OpenPGP signature RELEASE-SIGNERS-TRANSITION.asc). The release key above plays the old key, retired; the P-384 key and
# the Ed25519 SHA-256 key are the new keys.
new_sorted=$(printf '%s\n' "$p384_fpr" "$edsha256_fpr" | LC_ALL=C sort)
retire_signers() { # RELEASE-SIGNERS with the old key retired, the two new keys release
  { echo "openpgp $release_fpr retired Old Tag Key"; echo "openpgp $p384_fpr release New Tag Key P-384"; echo "openpgp $edsha256_fpr release New Tag Key Ed25519"; } > "$repo/RELEASE-SIGNERS"
}
statement_text() { # statement_text RETIRED DATE NEW...
  local retired=$1 date=$2 f
  shift 2
  printf 'requisition-release-openpgp-transition/v1\nretired %s\n' "$retired"
  for f in "$@"; do printf 'new %s\n' "$f"; done
  printf 'date %s\n' "$date"
}
sign_statement() { # sign_statement KEYHOME KEY: detached, armored signature of RELEASE-SIGNERS-TRANSITION
  rm -f "$repo/RELEASE-SIGNERS-TRANSITION.asc"
  GNUPGHOME=$1 gpg --batch --quiet --armor --local-user "$2!" --detach-sign --output "$repo/RELEASE-SIGNERS-TRANSITION.asc" "$repo/RELEASE-SIGNERS-TRANSITION" 2>> "$keylog" ||
    setup_failed "sign the transition statement with $2"
}
good_statement() {
  statement_text "$release_fpr" 2026-12-04 $new_sorted > "$repo/RELEASE-SIGNERS-TRANSITION"
  sign_statement "$work/k-release" "$release_fpr"
}
retire_signers
expect fail "tag transition: a retired key listed, no statement" vt v3.0.0 3.0.0
good_statement
expect pass "tag transition: the old key's statement names the new keys; the P-384 key signed the tag" vt v3.0.0 3.0.0
expect pass "tag transition: the same; the other new key signed" vt v3.0.4 3.0.4
expect fail "tag transition: the retired key signed the tag" vt v3.0.7 3.0.7
expect pass "tag transition: the old key expected (--retired-signer)" vt --retired-signer "$release_fpr" v3.0.0 3.0.0
expect fail "tag transition: another old key expected" vt --retired-signer "$p384_fpr" v3.0.0 3.0.0
expect pass "tag transition: --release-signers names the new keys" rs "$p384_fpr $edsha256_fpr" v3.0.0 3.0.0
expect pass "tag transition: --release-signers names the new keys, the old key expected" vt --release-signers "$edsha256_fpr $p384_fpr" --retired-signer "$release_fpr" v3.0.0 3.0.0
expect fail "tag transition: --release-signers also names the retired key" rs "$p384_fpr $edsha256_fpr $release_fpr" v3.0.0 3.0.0
expect fail "tag transition: --release-signers names one new key" rs "$p384_fpr" v3.0.0 3.0.0
mv "$repo/RELEASE-SIGNERS-TRANSITION.asc" "$work/st.asc"
expect fail "tag transition: the signature file missing" vt v3.0.0 3.0.0
mv "$work/st.asc" "$repo/RELEASE-SIGNERS-TRANSITION.asc"
sign_statement "$work/k-p384" "$p384_fpr"
expect fail "tag transition: the statement signed by a new key, not the retired one" vt v3.0.0 3.0.0
good_statement
cat "$repo/RELEASE-SIGNERS-TRANSITION.asc" > "$work/st2.asc"
GNUPGHOME="$work/k-release" gpg --batch --quiet --armor --local-user "$release_fpr!" --detach-sign --output - "$repo/RELEASE-SIGNERS-TRANSITION" 2>> "$keylog" >> "$work/st2.asc" ||
  setup_failed "sign the transition statement a second time"
cp "$work/st2.asc" "$repo/RELEASE-SIGNERS-TRANSITION.asc"
expect fail "tag transition: two signatures in the signature file" vt v3.0.0 3.0.0
good_statement
sed -i 's/^date 2026-12-04$/date 2026-12-05/' "$repo/RELEASE-SIGNERS-TRANSITION"
expect fail "tag transition: the statement changed after it was signed" vt v3.0.0 3.0.0
bad_statement() { # bad_statement NAME TEXT: a statement of a wrong form, signed by the retired key
  printf '%b' "$2" > "$repo/RELEASE-SIGNERS-TRANSITION"
  sign_statement "$work/k-release" "$release_fpr"
  expect fail "tag transition: a statement signed by the retired key, $1" vt v3.0.0 3.0.0
}
n1=$(printf '%s\n' "$new_sorted" | head -1); n2=$(printf '%s\n' "$new_sorted" | tail -1)
bad_statement "naming one of the two new keys" "requisition-release-openpgp-transition/v1\nretired $release_fpr\nnew $n1\ndate 2026-12-04\n"
bad_statement "the new keys in descending order" "requisition-release-openpgp-transition/v1\nretired $release_fpr\nnew $n2\nnew $n1\ndate 2026-12-04\n"
bad_statement "a new key named twice" "requisition-release-openpgp-transition/v1\nretired $release_fpr\nnew $n1\nnew $n1\nnew $n2\ndate 2026-12-04\n"
bad_statement "naming the retired key as a new key too" "requisition-release-openpgp-transition/v1\nretired $release_fpr\nnew $n1\nnew $n2\nnew $release_fpr\ndate 2026-12-04\n"
bad_statement "naming another retired key" "requisition-release-openpgp-transition/v1\nretired $p256_fpr\nnew $n1\nnew $n2\ndate 2026-12-04\n"
bad_statement "a date that does not exist" "requisition-release-openpgp-transition/v1\nretired $release_fpr\nnew $n1\nnew $n2\ndate 2026-02-29\n"
bad_statement "a date of another form" "requisition-release-openpgp-transition/v1\nretired $release_fpr\nnew $n1\nnew $n2\ndate 2026-2-28\n"
bad_statement "no date" "requisition-release-openpgp-transition/v1\nretired $release_fpr\nnew $n1\nnew $n2\n"
bad_statement "another format" "requisition-release-openpgp-transition/v2\nretired $release_fpr\nnew $n1\nnew $n2\ndate 2026-12-04\n"
bad_statement "a line more" "requisition-release-openpgp-transition/v1\nretired $release_fpr\nnew $n1\nnew $n2\nnote x\ndate 2026-12-04\n"
bad_statement "lines ending in CR LF" "requisition-release-openpgp-transition/v1\r\nretired $release_fpr\r\nnew $n1\r\nnew $n2\r\ndate 2026-12-04\r\n"
bad_statement "its last line without a newline" "requisition-release-openpgp-transition/v1\nretired $release_fpr\nnew $n1\nnew $n2\ndate 2026-12-04"
bad_statement "a fingerprint in lower case" "requisition-release-openpgp-transition/v1\nretired $(echo "$release_fpr" | tr 'A-F' 'a-f')\nnew $n1\nnew $n2\ndate 2026-12-04\n"
bad_statement "a blank line" "requisition-release-openpgp-transition/v1\n\nretired $release_fpr\nnew $n1\nnew $n2\ndate 2026-12-04\n"
# bash's read drops a NUL byte without a word, so only the printable-ASCII rule sees it
bad_statement "a NUL byte in a line" "requisition-release-openpgp-transition/v1\nretired $release_fpr\nnew $n1\\0\nnew $n2\ndate 2026-12-04\n"
statement_text "$release_fpr" 2028-02-29 $new_sorted > "$repo/RELEASE-SIGNERS-TRANSITION"; sign_statement "$work/k-release" "$release_fpr"
expect pass "tag transition: a statement dated 29 February of a leap year" vt v3.0.0 3.0.0
# the statement's signer must be a key of an accepted kind, listed retired, and the only retired key
{ echo "openpgp $rsa_fpr retired Old RSA Key"; echo "openpgp $p384_fpr release New Tag Key P-384"; echo "openpgp $edsha256_fpr release New Tag Key Ed25519"; } > "$repo/RELEASE-SIGNERS"
statement_text "$rsa_fpr" 2026-12-04 $new_sorted > "$repo/RELEASE-SIGNERS-TRANSITION"; sign_statement "$work/k-rsa" "$rsa_fpr"
expect fail "tag transition: the statement signed by a retired RSA key" vt v3.0.0 3.0.0
retire_signers; echo "openpgp $p256_fpr retired Another Old Key" >> "$repo/RELEASE-SIGNERS"; good_statement
expect pass "tag transition: two retired keys listed, the statement signed by one of them" vt v3.0.0 3.0.0
expect pass "tag transition: the same, that key expected" vt --retired-signer "$release_fpr" v3.0.0 3.0.0
expect fail "tag transition: the same, the other retired key expected" vt --retired-signer "$p256_fpr" v3.0.0 3.0.0
# the two release keys of a later change both retired (as the two hardware keys will be): both listed retired, one of
# them signs the statement that names the new key, and the new key signs the tag
{ echo "openpgp $p384_fpr retired Old Hardware Key 1"; echo "openpgp $edsha256_fpr retired Old Hardware Key 2"; echo "openpgp $release_fpr release Next Tag Key"; } > "$repo/RELEASE-SIGNERS"
statement_text "$p384_fpr" 2026-12-04 "$release_fpr" > "$repo/RELEASE-SIGNERS-TRANSITION"
sign_statement "$work/k-p384" "$p384_fpr"
expect pass "tag transition: two retired keys, one of them names the new key, which signed the tag" vt --retired-signer "$p384_fpr" v3.0.7 3.0.7
expect pass "tag transition: the same, --release-signers names the new key" vt --release-signers "$release_fpr" v3.0.7 3.0.7
expect fail "tag transition: the same, a retired key signed the tag" vt v3.0.0 3.0.0
sign_statement "$work/k-p384sub" "$p384sub_fpr"
expect fail "tag transition: the same statement signed by a key not listed retired" vt v3.0.7 3.0.7
cp "$work/two" "$repo/RELEASE-SIGNERS"; good_statement
expect fail "tag transition: a statement present, its signer not listed as retired" vt v3.0.0 3.0.0
# the one retired key listed is the old key; the statement names as retired, and is signed by, another key of an
# accepted kind (a P-384 primary key that signs), which RELEASE-SIGNERS does not list as retired
retire_signers
statement_text "$p384sub_fpr" 2026-12-04 $new_sorted > "$repo/RELEASE-SIGNERS-TRANSITION"
sign_statement "$work/k-p384sub" "$p384sub_fpr"
expect fail "tag transition: the statement names and is signed by a key not listed as retired (another one is)" vt v3.0.0 3.0.0
rm -f "$repo/RELEASE-SIGNERS-TRANSITION" "$repo/RELEASE-SIGNERS-TRANSITION.asc"
expect fail "tag transition: --retired-signer, no statement" vt --retired-signer "$release_fpr" v3.0.0 3.0.0
expect usage "tag transition: --retired-signer in lower case" vt --retired-signer "$(echo "$release_fpr" | tr 'A-F' 'a-f')" v3.0.0 3.0.0
expect usage "tag transition: --retired-signer given twice" vt --retired-signer "$release_fpr" --retired-signer "$release_fpr" v3.0.0 3.0.0
expect usage "tag transition: --retired-signer with no value" vt --retired-signer
git -C "$repo" checkout --quiet -f "$first"
cmp -s "$work/signers.before-kinds" "$repo/RELEASE-SIGNERS" && cmp -s "$work/asc.before-kinds" "$repo/RELEASE-SIGNERS.asc" ||
  { echo "the test repository was not restored after the kinds"; exit 2; }
expect pass "tag: restored after the kinds" vt v1.0.0 1.0.0

# ---- check-sums.sh -----------------------------------------------------------------------------------------------
cs="$here/check-sums.sh"
d="$work/sums"
mkdir -p "$d/out"
printf 'one\n' > "$d/out/a.whl"
printf 'two\n' > "$d/out/b.tar.gz"
(cd "$d/out" && sha256sum a.whl b.tar.gz) > "$d/SUMS"
expect pass "sums: the files named, each equal" "$cs" "$d/SUMS" "$d/out"
printf 'two!\n' > "$d/out/b.tar.gz"
expect fail "sums: one byte changed" "$cs" "$d/SUMS" "$d/out"
printf 'two\n' > "$d/out/b.tar.gz"
printf 'x\n' > "$d/out/c.txt"
expect fail "sums: a file not named" "$cs" "$d/SUMS" "$d/out"
mv "$d/out/c.txt" "$work/c.txt"
mv "$d/out/a.whl" "$work/a.whl"
expect fail "sums: a named file missing" "$cs" "$d/SUMS" "$d/out"
mv "$work/a.whl" "$d/out/a.whl"
mkdir "$d/out/sub"
expect fail "sums: a folder among the files" "$cs" "$d/SUMS" "$d/out"
rmdir "$d/out/sub"
mv "$d/out/a.whl" "$work/a.whl"
ln -s "$work/a.whl" "$d/out/a.whl"
expect fail "sums: a named file that is a link to a file with the reviewed bytes" "$cs" "$d/SUMS" "$d/out"
rm "$d/out/a.whl"
mv "$work/a.whl" "$d/out/a.whl"
(cat "$d/SUMS"; head -1 "$d/SUMS") > "$d/SUMS2"
expect fail "sums: a file named twice" "$cs" "$d/SUMS2" "$d/out"
sed 's/  /  .\//' "$d/SUMS" > "$d/SUMS3"
expect fail "sums: a name with a folder" "$cs" "$d/SUMS3" "$d/out"
sed '1s/^[0-9a-f]*/\U&/' "$d/SUMS" > "$d/SUMS4"
expect fail "sums: a digest not in lower-case hex" "$cs" "$d/SUMS4" "$d/out"
: > "$d/SUMS5"
expect fail "sums: an empty list" "$cs" "$d/SUMS5" "$d/out"
mkdir "$d/empty"
expect fail "sums: an empty list and an empty folder" "$cs" "$d/SUMS5" "$d/empty"
expect pass "sums: restored" "$cs" "$d/SUMS" "$d/out"
# SHA-384 lists (RELEASE-SHA384SUMS, in the format of sha384sum)
(cd "$d/out" && sha384sum a.whl b.tar.gz) > "$d/SUMS384"
expect pass "sums: a SHA-384 list, the files named, each equal" "$cs" "$d/SUMS384" "$d/out"
printf 'two!\n' > "$d/out/b.tar.gz"
expect fail "sums: a SHA-384 list, one byte changed" "$cs" "$d/SUMS384" "$d/out"
printf 'two\n' > "$d/out/b.tar.gz"
(head -1 "$d/SUMS"; tail -1 "$d/SUMS384") > "$d/SUMS6"
expect fail "sums: a list with a SHA-256 line and a SHA-384 line" "$cs" "$d/SUMS6" "$d/out"
sed '1s/^\([0-9a-f]\{64\}\)/\1ab/' "$d/SUMS" > "$d/SUMS7"
expect fail "sums: a digest of 66 hex digits" "$cs" "$d/SUMS7" "$d/out"
sed '1s/^[0-9a-f]\{96\}/&0/' "$d/SUMS384" > "$d/SUMS8"
expect fail "sums: a digest of 97 hex digits" "$cs" "$d/SUMS8" "$d/out"
(cd "$d/out" && sha384sum a.whl; sha384sum - < /dev/null | sed 's/-$/b.tar.gz/') > "$d/SUMS9"
expect fail "sums: a SHA-384 list, a file's digest that of other bytes" "$cs" "$d/SUMS9" "$d/out"
expect pass "sums: SHA-384 restored" "$cs" "$d/SUMS384" "$d/out"

# ---- hex-publish.sh (the kit only): the Hex key never on a command line -------------------------------------------
# A curl first on PATH writes down the arguments it was given and, when it is told to read its configuration from its
# standard input (--config -), that configuration; then it answers as hex.pm does (201 and the checksum of the file
# it was given, or HEX_STUB_CHECKSUM). Every other process of the same user can read a process's arguments
# (/proc/<pid>/cmdline), and process accounting and audit logs record them; a pipe is read by the receiving process only.
if [ -f "$here/hex-publish.sh" ]; then
  hx="$work/hex"
  mkdir -p "$hx/stubs" "$hx/temp"
  cat > "$hx/stubs/curl" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$HEX_STUB/argv"
: > "$HEX_STUB/config"
out=""
data=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --output) out=$2; shift ;;
    --data-binary) data=${2#@}; shift ;;
    --config) [ "$2" = - ] && cat > "$HEX_STUB/config"; shift ;;
  esac
  shift
done
printf '{"checksum": "%s"%s}' "${HEX_STUB_CHECKSUM:-$(sha256sum "$data" | cut -d' ' -f1)}" "${HEX_STUB_KIND:+, \"kind\": \"$HEX_STUB_KIND\"}" > "$out"
printf 201
STUB
  chmod +x "$hx/stubs/curl"
  printf 'package bytes\n' > "$hx/requisition_receipt_verifier-9.9.9.tar"
  hex_key="test0hex0key0not0a0real0one0000"
  hp() { PATH="$hx/stubs:$PATH" HEX_STUB="$hx" RUNNER_TEMP="$hx/temp" HEX_API_KEY="$hex_key" "$here/hex-publish.sh" "$hx/requisition_receipt_verifier-9.9.9.tar"; }
  expect pass "hex: the reviewed file is accepted with its checksum" hp
  # hex.pm holds a release published with an API key as staged, out of the registry until the owner approves it there:
  # the PASS line says so, never that the version is released
  hp_staged() {
    hp > "$hx/pass-line" 2>&1 || { cat "$hx/pass-line"; return 1; }
    grep -q -F "; staged: approve it on hex.pm (Staged releases) before it is in the registry" "$hx/pass-line" ||
      { cat "$hx/pass-line"; return 1; }
  }
  expect pass "hex: the PASS line says hex.pm staged the release and that it is approved there" hp_staged
  # the PASS line shows what hex.pm answered (its answer's kind, or none), beside the fixed instruction: the log shows
  # the answer, not only what was expected
  hp_kind() { # hp_kind KIND TEXT: with hex.pm answering KIND, the PASS line holds TEXT
    HEX_STUB_KIND=$1 hp > "$hx/kind-line" 2>&1 || { cat "$hx/kind-line"; return 1; }
    grep -q -F "$2" "$hx/kind-line" || { cat "$hx/kind-line"; return 1; }
  }
  expect pass "hex: the PASS line names the kind hex.pm answered" hp_kind staged "(hex.pm answered kind='staged')"
  expect pass "hex: the PASS line says when hex.pm answered no kind" hp_kind "" "(hex.pm answered kind=none)"
  # only an answer that says the release is staged or published passes: any other kind hex.pm answers (rejected, a kind
  # this script does not know) fails the step, so the GitHub release is not created over it
  expect pass "hex: hex.pm answered published: the PASS line says it is in the registry" hp_kind published "(hex.pm answered kind='published'), in the registry"
  expect fail "hex: hex.pm answered kind rejected" hp_kind rejected "PASS"
  expect fail "hex: hex.pm answered a kind this script does not know" hp_kind Staged "PASS"
  hp_kind_says() { # hp_kind_says KIND TEXT: with hex.pm answering KIND, the step fails and its line holds TEXT
    ! HEX_STUB_KIND=$1 hp > "$hx/kind-line" 2>&1 && grep -q -F "$2" "$hx/kind-line" || { cat "$hx/kind-line"; return 1; }
  }
  expect pass "hex: a kind rejected fails with the kind named" hp_kind_says rejected "hex-publish: FAIL: hex.pm answered kind='rejected'"
  key_not_in_argv() { ! grep -q -F -- "$hex_key" "$hx/argv"; }
  expect pass "hex: the key is not among curl's arguments" key_not_in_argv
  key_in_config() { grep -q -x -F -- "header = \"authorization: $hex_key\"" "$hx/config"; }
  expect pass "hex: the key reaches curl as one header line of the configuration on its standard input" key_in_config
  hp_other() { HEX_STUB_CHECKSUM=$(printf '0%.0s' $(seq 64)) hp; }
  expect fail "hex: hex.pm names another checksum" hp_other
  hp_key() { PATH="$hx/stubs:$PATH" HEX_STUB="$hx" RUNNER_TEMP="$hx/temp" HEX_API_KEY="$1" "$here/hex-publish.sh" "$hx/requisition_receipt_verifier-9.9.9.tar"; }
  expect fail "hex: a key that holds a double quote (it would end the configuration line's value)" hp_key 'abc"def'
  expect fail "hex: a key that holds a line feed (it would start a new configuration line)" hp_key $'abc\nurl = "https://example.invalid/"'
  expect fail "hex: no key" hp_key ""
fi

# ---- the ML-DSA-87 check of RELEASE-SHA256SUMS -------------------------------------------------------------------
m="$here/tests/mldsa"
if [ -f "$here/verify-release-sums.mjs" ]; then
  mv_check() { node "$here/verify-release-sums.mjs" "$@"; }
else
  # this repository's copies: the checker and the vendored ML-DSA verifier (one of each is tracked)
  py="$root/$(git -C "$root" ls-files '*verify_release_sums.py' | head -1)"
  mldsa="$root/$(git -C "$root" ls-files '*vendor/mldsa.py' | head -1)"
  [ -f "$py" ] && [ -f "$mldsa" ] || { echo "no verify_release_sums.py or vendored mldsa.py tracked"; exit 2; }
  mv_check() { python3 -I "$py" --mldsa "$mldsa" "$@"; }
fi
s="$work/mldsa"
mkdir -p "$s"
cp "$m/RELEASE-SHA256SUMS" "$m/RELEASE-SHA256SUMS.mldsa87.json" "$m/RELEASE-KEYS.json" "$s/"
key=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["keys"][0]["key_sha256"])' "$s/RELEASE-KEYS.json")
ck() { mv_check --sums "$s/RELEASE-SHA256SUMS" --signature "$s/RELEASE-SHA256SUMS.mldsa87.json" --keys "$s/RELEASE-KEYS.json" "$@"; }
expect pass "mldsa: valid signature by the test key, test keys allowed" ck --allow-test-keys
expect pass "mldsa: and the expected key" ck --allow-test-keys --expect-key "$key"
expect fail "mldsa: valid signature by a test key, test keys not allowed" ck
expect fail "mldsa: another expected key" ck --allow-test-keys --expect-key 0000000000000000000000000000000000000000000000000000000000000000
cp "$s/RELEASE-SHA256SUMS" "$work/sums.good"
python3 -I -c 'import sys; p=sys.argv[1]; b=bytearray(open(p,"rb").read()); b[0]^=1; open(p,"wb").write(b)' "$s/RELEASE-SHA256SUMS"
expect fail "mldsa: the digest list changed by one bit" ck --allow-test-keys
python3 -I - "$s" <<'PY'
import hashlib, json, sys
# the digest list changed and the signature file's signed_sha256 brought up to date: only the signature can refuse it
s = sys.argv[1]
sig = json.load(open(f"{s}/RELEASE-SHA256SUMS.mldsa87.json"))
sig["signed_sha256"] = hashlib.sha256(open(f"{s}/RELEASE-SHA256SUMS", "rb").read()).hexdigest()
open(f"{s}/RELEASE-SHA256SUMS.mldsa87.json", "w").write(json.dumps(sig, indent=2) + "\n")
PY
expect fail "mldsa: the digest list changed, its SHA-256 updated in the signature file" ck --allow-test-keys
cp "$work/sums.good" "$s/RELEASE-SHA256SUMS"
cp "$m/RELEASE-SHA256SUMS.mldsa87.json" "$s/"
edit_sig() { # edit_sig PYTHON_EXPRESSION_ON_sig
  python3 -I - "$s/RELEASE-SHA256SUMS.mldsa87.json" "$1" <<'PY'
import base64, json, sys
path, expr = sys.argv[1:]
sig = json.load(open(path))
exec(expr)
open(path, "w").write(json.dumps(sig, indent=2) + "\n")
PY
}
edit_sig 'b = bytearray(base64.b64decode(sig["signature"])); b[100] ^= 1; sig["signature"] = base64.b64encode(bytes(b)).decode()'
expect fail "mldsa: the signature changed by one bit" ck --allow-test-keys
cp "$m/RELEASE-SHA256SUMS.mldsa87.json" "$s/"
edit_sig 'sig["key_sha256"] = "0" * 64'
expect fail "mldsa: the signature names a key the key file does not list" ck --allow-test-keys
cp "$m/RELEASE-SHA256SUMS.mldsa87.json" "$s/"
edit_sig 'sig["context"] = "x"'
expect fail "mldsa: a context string other than the empty one" ck --allow-test-keys
cp "$m/RELEASE-SHA256SUMS.mldsa87.json" "$s/"
edit_sig 'sig["extra"] = 1'
expect fail "mldsa: a member the format does not have" ck --allow-test-keys
cp "$m/RELEASE-SHA256SUMS.mldsa87.json" "$s/"
sed -i 's/"algorithm": "ML-DSA-87",/"algorithm":  "ML-DSA-87",/' "$s/RELEASE-SHA256SUMS.mldsa87.json"
expect fail "mldsa: the signature file not in its canonical form" ck --allow-test-keys
cp "$m/RELEASE-SHA256SUMS.mldsa87.json" "$s/"
sed -i '0,/"status": "test",/s//"status": "release",\n      "status": "test",/' "$s/RELEASE-KEYS.json"
expect fail "mldsa: the key file names status twice (release, then test)" ck
expect fail "mldsa: the same, test keys allowed" ck --allow-test-keys
cp "$m/RELEASE-KEYS.json" "$s/"
python3 -I - "$s/RELEASE-KEYS.json" <<'PY'
import json, sys
# the key relabelled as a release key: the label and status are not signed, so only --expect-key or the published
# release key list can tell; the check here is that the signature itself still verifies (it does) and nothing else
path = sys.argv[1]
keys = json.load(open(path))
keys["keys"][0]["status"] = "release"
open(path, "w").write(json.dumps(keys, indent=2) + "\n")
PY
expect pass "mldsa: a test key relabelled release verifies (why --expect-key is the check that matters)" ck
expect fail "mldsa: a test key relabelled release, with the release key expected" ck --expect-key 1111111111111111111111111111111111111111111111111111111111111111
cp "$m/RELEASE-KEYS.json" "$s/"
python3 -I - "$s/RELEASE-KEYS.json" <<'PY'
import base64, json, sys
path = sys.argv[1]
keys = json.load(open(path))
raw = bytearray(base64.b64decode(keys["keys"][0]["public_key"])); raw[40] ^= 1
keys["keys"][0]["public_key"] = base64.b64encode(bytes(raw)).decode()
open(path, "w").write(json.dumps(keys, indent=2) + "\n")
PY
expect fail "mldsa: the public key changed, key_sha256 not" ck --allow-test-keys
cp "$m/RELEASE-KEYS.json" "$s/"
python3 -I - "$s" <<'PY'
import json, sys
# key_sha256 wrong in the key file, and the signature file names that same wrong value: only the check that
# key_sha256 is the SHA-256 of public_key refuses it
s = sys.argv[1]
keys = json.load(open(f"{s}/RELEASE-KEYS.json"))
keys["keys"][0]["key_sha256"] = "2" * 64
open(f"{s}/RELEASE-KEYS.json", "w").write(json.dumps(keys, indent=2) + "\n")
sig = json.load(open(f"{s}/RELEASE-SHA256SUMS.mldsa87.json"))
sig["key_sha256"] = "2" * 64
open(f"{s}/RELEASE-SHA256SUMS.mldsa87.json", "w").write(json.dumps(sig, indent=2) + "\n")
PY
expect fail "mldsa: key_sha256 is not the SHA-256 of the public key (both files agree on it)" ck --allow-test-keys
cp "$m/RELEASE-SHA256SUMS.mldsa87.json" "$s/"
cp "$m/RELEASE-KEYS.json" "$s/"
expect pass "mldsa: restored" ck --allow-test-keys
# a byte order mark before the JSON text: both checkers refuse it (the canonical form has none)
for f in RELEASE-KEYS.json RELEASE-SHA256SUMS.mldsa87.json; do
  printf '\357\273\277' > "$work/bom" && cat "$m/$f" >> "$work/bom" && mv "$work/bom" "$s/$f"
  expect fail "mldsa: $f starts with a byte order mark" ck --allow-test-keys
  cp "$m/$f" "$s/"
done
# --release-key: the key's SHA-256 held outside the tree (the publish job passes the release environment's variable);
# the signature must be by it and RELEASE-KEYS.json must list exactly that one key, with the status release
expect fail "mldsa: --release-key, the key file's one key has the status test" ck --release-key "$key"
relabel() { # relabel STATUS: the key file's one entry with that status (the status is not signed)
  python3 -I - "$s/RELEASE-KEYS.json" "$1" <<'PY'
import json, sys
path, status = sys.argv[1:]
keys = json.load(open(path))
keys["keys"][0]["status"] = status
open(path, "w").write(json.dumps(keys, indent=2) + "\n")
PY
}
relabel release
expect pass "mldsa: --release-key names the key file's one key, status release" ck --release-key "$key"
expect fail "mldsa: --release-key names another key" ck --release-key 1111111111111111111111111111111111111111111111111111111111111111
expect usage "mldsa: --release-key not 64 lower-case hex digits" ck --release-key "$(echo "$key" | tr 'a-f' 'A-F')"
expect usage "mldsa: --release-key empty" ck --release-key ""
expect usage "mldsa: --release-key with no value" ck --release-key
expect usage "mldsa: --release-key given twice" ck --release-key "$key" --release-key "$key"
expect usage "mldsa: --release-key with --allow-test-keys" ck --allow-test-keys --release-key "$key"
expect usage "mldsa: --release-key with --expect-key" ck --expect-key "$key" --release-key "$key"
python3 -I - "$s/RELEASE-KEYS.json" <<'PY'
import base64, hashlib, json, sys
# a second key beside the signing key (another public key, its own SHA-256): the key file no longer names exactly one
path = sys.argv[1]
keys = json.load(open(path))
other = dict(keys["keys"][0])
raw = bytearray(base64.b64decode(other["public_key"])); raw[7] ^= 1
other["public_key"] = base64.b64encode(bytes(raw)).decode()
other["key_sha256"] = hashlib.sha256(bytes(raw)).hexdigest()
keys["keys"].append(other)
open(path, "w").write(json.dumps(keys, indent=2) + "\n")
PY
expect pass "mldsa: a second release key in the key file, no --release-key" ck
expect fail "mldsa: a second release key in the key file, --release-key names the signing key" ck --release-key "$key"
cp "$m/RELEASE-KEYS.json" "$s/"
expect pass "mldsa: restored again" ck --allow-test-keys
if [ -n "${py:-}" ]; then
  cp "$mldsa" "$work/mldsa.py"
  printf '\n' >> "$work/mldsa.py"
  expect fail "mldsa: the vendored verifier changed" python3 -I "$py" --mldsa "$work/mldsa.py" --sums "$s/RELEASE-SHA256SUMS" \
    --signature "$s/RELEASE-SHA256SUMS.mldsa87.json" --keys "$s/RELEASE-KEYS.json" --allow-test-keys
fi

# ---- the ML-DSA-87 checks of key file v2: SHA-384 list, retired, standby, the key transition statement ----------
# The case files in tests/mldsa-v2/ were made once with three test keys (OpenSSL 3.5.9; tests/mldsa-v2/README.md):
# T2 (status test, relabelled release in a copy where a case needs it) signs both digest lists; T1 is retired and
# signed past/RELEASE-SHA256SUMS before (its entry names that list) and unlisted/RELEASE-SHA256SUMS after; T3 is
# standby and signed standby/RELEASE-SHA256SUMS; T2 also signed notalist/RELEASE-SHA256SUMS, which is no digest list;
# T1 signed RELEASE-KEY-TRANSITION.json, which names T2.
m2="$here/tests/mldsa-v2"
reset_v2() { v=$(mktemp -d "$work/mldsa-v2.XXXXXX") && cp -r "$m2"/. "$v"/; }  # a new copy of the case files
reset_v2
t1=$(python3 -I -c 'import json,sys; print([k for k in json.load(open(sys.argv[1]))["keys"] if k["status"] == "retired"][0]["key_sha256"])' "$v/RELEASE-KEYS.json")
t2=$(python3 -I -c 'import json,sys; print([k for k in json.load(open(sys.argv[1]))["keys"] if k["status"] == "test"][0]["key_sha256"])' "$v/RELEASE-KEYS.json")
edit_json() { # edit_json FILE PYTHON_STATEMENTS_ON_x: rewrites FILE in its canonical form after the change
  python3 -I - "$1" "$2" <<'PY'
import base64, hashlib, json, sys
path, expr = sys.argv[1:]
x = json.load(open(path))
exec(expr)
open(path, "w", encoding="utf-8").write(json.dumps(x, indent=2, ensure_ascii=False) + "\n")
PY
}
release_t2() { edit_json "$v/RELEASE-KEYS.json" 'x["keys"][0]["status"] = "release"'; }
k2() { mv_check --keys "$v/RELEASE-KEYS.json" "$@"; }
s256() { echo --sums "$v/${1:-}RELEASE-SHA256SUMS" --signature "$v/${1:-}RELEASE-SHA256SUMS.mldsa87.json"; }
s384() { echo --sums "$v/RELEASE-SHA384SUMS" --signature "$v/RELEASE-SHA384SUMS.mldsa87.json"; }
tr_() { echo --transition "$v/RELEASE-KEY-TRANSITION.json" --transition-signature "$v/RELEASE-KEY-TRANSITION.mldsa87.json"; }
expect pass "v2: the SHA-256 list, signed by the new key (test), test keys allowed" k2 $(s256) --allow-test-keys
expect pass "v2: the SHA-384 list, signed by the new key (test), test keys allowed" k2 $(s384) --allow-test-keys
expect pass "v2: the SHA-384 list, and the expected key" k2 $(s384) --allow-test-keys --expect-key "$t2"
expect fail "v2: the SHA-384 list, test keys not allowed" k2 $(s384)
expect fail "v2: the SHA-384 list, another expected key" k2 $(s384) --allow-test-keys --expect-key "$t1"
expect fail "v2: the SHA-384 list's signature given for the SHA-256 list" k2 --sums "$v/RELEASE-SHA256SUMS" --signature "$v/RELEASE-SHA384SUMS.mldsa87.json" --allow-test-keys
python3 -I -c 'import sys; p=sys.argv[1]; b=bytearray(open(p,"rb").read()); b[5]^=1; open(p,"wb").write(b)' "$v/RELEASE-SHA384SUMS"
expect fail "v2: the SHA-384 list changed by one bit" k2 $(s384) --allow-test-keys
reset_v2
mkdir "$v/renamed" && cp "$v/RELEASE-SHA384SUMS" "$v/renamed/RELEASE-SHA256SUMS" && cp "$v/RELEASE-SHA384SUMS.mldsa87.json" "$v/renamed/RELEASE-SHA256SUMS.mldsa87.json"
edit_json "$v/renamed/RELEASE-SHA256SUMS.mldsa87.json" 'x["signed_file"] = "RELEASE-SHA256SUMS"'
expect fail "v2: the SHA-384 list under the SHA-256 list's name (its signature valid)" k2 $(s256 renamed/) --allow-test-keys
mkdir "$v/other" && cp "$v/RELEASE-SHA256SUMS" "$v/other/SHA256SUMS" && cp "$v/RELEASE-SHA256SUMS.mldsa87.json" "$v/other/SHA256SUMS.mldsa87.json"
edit_json "$v/other/SHA256SUMS.mldsa87.json" 'x["signed_file"] = "SHA256SUMS"'
expect fail "v2: a digest list of another name (its signature valid)" k2 --sums "$v/other/SHA256SUMS" --signature "$v/other/SHA256SUMS.mldsa87.json" --allow-test-keys
expect fail "v2: bytes that are no digest list, signed by the new key" k2 $(s256 notalist/) --allow-test-keys
# retired: verifies the lists it signed before, nothing new
expect pass "v2: a past release, signed by the retired key, which names that list" k2 $(s256 past/)
expect pass "v2: the same, and the retired key expected" k2 $(s256 past/) --expect-key "$t1"
expect fail "v2: a new list signed by the retired key" k2 $(s256 unlisted/)
expect fail "v2: the same, test keys allowed" k2 $(s256 unlisted/) --allow-test-keys
expect fail "v2: the same, the retired key expected" k2 $(s256 unlisted/) --expect-key "$t1"
edit_json "$v/RELEASE-KEYS.json" 'x["keys"][1]["signed_sha256"] = ["0" * 64]'
expect fail "v2: a past release whose list the retired entry no longer names" k2 $(s256 past/)
reset_v2
edit_json "$v/RELEASE-KEYS.json" 'del x["keys"][1]["signed_sha256"]'
expect fail "v2: a retired entry without signed_sha256" k2 $(s256 past/)
reset_v2
edit_json "$v/RELEASE-KEYS.json" 'x["keys"][1]["signed_sha256"] = []'
expect fail "v2: a retired entry whose signed_sha256 is empty" k2 $(s256 past/)
reset_v2
edit_json "$v/RELEASE-KEYS.json" 'x["keys"][1]["signed_sha256"] = x["keys"][1]["signed_sha256"] * 2'
expect fail "v2: a retired entry that names a list twice" k2 $(s256 past/)
reset_v2
edit_json "$v/RELEASE-KEYS.json" 'x["keys"][1]["signed_sha256"] = x["keys"][1]["signed_sha256"][0].upper()'
expect fail "v2: a retired entry whose signed_sha256 is a string" k2 $(s256 past/)
reset_v2
edit_json "$v/RELEASE-SHA256SUMS.mldsa87.json" 'x["signature"] = "\u00e9"'
expect fail "v2: a signature that is not ASCII" k2 $(s256) --allow-test-keys
reset_v2
edit_json "$v/RELEASE-KEYS.json" 'x["keys"][0]["public_key"] = "\u00e9"'
expect fail "v2: a public key that is not ASCII" k2 $(s256) --allow-test-keys
reset_v2
edit_json "$v/RELEASE-KEYS.json" 'x["keys"][1]["signed_sha256"] = {x["keys"][1]["signed_sha256"][0]: True}'
expect fail "v2: a retired entry whose signed_sha256 is an object keyed by the list's SHA-256" k2 $(s256 past/)
reset_v2
edit_json "$v/RELEASE-KEYS.json" 'x["keys"][1]["signed_sha256"] = [x["keys"][1]["signed_sha256"][0].upper()]'
expect fail "v2: a retired entry whose signed_sha256 is upper-case hex" k2 $(s256 past/)
reset_v2
edit_json "$v/RELEASE-KEYS.json" 'x["keys"][0]["signed_sha256"] = [hashlib.sha256(open(sys.argv[1].rsplit("/", 1)[0] + "/RELEASE-SHA256SUMS", "rb").read()).hexdigest()]'
expect fail "v2: signed_sha256 on an entry that is not retired" k2 $(s256) --allow-test-keys
reset_v2
edit_json "$v/RELEASE-KEYS.json" 'x["keys"][1]["status"] = "test"; del x["keys"][1]["signed_sha256"]'
expect pass "v2: the old key with the status test instead, test keys allowed (the retired rule is the status's)" k2 $(s256 unlisted/) --allow-test-keys
reset_v2
edit_json "$v/RELEASE-KEYS.json" 'x["format"] = "requisition-release-keys/v1"'
expect fail "v2: a retired entry in a v1 key file" k2 $(s256 past/)
expect fail "v2: a v1 key file, the new key's list" k2 $(s256) --allow-test-keys
reset_v2
edit_json "$v/RELEASE-KEYS.json" 'x["format"] = "requisition-release-keys/v1"; del x["keys"][2]'
expect fail "v2: a retired entry in a v1 key file that lists no standby key" k2 $(s256 past/)
reset_v2
edit_json "$v/RELEASE-KEYS.json" 'x["format"] = "requisition-release-keys/v1"; del x["keys"][2]; x["keys"][1]["status"] = "test"; del x["keys"][1]["signed_sha256"]'
expect pass "v2: the same v1 key file with the old key as test instead (the refusal above is the status's)" k2 $(s256 unlisted/) --allow-test-keys
reset_v2
edit_json "$v/RELEASE-KEYS.json" 'x["keys"][2]["status"] = "revoked"'
expect fail "v2: a status the format does not have" k2 $(s256) --allow-test-keys
reset_v2
edit_json "$v/RELEASE-KEYS.json" 'x["keys"].append(dict(x["keys"][2]))'
expect fail "v2: a key listed twice (not the signing key)" k2 $(s256) --allow-test-keys
reset_v2
# standby: signs nothing
expect fail "v2: a list signed by the standby key" k2 $(s256 standby/)
expect fail "v2: the same, test keys allowed" k2 $(s256 standby/) --allow-test-keys
expect fail "v2: the same, the standby key expected" k2 $(s256 standby/) --expect-key "$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["key_sha256"])' "$v/standby/RELEASE-SHA256SUMS.mldsa87.json")"
# the transition statement
expect pass "transition: signed by the retired key, naming the new key (test), test keys allowed" k2 $(tr_) --allow-test-keys
expect fail "transition: the new key has the status test, test keys not allowed" k2 $(tr_)
release_t2
expect pass "transition: the new key has the status release" k2 $(tr_)
expect pass "transition: the retired key and the new key expected" k2 $(tr_) --expect-retired-key "$t1" --expect-key "$t2"
expect fail "transition: another retired key expected" k2 $(tr_) --expect-retired-key "$t2"
expect fail "transition: another new key expected" k2 $(tr_) --expect-key "$t1"
expect pass "transition: with the SHA-384 list, the new key expected" k2 $(s384) $(tr_) --expect-key "$t2"
# a digest list with a transition statement: the list's signer must be the key the statement names, whatever is pinned
expect pass "transition: with the SHA-256 list signed by the new key, only the retired key expected" k2 $(s256) $(tr_) --expect-retired-key "$t1"
expect pass "transition: with the SHA-256 list signed by the new key, nothing expected" k2 $(s256) $(tr_)
expect fail "transition: with a list signed by a release key the key file adds, only the retired key expected" mv_check --keys "$v/attacker/RELEASE-KEYS.json" $(s256 attacker/) $(tr_) --expect-retired-key "$t1"
expect fail "transition: the same, nothing expected" mv_check --keys "$v/attacker/RELEASE-KEYS.json" $(s256 attacker/) $(tr_)
expect pass "transition: that list alone verifies against its own key file (a key file proves nothing by itself)" mv_check --keys "$v/attacker/RELEASE-KEYS.json" $(s256 attacker/)
expect fail "transition: with a past list signed by the retired key, only the retired key expected" k2 $(s256 past/) $(tr_) --expect-retired-key "$t1"
expect pass "transition: that past list alone, as before" k2 $(s256 past/)
cp "$v/RELEASE-KEYS.json" "$work/keys-release"
edit_json "$v/RELEASE-KEY-TRANSITION.json" 'x["date"] = "2026-12-04"'
expect fail "transition: the statement's date changed" k2 $(tr_)
edit_json "$v/RELEASE-KEY-TRANSITION.mldsa87.json" 'x["signed_sha256"] = hashlib.sha256(open(sys.argv[1].replace(".mldsa87.json", ".json"), "rb").read()).hexdigest()'
expect fail "transition: the statement's date changed, its SHA-256 updated in the signature file" k2 $(tr_)
reset_v2; cp "$work/keys-release" "$v/RELEASE-KEYS.json"
edit_json "$v/RELEASE-KEY-TRANSITION.json" 'x["retired_key_sha256"], x["new_key_sha256"] = x["new_key_sha256"], x["retired_key_sha256"]'
edit_json "$v/RELEASE-KEY-TRANSITION.mldsa87.json" 'x["signed_sha256"] = hashlib.sha256(open(sys.argv[1].replace(".mldsa87.json", ".json"), "rb").read()).hexdigest()'
expect fail "transition: the two keys swapped, its SHA-256 updated" k2 $(tr_)
reset_v2; cp "$work/keys-release" "$v/RELEASE-KEYS.json"
edit_json "$v/RELEASE-KEY-TRANSITION.mldsa87.json" "x[\"key_sha256\"] = \"$t2\""
expect fail "transition: the signature file names the new key as its signer" k2 $(tr_)
reset_v2; cp "$work/keys-release" "$v/RELEASE-KEYS.json"
edit_json "$v/RELEASE-KEY-TRANSITION.mldsa87.json" 'x["format"] = "requisition-release-sums-signature/v1"'
expect fail "transition: its signature file has the digest list signature's format" k2 $(tr_)
reset_v2; cp "$work/keys-release" "$v/RELEASE-KEYS.json"
edit_json "$v/RELEASE-SHA384SUMS.mldsa87.json" 'x["format"] = "requisition-release-key-transition-signature/v1"'
expect fail "v2: a digest list's signature file with the transition signature's format" k2 $(s384)
reset_v2; cp "$work/keys-release" "$v/RELEASE-KEYS.json"
edit_json "$v/RELEASE-KEY-TRANSITION.json" 'x["extra"] = 1'
expect fail "transition: a member the format does not have" k2 $(tr_)
reset_v2; cp "$work/keys-release" "$v/RELEASE-KEYS.json"
edit_json "$v/RELEASE-KEY-TRANSITION.json" 'x["new_key_sha256"] = x["retired_key_sha256"]'
expect fail "transition: the retired key and the new key are one key" k2 $(tr_)
reset_v2; cp "$work/keys-release" "$v/RELEASE-KEYS.json"
for d in 2026-02-30 2026-1-03 26-12-03 2026-12-03T00:00:00Z ""; do
  edit_json "$v/RELEASE-KEY-TRANSITION.json" "x[\"date\"] = \"$d\""
  expect fail "transition: the date '$d'" k2 $(tr_)
  reset_v2; cp "$work/keys-release" "$v/RELEASE-KEYS.json"
done
edit_json "$v/RELEASE-KEY-TRANSITION.json" 'x["date"] = 20261203'
expect fail "transition: the date a number" k2 $(tr_)
reset_v2; cp "$work/keys-release" "$v/RELEASE-KEYS.json"
sed -i 's/"date": "2026-12-03"/"date":  "2026-12-03"/' "$v/RELEASE-KEY-TRANSITION.json"
expect fail "transition: the statement not in its canonical form" k2 $(tr_)
reset_v2; cp "$work/keys-release" "$v/RELEASE-KEYS.json"
edit_json "$v/RELEASE-KEYS.json" 'x["keys"][1]["status"] = "release"; del x["keys"][1]["signed_sha256"]'
expect fail "transition: the key file lists its signer as release, not retired" k2 $(tr_)
reset_v2; cp "$work/keys-release" "$v/RELEASE-KEYS.json"
edit_json "$v/RELEASE-KEYS.json" 'x["keys"][0]["status"] = "standby"'
expect fail "transition: the key file lists its new key as standby" k2 $(tr_)
reset_v2; cp "$work/keys-release" "$v/RELEASE-KEYS.json"
edit_json "$v/RELEASE-KEYS.json" 'del x["keys"][0]'
expect fail "transition: the key file does not list its new key" k2 $(tr_)
reset_v2; cp "$work/keys-release" "$v/RELEASE-KEYS.json"
edit_json "$v/RELEASE-KEYS.json" 'x["format"] = "requisition-release-keys/v1"; x["keys"] = [x["keys"][0]]'
expect fail "transition: a v1 key file" k2 $(tr_)
reset_v2; cp "$work/keys-release" "$v/RELEASE-KEYS.json"
# the retired key's signature of the statement, re-wrapped as a digest list's signature, the list's SHA-256 named by
# the retired entry: the bytes are no digest list
mkdir "$v/rewrapped" && cp "$v/RELEASE-KEY-TRANSITION.json" "$v/rewrapped/RELEASE-SHA256SUMS"
cp "$v/RELEASE-KEY-TRANSITION.mldsa87.json" "$v/rewrapped/RELEASE-SHA256SUMS.mldsa87.json"
edit_json "$v/rewrapped/RELEASE-SHA256SUMS.mldsa87.json" 'x["format"] = "requisition-release-sums-signature/v1"; x["signed_file"] = "RELEASE-SHA256SUMS"'
edit_json "$v/RELEASE-KEYS.json" 'x["keys"][1]["signed_sha256"].append(hashlib.sha256(open(sys.argv[1].rsplit("/", 1)[0] + "/RELEASE-KEY-TRANSITION.json", "rb").read()).hexdigest())'
expect fail "transition: the statement and its signature presented as a digest list the retired key signed" k2 $(s256 rewrapped/)
reset_v2; cp "$work/keys-release" "$v/RELEASE-KEYS.json"
# --release-key with key file v2
expect fail "v2: --release-key, a retired key listed and no transition statement" k2 $(s256) --release-key "$t2"
expect pass "v2: --release-key, with the transition statement" k2 $(s256) $(tr_) --release-key "$t2"
expect pass "v2: --release-key, the SHA-384 list with the transition statement" k2 $(s384) $(tr_) --release-key "$t2"
expect fail "v2: --release-key names the retired key, its past list" k2 $(s256 past/) $(tr_) --release-key "$t1"
expect fail "v2: --release-key names another key" k2 $(s256) $(tr_) --release-key 1111111111111111111111111111111111111111111111111111111111111111
edit_json "$v/RELEASE-KEYS.json" 'x["keys"][2]["status"] = "release"'
expect fail "v2: --release-key, the standby key relabelled release beside it" k2 $(s256) $(tr_) --release-key "$t2"
cp "$work/keys-release" "$v/RELEASE-KEYS.json"
edit_json "$v/RELEASE-KEYS.json" 'x["keys"][2]["status"] = "test"'
expect fail "v2: --release-key, a test key beside it" k2 $(s256) $(tr_) --release-key "$t2"
cp "$work/keys-release" "$v/RELEASE-KEYS.json"
edit_json "$v/RELEASE-KEYS.json" 'x["keys"][0]["status"] = "standby"'
expect fail "v2: --release-key names a key whose status is standby" k2 $(s256) $(tr_) --release-key "$t2"
cp "$work/keys-release" "$v/RELEASE-KEYS.json"
edit_json "$v/RELEASE-KEYS.json" 'del x["keys"][1]'
expect pass "v2: --release-key, no retired key listed, no transition statement" k2 $(s256) --release-key "$t2"
expect fail "v2: --release-key, no retired key listed, a transition statement given" k2 $(s256) $(tr_) --release-key "$t2"
reset_v2
expect fail "v2: --release-key, the new key's status test" k2 $(s256) $(tr_) --release-key "$t2"
release_t2
expect usage "usage: --transition without --transition-signature" k2 --transition "$v/RELEASE-KEY-TRANSITION.json"
expect usage "usage: --sums without --signature" k2 --sums "$v/RELEASE-SHA256SUMS"
expect usage "usage: neither a digest list nor a transition statement" k2 --allow-test-keys
expect usage "usage: --expect-retired-key without a transition statement" k2 $(s256) --expect-retired-key "$t1"
expect usage "usage: --release-key with --expect-retired-key" k2 $(s256) $(tr_) --release-key "$t2" --expect-retired-key "$t1"
expect usage "usage: --release-key without a digest list" k2 $(tr_) --release-key "$t2"
expect usage "usage: --expect-retired-key not 64 lower-case hex digits" k2 $(tr_) --expect-retired-key "${t1}0"
expect usage "usage: --transition given twice" k2 $(tr_) --transition "$v/RELEASE-KEY-TRANSITION.json"
expect usage "usage: --keys missing" mv_check $(s256)
expect usage "usage: an option abbreviated (--release for --release-key)" k2 $(s256) $(tr_) --release "$t2"
expect usage "usage: --release-key=VALUE (the value is the next argument)" k2 $(s256) $(tr_) --release-key="$t2"
expect usage "usage: --expect-key=VALUE" k2 $(s256) --expect-key="$t2"
reset_v2

# signed inputs of a wrong form (tests/mldsa-v2/README.md): each is refused although its signature verifies
expect fail "v2: a digest list that names a file twice, signed by the new key" k2 $(s256 twice/) --allow-test-keys
expect fail "v2: a digest list whose last line has no newline, signed by the new key" k2 $(s256 nonewline/) --allow-test-keys
release_t2
for case_ in format algorithm same date datetime basicdate weekdate numberdate extra missing upper; do
  expect fail "transition: a statement signed by the retired key, malformed ($case_)" k2 --transition "$v/malformed/$case_/RELEASE-KEY-TRANSITION.json" \
    --transition-signature "$v/malformed/$case_/RELEASE-KEY-TRANSITION.mldsa87.json"
done
expect fail "transition: the retired key names a key the file lists as standby" k2 --transition "$v/to-t3/RELEASE-KEY-TRANSITION.json" \
  --transition-signature "$v/to-t3/RELEASE-KEY-TRANSITION.mldsa87.json"
cp "$v/RELEASE-KEYS.json" "$work/keys-release"
edit_json "$v/RELEASE-KEYS.json" 'x["keys"][2]["status"] = "release"'
expect pass "transition: the retired key names the other key, listed as release" k2 --transition "$v/to-t3/RELEASE-KEY-TRANSITION.json" \
  --transition-signature "$v/to-t3/RELEASE-KEY-TRANSITION.mldsa87.json"
expect fail "transition: the same, the release key expected is not the one it names" k2 --transition "$v/to-t3/RELEASE-KEY-TRANSITION.json" \
  --transition-signature "$v/to-t3/RELEASE-KEY-TRANSITION.mldsa87.json" --expect-key "$t2"
# a malformed retired entry is refused for the transition statement as for a digest list
for edit in 'x["keys"][1]["signed_sha256"] = []' 'x["keys"][1]["signed_sha256"] = [x["keys"][1]["signed_sha256"][0].upper()]' \
            'x["keys"][1]["signed_sha256"] = x["keys"][1]["signed_sha256"] * 2' 'x["keys"][1]["signed_sha256"] = x["keys"][1]["signed_sha256"][0]' \
            'del x["keys"][1]["signed_sha256"]'; do
  cp "$work/keys-release" "$v/RELEASE-KEYS.json"
  edit_json "$v/RELEASE-KEYS.json" "$edit"
  expect fail "transition: the retired entry malformed ($edit)" k2 $(tr_)
done
reset_v2

# ---- wrap_release_signature.py: the key file and the transition statement it writes ------------------------------
wr() { python3 -I "$here/wrap_release_signature.py" "$@"; }
pub_t1=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["keys"][1]["public_key"])' "$v/RELEASE-KEYS.json")
printf '%s' "$pub_t1" | base64 -d > "$work/t1.raw"
expect usage "wrap: key with the status retired (retire makes it)" wr key --public-key "$work/t1.raw" --status retired --label "x"
expect usage "wrap: retire without --signed-sha256" wr retire --keys "$v/RELEASE-KEYS.json" --key-sha256 "$t1"
expect fail "wrap: retire a key the file does not list" wr retire --keys "$v/RELEASE-KEYS.json" --key-sha256 "$(printf '1%.0s' $(seq 64))" --signed-sha256 "$t1"
expect fail "wrap: add a key the file lists" wr add --keys "$v/RELEASE-KEYS.json" --public-key "$work/t1.raw" --status standby --label "x"
expect fail "wrap: a transition whose new key is not release" wr transition --keys "$v/RELEASE-KEYS.json" --retired-key-sha256 "$t1" --new-key-sha256 "$t2" --date 2026-12-03
release_t2
expect fail "wrap: a transition whose retired key is not retired" wr transition --keys "$v/RELEASE-KEYS.json" --retired-key-sha256 "$t2" --new-key-sha256 "$t1" --date 2026-12-03
expect fail "wrap: a transition on a date that does not exist" wr transition --keys "$v/RELEASE-KEYS.json" --retired-key-sha256 "$t1" --new-key-sha256 "$t2" --date 2026-02-30
wr transition --keys "$v/RELEASE-KEYS.json" --retired-key-sha256 "$t1" --new-key-sha256 "$t2" --date 2026-12-03 > "$work/statement.json" 2>&1
expect pass "wrap: transition writes the statement the case files hold, byte for byte" cmp "$work/statement.json" "$m2/RELEASE-KEY-TRANSITION.json"
reset_v2

# ---- the ML-DSA-87 check of the release tag: the first line of a release's checks ----------------------------------
# tests/mldsa-tag/ (README.md there): a release tag test repository rebuilt here byte for byte, its tags v1.0.0
# (OpenPGP ECDSA P-384) and v1.0.1 (OpenPGP Ed25519) as fixed tag objects, and the tag statements signed with the
# ML-DSA-87 test keys of tests/mldsa-v2 (T2 new, T1 retired, T3 standby) and T4 (a key only attacker/ lists).
mt="$here/tests/mldsa-tag"
make_tag_repo() { # make_tag_repo DIR: the test repository's one commit and its two tag objects
  git init --quiet "$1"
  cp "$mt/repo/README" "$mt/repo/RELEASE-SIGNERS" "$mt/repo/RELEASE-SIGNERS.asc" "$1/"
  (cd "$1" && export GIT_AUTHOR_NAME="Release Test" GIT_AUTHOR_EMAIL="release-test@example.invalid" \
     GIT_COMMITTER_NAME="Release Test" GIT_COMMITTER_EMAIL="release-test@example.invalid" \
     GIT_AUTHOR_DATE="2026-12-04T00:00:00Z" GIT_COMMITTER_DATE="2026-12-04T00:00:00Z" \
   && git -c commit.gpgsign=false add README RELEASE-SIGNERS RELEASE-SIGNERS.asc \
   && git -c commit.gpgsign=false commit --quiet -m "release tag test commit")
  for t in v1.0.0 v1.0.1; do
    git -C "$1" update-ref "refs/tags/$t" "$(git -C "$1" hash-object -t tag -w --stdin < "$mt/$t.tag")"
  done
}
tr_repo="$work/tag-repo"
make_tag_repo "$tr_repo"
same_commit() { [ "$(git -C "$tr_repo" rev-parse HEAD)" = "$(cat "$mt/commit")" ]; }
expect pass "tag: the test repository rebuilt here is the one the case files were made from" same_commit
reset_v2
t3=$(python3 -I -c 'import json,sys; print([k for k in json.load(open(sys.argv[1]))["keys"] if k["status"] == "standby"][0]["key_sha256"])' "$v/RELEASE-KEYS.json")
t4=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["key_sha256"])' "$v/attacker/RELEASE-SHA256SUMS.mldsa87.json")
tg() { echo --tag-statement "$mt/${1:-v1.0.0}/RELEASE-TAG.json" --tag-signature "$mt/${1:-v1.0.0}/RELEASE-TAG.mldsa87.json" --tag "${2:-v1.0.0}"; }
tk() { (cd "$tr_repo" && mv_check --keys "$v/RELEASE-KEYS.json" "$@"); }
expect pass "tag: v1.0.0's statement, signed by the new key (test), test keys allowed" tk $(tg) --allow-test-keys
expect fail "tag: the same, test keys not allowed" tk $(tg)
release_t2
expect pass "tag: signed by the release key" tk $(tg)
expect pass "tag: and the release key expected" tk $(tg) --expect-key "$t2"
expect fail "tag: another key expected" tk $(tg) --expect-key "$t1"
expect pass "tag: the repository named by --repository, from another folder" mv_check --keys "$v/RELEASE-KEYS.json" $(tg) --repository "$tr_repo"
expect fail "tag: --repository names a folder that is no repository" mv_check --keys "$v/RELEASE-KEYS.json" $(tg) --repository "$work/no-such-folder"
# the objects the caller resolved before its checks (the release workflow: the tag object it resolved once, the commit
# the run was started for, the tree it checked out): the statement must name each one given
st_field() { python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$mt/v1.0.0/RELEASE-TAG.json" "$1"; }
st_object=$(st_field tag_object)
st_commit=$(st_field commit)
st_tree=$(st_field tree)
other40=$(printf 'f%.0s' $(seq 40))
expect pass "tag: the tag object, commit and tree resolved before the checks, each the statement's" \
  tk $(tg) --expect-tag-object "$st_object" --expect-commit "$st_commit" --expect-tree "$st_tree"
# each refusal names what differs (a refusal for another reason, such as an unknown option, does not count)
expect pass "tag: another tag object expected than the statement names: refused" refused_for "not the expected $other40" tk $(tg) --expect-tag-object "$other40"
expect pass "tag: another commit expected than the statement names: refused" refused_for "not the expected $other40" tk $(tg) --expect-commit "$other40"
expect pass "tag: another tree expected than the statement names: refused" refused_for "not the expected $other40" tk $(tg) --expect-tree "$other40"
expect pass "tag: the statement's commit expected as its tree: refused" refused_for "not the expected $st_commit" tk $(tg) --expect-tree "$st_commit"
expect usage "usage: --expect-commit without --tag-statement" tk $(s256) --expect-commit "$st_commit"
expect usage "usage: --expect-tag-object of 39 hex digits" tk $(tg) --expect-tag-object "${st_object:0:39}"
expect usage "usage: --expect-tree in upper-case hex" tk $(tg) --expect-tree "$(printf '%s' "$st_tree" | tr 'a-f' 'A-F')"
expect usage "usage: --expect-commit given twice" tk $(tg) --expect-commit "$st_commit" --expect-commit "$st_commit"
expect pass "tag: v1.0.1 (OpenPGP Ed25519), its own statement" tk $(tg v1.0.1 v1.0.1)
expect fail "tag: v1.0.0's statement given for the tag v1.0.1" tk $(tg v1.0.0 v1.0.1)
expect fail "tag: v1.0.1's statement given for the tag v1.0.0" tk $(tg v1.0.1 v1.0.0)
cp -r "$mt/v1.0.0" "$work/tag-absent"
edit_json "$work/tag-absent/RELEASE-TAG.json" 'x["tag"] = "v9.9.9"'
expect fail "tag: a tag the repository does not have" tk --tag-statement "$work/tag-absent/RELEASE-TAG.json" --tag-signature "$work/tag-absent/RELEASE-TAG.mldsa87.json" --tag v9.9.9
cp -r "$mt/v1.0.1" "$work/swapped" && cp "$mt/v1.0.0/RELEASE-TAG.mldsa87.json" "$work/swapped/"
expect fail "tag: v1.0.1's statement with v1.0.0's signature" tk --tag-statement "$work/swapped/RELEASE-TAG.json" --tag-signature "$work/swapped/RELEASE-TAG.mldsa87.json" --tag v1.0.1
edit_json "$work/swapped/RELEASE-TAG.mldsa87.json" 'x["signed_sha256"] = hashlib.sha256(open(sys.argv[1].replace(".mldsa87.json", ".json"), "rb").read()).hexdigest()'
expect fail "tag: the same, its SHA-256 updated in the signature file" tk --tag-statement "$work/swapped/RELEASE-TAG.json" --tag-signature "$work/swapped/RELEASE-TAG.mldsa87.json" --tag v1.0.1
expect fail "tag: signed by the retired key" tk $(tg v1.0.0-T1 v1.0.0)
expect fail "tag: signed by the retired key, the retired key expected" tk $(tg v1.0.0-T1 v1.0.0) --expect-key "$t1"
expect fail "tag: signed by the standby key" tk $(tg v1.0.0-T3 v1.0.0)
expect fail "tag: signed by the standby key, test keys allowed" tk $(tg v1.0.0-T3 v1.0.0) --allow-test-keys
expect fail "tag: signed by a key the key file does not list" tk $(tg v1.0.0-T4 v1.0.0)
tka() { (cd "$tr_repo" && mv_check --keys "$v/attacker/RELEASE-KEYS.json" "$@"); }
expect pass "tag: signed by a release key the attacker's key file adds, against that key file alone (it proves nothing)" tka $(tg v1.0.0-T4 v1.0.0)
expect fail "tag: the same, the release key expected" tka $(tg v1.0.0-T4 v1.0.0) --expect-key "$t2"
expect fail "tag: the same, with the transition statement (it names the new key T2)" tka $(tg v1.0.0-T4 v1.0.0) $(tr_)
expect fail "tag: the same, with the transition statement and the retired key expected" tka $(tg v1.0.0-T4 v1.0.0) $(tr_) --expect-retired-key "$t1"
expect pass "tag: signed by the new key, with the transition statement and the retired key expected" tk $(tg) $(tr_) --expect-retired-key "$t1"
for case_ in format extra missing upper commit tree sha384 sha256 tagobject order treesha384 treeupper notreesha384; do
  expect fail "tag: a statement signed by the release key, of a wrong form or naming other objects ($case_)" tk $(tg malformed-tag/$case_ v1.0.0)
done
# --release-key (the publish job's gate 1): the key file lists the retired key T1, so the transition statement is needed
expect fail "tag: --release-key, a retired key listed, no transition statement" tk $(tg) --release-key "$t2"
expect pass "tag: --release-key, with the transition statement" tk $(tg) $(tr_) --release-key "$t2"
expect pass "tag: --release-key, the tag, both digest lists and the statement in one run" tk $(tg) $(s256) $(tr_) --release-key "$t2"
expect fail "tag: --release-key names another key" tk $(tg) $(tr_) --release-key "$t1"
expect fail "tag: --release-key, the tag signed by the standby key" tk $(tg v1.0.0-T3 v1.0.0) $(tr_) --release-key "$t2"
cp "$v/RELEASE-KEYS.json" "$work/keys-release"
edit_json "$v/RELEASE-KEYS.json" 'x["keys"][2]["status"] = "test"'
expect fail "tag: --release-key, a test key beside it" tk $(tg) $(tr_) --release-key "$t2"
cp "$work/keys-release" "$v/RELEASE-KEYS.json"
# the tag as the repository holds it decides, never the statement
tmv="$work/tag-moved"
make_tag_repo "$tmv"
expect pass "tag: the tag v1.0.0 made again (another tag object)" \
  git -C "$tmv" -c tag.gpgsign=false -c user.name="Release Test" -c user.email=release-test@example.invalid tag -f -a -m moved v1.0.0
tkm() { (cd "$tmv" && mv_check --keys "$v/RELEASE-KEYS.json" "$@"); }
expect fail "tag: the tag made again (another tag object on the same commit)" tkm $(tg)
expect pass "tag: the tag v1.0.0 made again, lightweight" git -C "$tmv" tag -f v1.0.0
expect fail "tag: the tag made again, lightweight" tkm $(tg)
expect pass "tag: the tag v1.0.2 made, of the tag object v1.0.1" \
  git -C "$tmv" -c tag.gpgsign=false -c user.name="Release Test" -c user.email=release-test@example.invalid tag -a -m "a tag of a tag" v1.0.2 v1.0.1
cp -r "$mt/v1.0.0" "$work/tag-of-tag"
edit_json "$work/tag-of-tag/RELEASE-TAG.json" 'x["tag"] = "v1.0.2"'
expect fail "tag: a tag object that names another tag object" tkm --tag-statement "$work/tag-of-tag/RELEASE-TAG.json" --tag-signature "$work/tag-of-tag/RELEASE-TAG.mldsa87.json" --tag v1.0.2
expect fail "tag: a tag name that is not v<version>" tk $(tg v1.0.0 "../v1.0.0")
# a second ref to a tag object whose own name is another tag's, and a tag object (written with git hash-object) that
# says "type commit" but names a tag object: each statement is signed by the release key, and each is refused
git -C "$tr_repo" update-ref refs/tags/v1.0.9 "$(git -C "$tr_repo" rev-parse refs/tags/v1.0.0)"
git -C "$tr_repo" update-ref refs/tags/v1.0.3 "$(git -C "$tr_repo" hash-object -t tag -w --stdin < "$mt/forged/v1.0.3.tag")"
same_forged() { [ "$(git -C "$tr_repo" rev-parse refs/tags/v1.0.3)" = "$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["tag_object"])' "$mt/forged/RELEASE-TAG.json")" ]; }
expect pass "tag: the forged tag object rebuilt here is the one its statement names" same_forged
expect fail "tag: a ref v1.0.9 to the tag object whose own name is v1.0.0 (its statement signed)" tk $(tg renamed v1.0.9)
expect fail "tag: a tag object that says commit but names a tag object (its statement signed)" tk $(tg forged v1.0.3)
expect fail "wrap: tag-statement of a ref to a tag object of another name" wr tag-statement --tag v1.0.9 --repository "$tr_repo"
# tree_sha384 (requisition-tree-sha384/v1): the statement binds every file's bytes, not only git's SHA-1 ids. A loose
# object rewritten with other bytes under the same id (what a SHA-1 second preimage, a collision git's detection
# misses, or a tampered object store gives) leaves every id as it was; only the files' SHA-384 tells them apart.
tsw="$work/tag-swapped-blob"
make_tag_repo "$tsw"
python3 -I - "$tsw" "$(git -C "$tsw" rev-parse v1.0.0:README)" <<'PY'
import os, sys, zlib
repo, oid = sys.argv[1:]
path = os.path.join(repo, ".git", "objects", oid[:2], oid[2:])
data = b"MALICIOUS CONTENT, not the released README\n"
os.chmod(path, 0o644)
open(path, "wb").write(zlib.compress(b"blob %d\0" % len(data) + data))
PY
swapped_read() { [ "$(git -C "$tsw" show v1.0.0:README)" = "MALICIOUS CONTENT, not the released README" ] && [ "$(git -C "$tsw" rev-parse v1.0.0^{tree})" = "$(git -C "$tr_repo" rev-parse v1.0.0^{tree})" ]; }
expect pass "tag: the swapped repository gives other bytes for README, every id unchanged" swapped_read
expect fail "tag: a blob's bytes swapped under the same id (git's SHA-1 ids unchanged)" mv_check --keys "$v/RELEASE-KEYS.json" $(tg) --repository "$tsw"
swapped_reason() { mv_check --keys "$v/RELEASE-KEYS.json" $(tg) --repository "$tsw" 2>&1 | grep -q 'differs in tree_sha384)'; }
expect pass "tag: the same, refused for tree_sha384 alone" swapped_reason
swapped_wrap() { wr tag-statement --tag v1.0.0 --repository "$tsw" | cmp -s - "$mt/v1.0.0/RELEASE-TAG.json"; }
expect fail "wrap: tag-statement of the swapped repository is not the signed statement" swapped_wrap
# a tree of every mode the definition reads (100644, 100755, 120000, a nested file): the checker derives the statement
# written here from the working tree's files (lstat and readlink, not git), so it goes on to the signature
tmo="$work/tag-modes"
git init --quiet "$tmo"
mkdir -p "$tmo/dir/sub"
printf 'plain\n' > "$tmo/a.b"; printf 'nested\n' > "$tmo/dir/sub/c.txt"; printf 'echo run\n' > "$tmo/run"
chmod 755 "$tmo/run"; ln -s dir/sub/c.txt "$tmo/link"
(cd "$tmo" && export GIT_AUTHOR_NAME="Release Test" GIT_AUTHOR_EMAIL="release-test@example.invalid" \
   GIT_COMMITTER_NAME="Release Test" GIT_COMMITTER_EMAIL="release-test@example.invalid" \
   GIT_AUTHOR_DATE="2026-12-04T00:00:00Z" GIT_COMMITTER_DATE="2026-12-04T00:00:00Z" \
 && git -c core.symlinks=true add a.b dir/sub/c.txt run link && git -c commit.gpgsign=false commit --quiet -m modes \
 && git -c tag.gpgsign=false tag -a -m "modes" v1.0.6)
python3 -I - "$tmo" v1.0.6 "$work/tag-modes.json" <<'PY'
import hashlib, json, os, stat, subprocess, sys
repo, tag, out = sys.argv[1:]
g = lambda *a: subprocess.run(["git", "-C", repo, *a], check=True, capture_output=True).stdout.decode().strip()
records = []
for top, dirs, files in os.walk(repo):
    dirs[:] = [d for d in dirs if not (top == repo and d == ".git")]
    for name in files:
        full = os.path.join(top, name)
        st = os.lstat(full)
        path = os.path.relpath(full, repo).encode()
        if stat.S_ISLNK(st.st_mode):
            mode, data = b"120000", os.readlink(full).encode()
        else:
            mode, data = (b"100755" if st.st_mode & 0o100 else b"100644"), open(full, "rb").read()
        records.append((path, mode + b" " + path + b"\0" + hashlib.sha384(data).digest()))
records.sort()
obj = g("rev-parse", f"refs/tags/{tag}")
content = subprocess.run(["git", "-C", repo, "cat-file", "tag", obj], check=True, capture_output=True).stdout
commit = g("rev-parse", f"{tag}^{{commit}}")
statement = {"format": "requisition-release-tag/v1", "tag": tag, "tag_object": obj,
             "tag_object_sha384": hashlib.sha384(content).hexdigest(), "commit": commit,
             "tree": g("rev-parse", f"{tag}^{{tree}}"),
             "tree_sha384": hashlib.sha384(b"requisition-tree-sha384/v1\n" + b"".join(r for _, r in records)).hexdigest()}
open(out, "w").write(json.dumps(statement, indent=2) + "\n")
PY
modes_wrap() { wr tag-statement --tag v1.0.6 --repository "$tmo" | cmp -s - "$work/tag-modes.json"; }
expect pass "wrap: tag-statement of a tree with 100644, 100755, 120000 and nested files, as derived here" modes_wrap
mkdir -p "$work/tag-modes-st" && cp "$work/tag-modes.json" "$work/tag-modes-st/RELEASE-TAG.json"
cp "$mt/v1.0.0/RELEASE-TAG.mldsa87.json" "$work/tag-modes-st/"
modes_check() { # the checker refuses (no signature fits), but not for the statement's content
  local out_
  out_=$(mv_check --keys "$v/RELEASE-KEYS.json" --tag-statement "$work/tag-modes-st/RELEASE-TAG.json" \
    --tag-signature "$work/tag-modes-st/RELEASE-TAG.mldsa87.json" --tag v1.0.6 --repository "$tmo" 2>&1) && return 1
  ! grep -q 'does not describe the tag\|members' <<<"$out_"
}
expect pass "tag: the checker derives the same statement for a tree with 100644, 100755, 120000 and nested files" modes_check
edit_json "$work/tag-modes-st/RELEASE-TAG.json" 'x["tree_sha384"] = "0" * 96'
modes_other() { mv_check --keys "$v/RELEASE-KEYS.json" --tag-statement "$work/tag-modes-st/RELEASE-TAG.json" \
  --tag-signature "$work/tag-modes-st/RELEASE-TAG.mldsa87.json" --tag v1.0.6 --repository "$tmo" 2>&1 | grep -q 'differs in tree_sha384)'; }
expect pass "tag: the same statement with another tree_sha384 is refused for it" modes_other
# the same statement from a subfolder of the repository: the whole commit's files, not those under the folder
modes_sub() { wr tag-statement --tag v1.0.6 --repository "$tmo/dir/sub" | cmp -s - "$work/tag-modes.json"; }
expect pass "wrap: tag-statement from a subfolder of the repository reads every file of the commit" modes_sub
modes_sub_check() { # the checker given a subfolder as the repository: the same statement, refused only for the signature
  local out_
  out_=$(mv_check --keys "$v/RELEASE-KEYS.json" --tag-statement "$work/tag-modes.json" \
    --tag-signature "$mt/v1.0.0/RELEASE-TAG.mldsa87.json" --tag v1.0.6 --repository "$tmo/dir/sub" 2>&1) && return 1
  ! grep -q 'does not describe the tag\|members' <<<"$out_"
}
expect pass "tag: the checker given a subfolder of the repository reads every file of the commit" modes_sub_check
# trees git itself never writes (made with hash-object --literally): entries out of byte order are read in byte order;
# a path twice is refused
tcr="$work/tag-crafted"
git init --quiet "$tcr"
crafted_tag() { # crafted_tag TAG ENTRY...: a commit of a tree with these "mode name" entries (each blob "<name>\n")
  local tag=$1 tree commit
  shift
  tree=$(python3 -I - "$tcr" "$@" <<'PY'
import subprocess, sys
repo, entries = sys.argv[1], sys.argv[2:]
g = lambda *a, inp=None: subprocess.run(["git", "-C", repo, *a], input=inp, capture_output=True, check=True).stdout
body = b""
for e in entries:
    mode, name = e.split(" ", 1)
    oid = g("hash-object", "-w", "--stdin", inp=name.encode() + b"\n").decode().strip()
    body += mode.encode() + b" " + name.encode() + b"\0" + bytes.fromhex(oid)
print(g("hash-object", "-t", "tree", "-w", "--literally", "--stdin", inp=body).decode().strip())
PY
)
  commit=$(GIT_AUTHOR_NAME="Release Test" GIT_AUTHOR_EMAIL="release-test@example.invalid" GIT_COMMITTER_NAME="Release Test" \
    GIT_COMMITTER_EMAIL="release-test@example.invalid" GIT_AUTHOR_DATE="2026-12-04T00:00:00Z" \
    GIT_COMMITTER_DATE="2026-12-04T00:00:00Z" git -C "$tcr" commit-tree -m crafted "$tree")
  git -C "$tcr" -c tag.gpgsign=false -c user.name="Release Test" -c user.email=release-test@example.invalid tag -a -m "$tag" "$tag" "$commit"
}
crafted_tag v1.0.7 "100644 b" "100644 a"
crafted_tag v1.0.8 "100644 a" "100644 b"
unsorted_same() { [ "$(wr tag-statement --tag v1.0.7 --repository "$tcr" | grep tree_sha384)" = "$(wr tag-statement --tag v1.0.8 --repository "$tcr" | grep tree_sha384)" ]; }
expect pass "wrap: a tree whose entries are out of byte order gives the tree_sha384 of the same files in order" unsorted_same
crafted_tag v1.0.10 "100644 a" "100644 a"
expect fail "wrap: tag-statement of a tree that holds a path twice" wr tag-statement --tag v1.0.10 --repository "$tcr"
mkdir -p "$work/tag-crafted-st"
for t in v1.0.7 v1.0.10; do
  cp "$mt/v1.0.0/RELEASE-TAG.json" "$work/tag-crafted-st/$t.json"
  edit_json "$work/tag-crafted-st/$t.json" "x['tag'] = '$t'"
done
crafted_unsorted() { # the checker refuses for the signature, not the statement's content, when the statement is right
  local out_
  wr tag-statement --tag v1.0.7 --repository "$tcr" > "$work/tag-crafted-st/v1.0.7.json"
  out_=$(mv_check --keys "$v/RELEASE-KEYS.json" --tag-statement "$work/tag-crafted-st/v1.0.7.json" \
    --tag-signature "$mt/v1.0.0/RELEASE-TAG.mldsa87.json" --tag v1.0.7 --repository "$tcr" 2>&1) && return 1
  ! grep -q 'does not describe the tag\|members\|ls-tree' <<<"$out_"
}
expect pass "tag: the checker derives the wrap tool's statement for a tree out of byte order" crafted_unsorted
crafted_twice() { mv_check --keys "$v/RELEASE-KEYS.json" --tag-statement "$work/tag-crafted-st/v1.0.10.json" \
  --tag-signature "$mt/v1.0.0/RELEASE-TAG.mldsa87.json" --tag v1.0.10 --repository "$tcr" 2>&1 | grep -q 'a path appears twice'; }
expect pass "tag: a tree that holds a path twice is refused for it" crafted_twice
# a submodule entry (mode 160000) is refused: its files are not in this repository
tsm="$work/tag-submodule"
make_tag_repo "$tsm"
(cd "$tsm" && export GIT_AUTHOR_NAME="Release Test" GIT_AUTHOR_EMAIL="release-test@example.invalid" \
   GIT_COMMITTER_NAME="Release Test" GIT_COMMITTER_EMAIL="release-test@example.invalid" \
 && git update-index --add --cacheinfo "160000,$(git rev-parse HEAD),sub" \
 && git -c commit.gpgsign=false commit --quiet -m "a submodule entry" && git -c tag.gpgsign=false tag -a -m sub v1.0.5)
expect fail "wrap: tag-statement of a commit whose tree holds a submodule entry" wr tag-statement --tag v1.0.5 --repository "$tsm"
cp -r "$mt/v1.0.0" "$work/tag-sub"
edit_json "$work/tag-sub/RELEASE-TAG.json" 'x["tag"] = "v1.0.5"'
sub_reason() { mv_check --keys "$v/RELEASE-KEYS.json" --tag-statement "$work/tag-sub/RELEASE-TAG.json" \
  --tag-signature "$work/tag-sub/RELEASE-TAG.mldsa87.json" --tag v1.0.5 --repository "$tsm" 2>&1 | grep -q 'mode 160000'; }
expect pass "tag: a commit whose tree holds a submodule entry is refused for that entry" sub_reason
# git is read as the repository holds the objects (the rule verify-tag.sh applies too): a ref under refs/replace/, a
# grafts file or a shallow history is refused, by the checker and by the wrap tool's tag-statement; every git command
# runs with --no-replace-objects and without the caller's GIT_* settings
trp="$work/tag-replaced"
make_tag_repo "$trp"
tchk() { mv_check --keys "$v/RELEASE-KEYS.json" $(tg) --repository "$@"; }
twr() { wr tag-statement --tag v1.0.0 --repository "$@"; }
git -C "$trp" replace "$(git -C "$trp" rev-parse refs/tags/v1.0.0)" "$(git -C "$trp" rev-parse refs/tags/v1.0.1)"
expect fail "tag: the repository holds a replace ref (for the tag object)" tchk "$trp"
expect pass "tag: the same, refused for the replace ref" refused_for "replace ref" tchk "$trp"
expect fail "wrap: tag-statement of a repository that holds a replace ref" twr "$trp"
expect pass "wrap: the same, refused for the replace ref" refused_for "replace ref" twr "$trp"
git -C "$trp" replace -d "$(git -C "$trp" rev-parse refs/tags/v1.0.0)" > /dev/null
git -C "$trp" update-ref refs/replace/not-an-object-id "$(git -C "$trp" rev-parse HEAD)"
expect fail "tag: a ref under refs/replace/ that git itself would not use (any is refused)" tchk "$trp"
expect fail "wrap: the same, tag-statement" twr "$trp"
git -C "$trp" update-ref -d refs/replace/not-an-object-id
expect pass "tag: the replace refs removed" tchk "$trp"
tgr=$(git -C "$trp" rev-parse --path-format=absolute --git-path info/grafts)
mkdir -p "$(dirname "$tgr")"
git -C "$trp" rev-parse HEAD > "$tgr"
expect fail "tag: the repository has a grafts file" tchk "$trp"
expect pass "tag: the same, refused for the grafts file" refused_for "grafts file" tchk "$trp"
expect fail "wrap: tag-statement of a repository that has a grafts file" twr "$trp"
rm -f "$tgr"
ln -s "$work/no-such-grafts-file" "$tgr"
expect fail "tag: the repository's grafts file is a symbolic link to nothing" tchk "$trp"
expect fail "wrap: the same, tag-statement" twr "$trp"
rm -f "$tgr"
expect pass "tag: the grafts file removed" tchk "$trp"
# a linked worktree: git reads the grafts file of the common git folder, not one of the worktree's own
git -C "$trp" worktree add --quiet --detach "$work/tag-worktree" v1.0.0
expect pass "tag: a linked worktree of the tag" tchk "$work/tag-worktree"
wt_wrap() { twr "$work/tag-worktree" | cmp -s - "$mt/v1.0.0/RELEASE-TAG.json"; }
expect pass "wrap: tag-statement from a linked worktree of the tag is the signed statement" wt_wrap
git -C "$trp" rev-parse HEAD > "$tgr"
expect fail "tag: a linked worktree, the grafts file in the common git folder" tchk "$work/tag-worktree"
expect pass "tag: the same, refused for the grafts file" refused_for "grafts file" tchk "$work/tag-worktree"
expect fail "wrap: tag-statement from a linked worktree, the grafts file in the common git folder" twr "$work/tag-worktree"
expect pass "wrap: the same, refused for the grafts file" refused_for "grafts file" twr "$work/tag-worktree"
rm -f "$tgr"
git -c advice.detachedHead=false clone --quiet --branch v1.0.0 "file://$trp" "$work/tag-full"
git -c advice.detachedHead=false clone --quiet --depth 1 --branch v1.0.0 "file://$trp" "$work/tag-shallow"
tag_is_shallow() { [ "$(git -C "$work/tag-shallow" rev-parse --is-shallow-repository)" = true ] && [ "$(git -C "$work/tag-full" rev-parse --is-shallow-repository)" = false ]; }
expect pass "tag: the next clones are a shallow one and a full one, of the same tag" tag_is_shallow
expect pass "tag: a full clone of the tag" tchk "$work/tag-full"
full_wrap() { twr "$work/tag-full" | cmp -s - "$mt/v1.0.0/RELEASE-TAG.json"; }
expect pass "wrap: tag-statement of a full clone of the tag is the signed statement" full_wrap
expect fail "tag: a shallow clone of the tag" tchk "$work/tag-shallow"
expect pass "tag: the same, refused as shallow" refused_for "shallow" tchk "$work/tag-shallow"
expect fail "wrap: tag-statement of a shallow clone of the tag" twr "$work/tag-shallow"
gitdir_case() { (cd "$tr_repo" && export GIT_DIR="$tmv/.git" && mv_check --keys "$v/RELEASE-KEYS.json" $(tg)); }
expect pass "tag: GIT_DIR naming another repository is not read" gitdir_case
args_ok() { # args_ok COMMAND...: it passes, and each git command it ran had --no-replace-objects first and no GIT_* variable
  : > "$work/fake-git.log"
  PATH="$fake_git:$PATH" GIT_NO_REPLACE_OBJECTS= GIT_REPLACE_REF_BASE=refs/other/ GIT_GRAFT_FILE="$work/no-such-grafts-file" \
    GIT_CONFIG_PARAMETERS="'core.bare=false'" GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.bare GIT_CONFIG_VALUE_0=false \
    "$@" > "$work/args_ok.out" 2>&1 || { cat "$work/args_ok.out"; return 1; }
  [ "$(wc -l < "$work/fake-git.log")" -ge 5 ] && ! grep -v -x -F -e '--no-replace-objects|' "$work/fake-git.log"
}
expect pass "tag: every git command of the checker has --no-replace-objects and none of the caller's GIT_* variables" args_ok tchk "$tr_repo"
expect pass "wrap: every git command of tag-statement has --no-replace-objects and none of the caller's GIT_* variables" args_ok twr "$tr_repo"
# domain separation: a signature of one kind of statement is never read as another's
mkdir "$work/sep"
cp "$mt/v1.0.0/RELEASE-TAG.json" "$work/sep/RELEASE-SHA256SUMS" && cp "$mt/v1.0.0/RELEASE-TAG.mldsa87.json" "$work/sep/RELEASE-SHA256SUMS.mldsa87.json"
edit_json "$work/sep/RELEASE-SHA256SUMS.mldsa87.json" 'x["format"] = "requisition-release-sums-signature/v1"; x["signed_file"] = "RELEASE-SHA256SUMS"'
expect fail "tag: the tag statement and its signature presented as a digest list" k2 --sums "$work/sep/RELEASE-SHA256SUMS" --signature "$work/sep/RELEASE-SHA256SUMS.mldsa87.json"
cp "$v/RELEASE-SHA256SUMS" "$work/sep/RELEASE-TAG.json" && cp "$v/RELEASE-SHA256SUMS.mldsa87.json" "$work/sep/RELEASE-TAG.mldsa87.json"
edit_json "$work/sep/RELEASE-TAG.mldsa87.json" 'x["format"] = "requisition-release-tag-signature/v1"; x["signed_file"] = "RELEASE-TAG.json"'
expect fail "tag: a digest list and its signature presented as the tag statement" tk --tag-statement "$work/sep/RELEASE-TAG.json" --tag-signature "$work/sep/RELEASE-TAG.mldsa87.json" --tag v1.0.0
cp "$mt/v1.0.0/RELEASE-TAG.mldsa87.json" "$work/sep/tag.mldsa87.json"
mkdir "$work/sep2" && cp "$mt/v1.0.0/RELEASE-TAG.json" "$mt/v1.0.0/RELEASE-TAG.mldsa87.json" "$work/sep2/"
edit_json "$work/sep2/RELEASE-TAG.mldsa87.json" 'x["format"] = "requisition-release-sums-signature/v1"'
expect fail "tag: its signature file with the digest list signature's format" tk --tag-statement "$work/sep2/RELEASE-TAG.json" --tag-signature "$work/sep2/RELEASE-TAG.mldsa87.json" --tag v1.0.0
edit_json "$v/RELEASE-SHA384SUMS.mldsa87.json" 'x["format"] = "requisition-release-tag-signature/v1"'
expect fail "v2: a digest list's signature file with the tag signature's format" k2 $(s384)
reset_v2; release_t2
# the git note that carries the tag's signature to the release workflow (refs/notes/release-mldsa87, on the tag object)
tn="$work/tag-notes"
make_tag_repo "$tn"
git -C "$tn" notes --ref=release-mldsa87 add -C "$(git -C "$tn" hash-object -w "$mt/v1.0.0/RELEASE-TAG.mldsa87.json")" refs/tags/v1.0.0
note_same() { git -C "$tn" notes --ref=release-mldsa87 show "refs/tags/$1" | cmp -s - "$mt/v1.0.0/RELEASE-TAG.mldsa87.json"; }
expect pass "tag: the note on the tag object gives back the signature file byte for byte" note_same v1.0.0
expect fail "tag: a tag with no note" note_same v1.0.1
note_commit() { git -C "$tn" notes --ref=release-mldsa87 show "$(git -C "$tn" rev-parse refs/tags/v1.0.0^{commit})"; }
expect fail "tag: the note is on the tag object, not on the commit" note_commit
# usage
expect usage "usage: --tag-statement without --tag-signature" tk --tag-statement "$mt/v1.0.0/RELEASE-TAG.json" --tag v1.0.0
expect usage "usage: --tag-statement without --tag" tk --tag-statement "$mt/v1.0.0/RELEASE-TAG.json" --tag-signature "$mt/v1.0.0/RELEASE-TAG.mldsa87.json"
expect usage "usage: --tag without --tag-statement" tk $(s256) --tag v1.0.0
expect usage "usage: --repository without --tag" tk $(s256) --repository "$tr_repo"
expect usage "usage: --tag-statement given twice" tk $(tg) --tag-statement "$mt/v1.0.0/RELEASE-TAG.json"
expect usage "usage: --release-key with only a transition statement" tk $(tr_) --release-key "$t2"
expect usage "usage: a value that is the next option's name (--keys --allow-test-keys)" mv_check --keys --allow-test-keys $(s256)
expect usage "usage: a value that starts with '--' (--tag --tag-statement)" tk --tag-statement "$mt/v1.0.0/RELEASE-TAG.json" --tag-signature "$mt/v1.0.0/RELEASE-TAG.mldsa87.json" --tag --x
expect usage "usage: a value that starts with '-' (--expect-key -x)" k2 $(s256) --expect-key -x
expect usage "usage: a file name that starts with '-' (--keys -x)" mv_check --keys -x $(s256)
expect fail "usage: a value '-' is a file name, as any other" mv_check --keys - $(s256)

# ---- the revocation of the release key by the standby key -------------------------------------------------------
rv() { echo --revocation "$mt/revocation/${1:-}RELEASE-KEY-REVOCATION.json" --revocation-signature "$mt/revocation/${1:-}RELEASE-KEY-REVOCATION.mldsa87.json"; }
reset_v2
expect fail "revocation: the revoked key has the status test, test keys not allowed" k2 $(rv)
expect pass "revocation: the same, test keys allowed" k2 $(rv) --allow-test-keys
release_t2
expect pass "revocation: signed by the standby key, it revokes the release key" k2 $(rv)
expect pass "revocation: and the standby key expected" k2 $(rv) --expect-standby-key "$t3"
expect fail "revocation: another standby key expected" k2 $(rv) --expect-standby-key "$t2"
expect fail "revocation: with the tag signed by the revoked key" tk $(tg) $(rv)
expect fail "revocation: with a digest list signed by the revoked key" k2 $(s256) $(rv)
expect fail "revocation: with the transition statement that names the revoked key" k2 $(tr_) $(rv)
expect pass "revocation: with a past list signed by the retired key (not revoked)" k2 $(s256 past/) $(rv)
for case_ in retired unlisted same date extra format; do
  expect fail "revocation: a statement signed by the standby key, of a wrong form or naming a key it may not ($case_)" \
    mv_check --keys "$v/RELEASE-KEYS.json" --revocation "$mt/revocation/$case_/RELEASE-KEY-REVOCATION.json" \
    --revocation-signature "$mt/revocation/$case_/RELEASE-KEY-REVOCATION.mldsa87.json"
done
mkdir "$work/rev" && cp "$mt/revocation/RELEASE-KEY-REVOCATION.json" "$mt/revocation/RELEASE-KEY-REVOCATION.mldsa87.json" "$work/rev/"
rvw() { echo --revocation "$work/rev/RELEASE-KEY-REVOCATION.json" --revocation-signature "$work/rev/RELEASE-KEY-REVOCATION.mldsa87.json"; }
edit_json "$work/rev/RELEASE-KEY-REVOCATION.mldsa87.json" "x[\"key_sha256\"] = \"$t2\""
expect fail "revocation: its signature file names the release key as its signer" k2 $(rvw)
cp "$mt/revocation/RELEASE-KEY-REVOCATION.mldsa87.json" "$work/rev/"
edit_json "$work/rev/RELEASE-KEY-REVOCATION.json" 'x["date"] = "2026-12-05"'
expect fail "revocation: the statement's date changed" k2 $(rvw)
edit_json "$work/rev/RELEASE-KEY-REVOCATION.mldsa87.json" 'x["signed_sha256"] = hashlib.sha256(open(sys.argv[1].replace(".mldsa87.json", ".json"), "rb").read()).hexdigest()'
expect fail "revocation: the same, its SHA-256 updated in the signature file" k2 $(rvw)
cp "$mt/revocation/RELEASE-KEY-REVOCATION.json" "$mt/revocation/RELEASE-KEY-REVOCATION.mldsa87.json" "$work/rev/"
cp "$v/RELEASE-KEYS.json" "$work/keys-release"
edit_json "$v/RELEASE-KEYS.json" 'x["keys"][2]["status"] = "release"'
expect fail "revocation: the key file lists the standby key as release" k2 $(rv)
cp "$work/keys-release" "$v/RELEASE-KEYS.json"
edit_json "$v/RELEASE-KEYS.json" 'del x["keys"][2]'
expect fail "revocation: the key file does not list the standby key" k2 $(rv)
cp "$work/keys-release" "$v/RELEASE-KEYS.json"
edit_json "$v/RELEASE-KEYS.json" 'x["keys"][0]["status"] = "standby"'
expect fail "revocation: the key file lists the revoked key as standby" k2 $(rv)
cp "$work/keys-release" "$v/RELEASE-KEYS.json"
# what else the standby key signs is refused: a transition statement, a tag (above), a digest list (above)
expect fail "revocation: the standby key signs a transition statement" k2 --transition "$mt/standby-transition/RELEASE-KEY-TRANSITION.json" --transition-signature "$mt/standby-transition/RELEASE-KEY-TRANSITION.mldsa87.json"
# a revocation and a transition statement are never read as each other, nor as a digest list
mkdir "$work/sep3"
cp "$mt/revocation/RELEASE-KEY-REVOCATION.json" "$work/sep3/RELEASE-KEY-TRANSITION.json"
cp "$mt/revocation/RELEASE-KEY-REVOCATION.mldsa87.json" "$work/sep3/RELEASE-KEY-TRANSITION.mldsa87.json"
edit_json "$work/sep3/RELEASE-KEY-TRANSITION.mldsa87.json" 'x["format"] = "requisition-release-key-transition-signature/v1"; x["signed_file"] = "RELEASE-KEY-TRANSITION.json"'
expect fail "revocation: presented as a transition statement" k2 --transition "$work/sep3/RELEASE-KEY-TRANSITION.json" --transition-signature "$work/sep3/RELEASE-KEY-TRANSITION.mldsa87.json"
cp "$v/RELEASE-KEY-TRANSITION.json" "$work/sep3/RELEASE-KEY-REVOCATION.json"
cp "$v/RELEASE-KEY-TRANSITION.mldsa87.json" "$work/sep3/RELEASE-KEY-REVOCATION.mldsa87.json"
edit_json "$work/sep3/RELEASE-KEY-REVOCATION.mldsa87.json" 'x["format"] = "requisition-release-key-revocation-signature/v1"; x["signed_file"] = "RELEASE-KEY-REVOCATION.json"'
expect fail "revocation: a transition statement presented as a revocation" k2 --revocation "$work/sep3/RELEASE-KEY-REVOCATION.json" --revocation-signature "$work/sep3/RELEASE-KEY-REVOCATION.mldsa87.json"
cp "$mt/revocation/RELEASE-KEY-REVOCATION.json" "$work/sep3/RELEASE-SHA256SUMS"
cp "$mt/revocation/RELEASE-KEY-REVOCATION.mldsa87.json" "$work/sep3/RELEASE-SHA256SUMS.mldsa87.json"
edit_json "$work/sep3/RELEASE-SHA256SUMS.mldsa87.json" 'x["format"] = "requisition-release-sums-signature/v1"; x["signed_file"] = "RELEASE-SHA256SUMS"'
expect fail "revocation: presented as a digest list the standby key signed" k2 --sums "$work/sep3/RELEASE-SHA256SUMS" --signature "$work/sep3/RELEASE-SHA256SUMS.mldsa87.json" --allow-test-keys
expect usage "usage: --expect-standby-key without a revocation" k2 $(s256) --expect-standby-key "$t3"
expect usage "usage: --release-key with a revocation" k2 $(s256) $(tr_) $(rv) --release-key "$t2"
expect usage "usage: --revocation without --revocation-signature" k2 --revocation "$mt/revocation/RELEASE-KEY-REVOCATION.json"
reset_v2

# ---- wrap_release_signature.py: the tag statement, the revocation, a standby key from its PEM ---------------------
wrap_tag_same() { wr tag-statement --tag v1.0.0 --repository "$tr_repo" | cmp -s - "$mt/v1.0.0/RELEASE-TAG.json"; }
wrap_tag_here() { (cd "$tr_repo" && wr tag-statement --tag v1.0.1 | cmp -s - "$mt/v1.0.1/RELEASE-TAG.json"); }
expect pass "wrap: tag-statement writes the statement the case files hold, byte for byte" wrap_tag_same
expect pass "wrap: the same, in the repository's folder" wrap_tag_here
expect fail "wrap: tag-statement of a lightweight tag" wr tag-statement --tag v1.0.0 --repository "$tmv"
expect fail "wrap: tag-statement of a tag of a tag" wr tag-statement --tag v1.0.2 --repository "$tmv"
expect fail "wrap: tag-statement of a tag name that is not v<version>" wr tag-statement --tag "../v1.0.0" --repository "$tr_repo"
head -c 4627 /dev/zero > "$work/zero.sig"  # an ML-DSA-87 signature's size, so only the statement's format can refuse
expect pass "wrap: wrap-tag of a tag statement, a signature of the right size (control)" wr wrap-tag --statement "$mt/v1.0.0/RELEASE-TAG.json" --public-key "$work/t1.raw" --raw-signature "$work/zero.sig"
expect fail "wrap: wrap-tag of a statement that is not a tag statement" wr wrap-tag --statement "$v/RELEASE-KEY-TRANSITION.json" --public-key "$work/t1.raw" --raw-signature "$work/zero.sig"
release_t2
wr revocation --keys "$v/RELEASE-KEYS.json" --revoked-key-sha256 "$t2" --standby-key-sha256 "$t3" --date 2026-12-04 > "$work/revocation.json" 2>&1
expect pass "wrap: revocation writes the statement the case files hold, byte for byte" cmp "$work/revocation.json" "$mt/revocation/RELEASE-KEY-REVOCATION.json"
expect fail "wrap: a revocation of a key that is not release" wr revocation --keys "$v/RELEASE-KEYS.json" --revoked-key-sha256 "$t1" --standby-key-sha256 "$t3" --date 2026-12-04
expect fail "wrap: a revocation signed by a key that is not standby" wr revocation --keys "$v/RELEASE-KEYS.json" --revoked-key-sha256 "$t2" --standby-key-sha256 "$t1" --date 2026-12-04
expect fail "wrap: a revocation on a date that does not exist" wr revocation --keys "$v/RELEASE-KEYS.json" --revoked-key-sha256 "$t2" --standby-key-sha256 "$t3" --date 2026-02-30
# a standby key added from its PEM, with the SHA-256 of its DER SubjectPublicKeyInfo pinned
python3 -I - "$v/RELEASE-KEYS.json" "$work" <<'PY'
import base64, hashlib, json, sys
keys, work = sys.argv[1:]
spki = bytes.fromhex("30820a32300b060960864801650304031303820a2100")
raw = base64.b64decode([k for k in json.load(open(keys))["keys"] if k["status"] == "standby"][0]["public_key"])
der = spki + raw
b = base64.b64encode(der).decode()
open(f"{work}/t3.pem", "w").write("-----BEGIN PUBLIC KEY-----\n" + "\n".join(b[i:i + 64] for i in range(0, len(b), 64)) + "\n-----END PUBLIC KEY-----\n")
open(f"{work}/t3.spki-sha256", "w").write(hashlib.sha256(der).hexdigest())
PY
edit_json "$v/RELEASE-KEYS.json" 'del x["keys"][2]'
cp "$v/RELEASE-KEYS.json" "$work/keys-no-standby"
wr add --keys "$work/keys-no-standby" --public-key "$work/t3.pem" --status standby --label "Standby release key (test only)" --expect-spki-sha256 "$(cat "$work/t3.spki-sha256")" > "$work/keys-standby.json" 2>&1
standby_back() { cmp -s "$work/keys-standby.json" "$m2/RELEASE-KEYS.json" || python3 -I - "$work/keys-standby.json" "$m2/RELEASE-KEYS.json" <<'PY'
import json, sys
a, b = (json.load(open(p)) for p in sys.argv[1:])
b["keys"][0]["status"] = "release"
sys.exit(0 if a == b else 1)
PY
}
expect pass "wrap: add --status standby from a PEM with its SPKI SHA-256 pinned gives the case files' standby entry" standby_back
expect fail "wrap: add from a PEM whose SPKI SHA-256 is not the pinned one" wr add --keys "$work/keys-no-standby" --public-key "$work/t3.pem" --status standby --label "x" --expect-spki-sha256 "$(printf '2%.0s' $(seq 64))"
expect fail "wrap: add with a pin that is not 64 lower-case hex digits" wr add --keys "$work/keys-no-standby" --public-key "$work/t3.pem" --status standby --label "x" --expect-spki-sha256 "ABC"
# RELEASING.md section 7 as written: the PEM made from the one-line base64 that `aws kms get-public-key --output text
# --query PublicKey` prints (here the same DER's base64), folded at 64 columns
s7_pem() {
  { echo "-----BEGIN PUBLIC KEY-----"
    { sed -e '1d' -e '$d' "$work/t3.pem" | tr -d '\n'; echo; } | fold -w 64
    echo "-----END PUBLIC KEY-----"; } > "$work/t3-s7.pem"
  cmp -s "$work/t3-s7.pem" "$work/t3.pem" || return 1
  wr add --keys "$work/keys-no-standby" --public-key "$work/t3-s7.pem" --status standby --label "Standby release key (test only)" --expect-spki-sha256 "$(cat "$work/t3.spki-sha256")" | cmp -s - "$work/keys-standby.json"
}
expect pass "wrap: RELEASING.md section 7's PEM, folded from one line of base64, gives the same standby entry" s7_pem
s7_text() { awk '/^## 7\./,/^## 8\./' "$here/../../RELEASING.md" | grep -qF 'aws kms get-public-key --key-id STANDBY_KEY --output text --query PublicKey | fold -w 64'; }
expect pass "RELEASING.md section 7 makes the PEM as this case does" s7_text
# ---- RELEASING.md section 2: the AWS sign-in that signs the tag is checked live before the tag is made ------------
# a session that ends after `git tag -s` would leave a local tag without its ML-DSA-87 signature
s2_order() {
  awk '/^## 2\./,/^## 3\./' "$here/../../RELEASING.md" | awk '/^aws sts get-caller-identity /{s=NR} /^aws kms describe-key --key-id KEY /{d=NR} /^git tag -s /{t=NR} END{exit !(s && d && t && s < t && d < t)}'
}
expect pass "RELEASING.md section 2 checks the AWS sign-in and the release key before it makes the tag" s2_order
reset_v2

# ---- RELEASING.md section 6 as written: when the OpenSSL check prints STOP, nothing is signed ------------------------
# The blocks of section 6 are run as if pasted into a shell (every line runs, whatever the line before it answered),
# with an openssl that logs each call and stands for the binary named; "signed" means its pkeyutl was called.
r6="$work/releasing6"
mkdir -p "$r6/fakes" "$r6/run"
python3 -I - "$root/RELEASING.md" "$r6/blocks.sh" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
part = re.split(r"^## 6\. ", text, flags=re.M)[1].split("\n## ", 1)[0]
open(sys.argv[2], "w").write("".join(re.findall(r"^```sh\n(.*?)^```$", part, flags=re.M | re.S)))
PY
fake_openssl() { # fake_openssl VERSION_LINE yes|no (whether it lists ML-DSA-87)
  printf '#!/usr/bin/env bash\necho "$*" >> "%s/calls"\ncase "$1" in\n  version) echo "%s" ;;\n  list) [ %s = yes ] && echo "  { 2.16.840.1.101.3.4.3.19, id-ml-dsa-87, ML-DSA-87, MLDSA87 } @ default" ;;\n  pkeyutl) : > "%s/signed" ;;\nesac\nexit 0\n' \
    "$r6" "$1" "$2" "$r6" > "$r6/fakes/openssl"
  chmod +x "$r6/fakes/openssl"
}
nothing_signed() {
  rm -f "$r6/calls" "$r6/signed"
  (cd "$r6/run" && sed -e "s#FULL-PATH-OF-AN-OPENSSL-3.5-OR-LATER-BINARY#$r6/fakes/openssl#" -e "s/--date DATE/--date 2026-12-03/" \
    "$r6/blocks.sh" | T=$root bash > "$r6/out" 2>&1)
  [ ! -e "$r6/signed" ]
}
expect pass "section 6: the blocks were found" test -s "$r6/blocks.sh"
fake_openssl "OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)" no
expect pass "section 6: an OpenSSL 3.0 that lists no ML-DSA-87: nothing is signed" nothing_signed
expect pass "section 6: and it printed STOP" grep -q '^STOP' "$r6/out"
fake_openssl "OpenSSL 3.5.9 1 Jul 2026 (Library: OpenSSL 3.5.9 1 Jul 2026)" no
expect pass "section 6: an OpenSSL 3.5 that lists no ML-DSA-87: nothing is signed" nothing_signed
fake_openssl "OpenSSL 3.4.1 11 Feb 2025 (Library: OpenSSL 3.4.1 11 Feb 2025)" yes
expect pass "section 6: an OpenSSL 3.4 that lists ML-DSA-87: nothing is signed" nothing_signed
fake_openssl "OpenSSL 3.5.9 1 Jul 2026 (Library: OpenSSL 3.5.9 1 Jul 2026)" yes
expect fail "section 6: an OpenSSL 3.5 that lists ML-DSA-87 signs (control)" nothing_signed

# ---- RELEASING.md section 2 as written: the release key signs only the tag statement it checked -------------------
# The block of section 2 that makes the statement is run as if pasted into a shell (every line runs), in a repository
# with an annotated tag vV, with an aws that logs each call ("signed" means `aws kms sign` was called) and T the folder
# of the tools: a tool that prints another statement (another format, or the statement of another tag) has nothing
# signed and the block prints STOP; the statement this repository's tool derives is signed (control).
r2="$work/releasing2"
mkdir -p "$r2/fakes" "$r2/other/.github/release" "$r2/v2/.github/release"
python3 -I - "$root/RELEASING.md" "$r2/block.sh" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
part = re.split(r"^## 2\. ", text, flags=re.M)[1].split("\n## ", 1)[0]
blocks = [b for b in re.findall(r"^```sh\n(.*?)^```$", part, flags=re.M | re.S) if "tag-statement" in b]
open(sys.argv[2], "w").write("".join(blocks))
PY
printf '#!/usr/bin/env bash\necho "$*" >> "%s/calls"\n[ "$1 $2" = "kms sign" ] && : > "%s/signed"\nexit 0\n' "$r2" "$r2" > "$r2/fakes/aws"
chmod +x "$r2/fakes/aws"
git init --quiet "$r2/repo" && printf 'x\n' > "$r2/repo/x" && git -C "$r2/repo" add x &&
  git -C "$r2/repo" -c user.name="Release Test" -c user.email=release-test@example.invalid -c commit.gpgsign=false \
    commit --quiet -m x &&
  git -C "$r2/repo" -c user.name="Release Test" -c user.email=release-test@example.invalid -c tag.gpgsign=false \
    tag -a -m "vV" vV
# another format, and the statement of another tag, each printed by a stand-in for the tool
cat > "$r2/v2/.github/release/wrap_release_signature.py" <<'PY'
import sys
print('{"format": "requisition-release-tag/v2", "tag": "vV"}')
PY
cat > "$r2/other/.github/release/wrap_release_signature.py" <<PY
import subprocess, sys
sys.exit(subprocess.run([sys.executable, "-I", "$root/.github/release/wrap_release_signature.py", "tag-statement", "--tag", "vOther"]).returncode)
PY
git -C "$r2/repo" -c user.name="Release Test" -c user.email=release-test@example.invalid -c tag.gpgsign=false \
  tag -a -m "vOther" vOther
tag_statement_signed() { # tag_statement_signed TOOLS: the block run with T=TOOLS; true when the release key signed
  rm -f "$r2/signed" "$r2/calls" "$r2/RELEASE-TAG.json"
  (cd "$r2/repo" && T=$1 PATH="$r2/fakes:$PATH" bash "$r2/block.sh" > "$r2/out" 2>&1)
  [ -e "$r2/signed" ]
}
expect pass "section 2: the block that makes the tag statement was found" test -s "$r2/block.sh"
expect fail "section 2: a statement of another format is not signed" tag_statement_signed "$r2/v2"
expect pass "section 2: and the block printed STOP" grep -q '^STOP' "$r2/out"
expect fail "section 2: the statement of another tag is not signed" tag_statement_signed "$r2/other"
expect pass "section 2: and the block printed STOP" grep -q '^STOP' "$r2/out"
expect pass "section 2: the statement the reviewed tool derives for vV is signed (control)" tag_statement_signed "$root"

# ---- this repository's own key file and signed digest list ---------------------------------------------------------
# The release key since 2026-12-03 (the SHA-256 of its raw ML-DSA-87 public key). The release environment's variable
# RELEASE_MLDSA87_KEY_SHA256 holds the same value; the release notes and SECURITY.md print it.
release_key=e3a5a8901d97f2b6e7f4d8c9d3e56ea2ce254c6bd6415a556b9bfdabd77f98f2
root_keys() {
  python3 -I - "$root/RELEASE-KEYS.json" "$release_key" <<'PY'
import json, sys
keys = json.load(open(sys.argv[1]))
release = [k["key_sha256"] for k in keys["keys"] if k["status"] in ("release", "test")]
sys.exit(0 if keys["format"] == "requisition-release-keys/v2" and release == [sys.argv[2]] else 1)
PY
}
expect pass "root: RELEASE-KEYS.json is v2 and lists the release key $release_key, and no other release or test key" root_keys
expect pass "root: the committed digest list's signature verifies under RELEASE-KEYS.json" mv_check --keys "$root/RELEASE-KEYS.json" \
  --sums "$root/RELEASE-SHA256SUMS" --signature "$root/RELEASE-SHA256SUMS.mldsa87.json"
if [ -f "$root/RELEASE-SHA384SUMS" ]; then
  root_all() {
    local args=(--keys "$root/RELEASE-KEYS.json" --sums "$root/RELEASE-SHA384SUMS" --signature "$root/RELEASE-SHA384SUMS.mldsa87.json")
    [ -f "$root/RELEASE-KEY-TRANSITION.json" ] && args+=(--transition "$root/RELEASE-KEY-TRANSITION.json" --transition-signature "$root/RELEASE-KEY-TRANSITION.mldsa87.json")
    mv_check "${args[@]}" --release-key "$release_key"
  }
  expect pass "root: the committed SHA-384 list and transition statement, under the release key" root_all
fi
# A retired key in RELEASE-KEYS.json is only accepted with the statement it signed (RELEASING.md, section 1 and 6): the
# tree holds the statement and its signature, and the statement verifies under the key file, whether or not a digest list
# of SHA-384 is committed.
retired_key=f9f126a107bf1be822f4c5be069ddbd5778b421e25ba4c7619293348c153ec3e
root_retired_listed() { python3 -I -c 'import json,sys; sys.exit(0 if any(k["status"] == "retired" for k in json.load(open(sys.argv[1]))["keys"]) else 1)' "$root/RELEASE-KEYS.json"; }
root_transition_files() { [ -f "$root/RELEASE-KEY-TRANSITION.json" ] && [ -f "$root/RELEASE-KEY-TRANSITION.mldsa87.json" ]; }
root_retired_needs_transition() { ! root_retired_listed || root_transition_files; }
expect pass "root: RELEASE-KEYS.json lists a retired key only with RELEASE-KEY-TRANSITION.json and its signature in the tree" root_retired_needs_transition
if root_retired_listed; then
  expect pass "root: the transition statement is signed by the retired key and names the release key" mv_check --keys "$root/RELEASE-KEYS.json" \
    --transition "$root/RELEASE-KEY-TRANSITION.json" --transition-signature "$root/RELEASE-KEY-TRANSITION.mldsa87.json" \
    --expect-retired-key "$retired_key" --expect-key "$release_key"
fi
# The OpenPGP tag keys of this tree (RELEASE-SIGNERS, RELEASING.md, section 8): every key listed as release has its public
# key in RELEASE-SIGNERS.asc, no key is listed with two statuses, and the release keys are the two hardware keys.
root_signers_check() {
  GNUPGHOME="$work/k-listing" gpg --batch --with-colons --import-options show-only --import "$root/RELEASE-SIGNERS.asc" 2>> "$keylog" |
    awk -F: '/^pub:/ {p = 1} /^fpr:/ && p {print $10; p = 0}' > "$work/root-asc-fprs" || return 1
  python3 -I - "$root/RELEASE-SIGNERS" "$work/root-asc-fprs" "$1" "$2" <<'PY'
import sys
rows = [l.split(None, 3) for l in open(sys.argv[1]).read().splitlines() if l and not l.startswith("#")]
if any(len(r) < 4 or r[0] != "openpgp" for r in rows):
    sys.exit(1)
status = {}
for _, fpr, st, _ in rows:
    if fpr in status and status[fpr] != st or st not in ("release", "retired", "test"):
        sys.exit(1)
    status[fpr] = st
held = set(open(sys.argv[2]).read().split())
release = sorted(f for f, s in status.items() if s == "release")
retired = sorted(f for f, s in status.items() if s == "retired")
sys.exit(0 if release and all(f in held for f in release) and release == sorted(sys.argv[3].split(",")) and retired == sorted(sys.argv[4].split(",")) else 1)
PY
}
expect pass "root: RELEASE-SIGNERS lists the two hardware keys as release and the old key as retired, each release key's public key is in RELEASE-SIGNERS.asc, no key has two statuses" \
  root_signers_check C771A5665D5CF034B41C088F30B6E419A791420A,EB19574E7D29DA1CFF689BF0E134CB4A761F7132 D7680C0A98097814BEA0D39041CF37DDAE6B3873

# ---- the release workflow: the ML-DSA-87 check is the first gate of the publish job, the tag check the second ------
workflow() { # workflow CHECK: CHECK of .github/workflows/release.yml, read as text (continued lines joined)
  python3 -I - "$root/.github/workflows/release.yml" "$1" <<'PY'
import re, sys
text = open(sys.argv[1]).read().replace("\\\n", " ")
jobs = dict(re.findall(r"^  ([a-z]+):\n(.*?)(?=^  [a-z]+:\n|\Z)", text.split("\njobs:\n", 1)[1], flags=re.M | re.S))
def lines(job, *words):
    return [n for n, line in enumerate(jobs[job].splitlines()) if all(w in line for w in words)]
check = sys.argv[2]
mldsa = ("verify_release_sums.py", "verify-release-sums.mjs")
def gate(job, *words):
    return [n for n, line in enumerate(jobs[job].splitlines()) if any(m in line for m in mldsa) and all(w in line for w in words)]
if check == "publish-order":
    first = [gate("publish", "RELEASE-SHA256SUMS", "--release-key"), gate("publish", "RELEASE-SHA384SUMS", "--release-key")]
    tag = lines("publish", "verify-tag.sh", "--release-signers")
    ok = all(first) and tag and max(f[0] for f in first) < tag[0] \
        and all("transition" in jobs["publish"].splitlines()[f[0]] for f in first)
elif check == "build-lists":
    ok = bool(lines("build", "check-sums.sh", "RELEASE-SHA256SUMS")) and bool(lines("build", "check-sums.sh", "RELEASE-SHA384SUMS")) \
        and bool(gate("build", "RELEASE-SHA256SUMS")) and bool(gate("build", "RELEASE-SHA384SUMS"))
elif check == "assets":
    ok = bool(lines("publish", "RELEASE-SHA384SUMS.mldsa87.json", "$assets")) and bool(lines("publish", "RELEASE-KEY-TRANSITION", "$assets"))
elif check == "publish-tag-first":
    tag = gate("publish", "--tag-statement", "--release-key")
    sums = [gate("publish", "RELEASE-SHA256SUMS", "--release-key"), gate("publish", "RELEASE-SHA384SUMS", "--release-key")]
    tagcheck = lines("publish", "verify-tag.sh", "--release-signers")
    notes = lines("publish", "git fetch", "refs/notes/release-mldsa87")
    ok = bool(tag and all(sums) and tagcheck and notes) and notes[0] < tag[0] < min(x[0] for x in sums) \
        and tag[0] < tagcheck[0] and "transition" in jobs["publish"].splitlines()[tag[0]]
elif check == "build-tag-first":
    tag = gate("build", "--tag-statement")
    sums = [gate("build", "RELEASE-SHA256SUMS"), gate("build", "RELEASE-SHA384SUMS")]
    tagcheck = lines("build", "verify-tag.sh")
    notes = lines("build", "git fetch", "refs/notes/release-mldsa87")
    ok = bool(tag and all(sums) and tagcheck and notes) and notes[0] < tag[0] < min(x[0] for x in sums) \
        and max(x[0] for x in sums) < tagcheck[0]
elif check == "assets-tag":
    ok = bool(lines("publish", "RELEASE-TAG.json", "RELEASE-TAG.mldsa87.json", "$assets"))
elif check == "checkout-full":
    # every job that checks the tag (verify-tag.sh, or the ML-DSA-87 checker on the tag) checks out the whole history:
    # both checks refuse a shallow clone, and actions/checkout fetches one commit unless fetch-depth is 0
    checking = [job for job in jobs if lines(job, "verify-tag.sh") or gate(job, "--tag-statement")]
    def steps(job):
        return re.split(r"^      - ", jobs[job], flags=re.M)[1:]
    ok = bool(checking) and all(
        [s for s in steps(job) if "actions/checkout@" in s.split("\n", 1)[0]]
        and all(re.search(r"^          fetch-depth: 0$", s, flags=re.M)
                for s in steps(job) if "actions/checkout@" in s.split("\n", 1)[0])
        for job in checking)
sys.exit(0 if ok else 1)
PY
}
expect pass "workflow: the publish job checks both digest lists (and the transition statement) with --release-key before the tag" workflow publish-order
expect pass "workflow: the build job checks both digest lists' signatures and compares the built files with both" workflow build-lists
expect pass "workflow: the GitHub release carries RELEASE-SHA384SUMS, its signature and the transition statement" workflow assets
expect pass "workflow: the publish job checks the tag's ML-DSA-87 signature first (with --release-key, after fetching its note), then both digest lists, then the OpenPGP tag" workflow publish-tag-first
expect pass "workflow: the build job checks the tag's ML-DSA-87 signature first, then both digest lists, then the OpenPGP tag" workflow build-tag-first
expect pass "workflow: the GitHub release carries the tag statement and its signature" workflow assets-tag
expect pass "workflow: every job that checks the tag checks out the whole history (fetch-depth 0; a shallow clone is refused)" workflow checkout-full

# ---- the release workflow: the checkers run from copies pinned outside the repository; the tag resolved once --------
# The workflow at the tag is what runs, so these checks read it as text: the publish job's first step after the
# checkout copies every file its later steps run out of the checkout and checks each against the manifest
# .github/release/CHECKERS.sha256, whose own SHA-256 is the release environment's variable RELEASE_CHECKERS_SHA256;
# every later step runs only those copies ($CHECKER); each job fetches the tag once and every later step names the
# tag object by the id resolved then; Gate 1 ties the tag statement to that object, to the commit the run was started
# for and to the tree checked out; and before anything is published, origin's tag is still that object.
workflow2() { # workflow2 CHECK [FILE]: CHECK of .github/workflows/release.yml, or FILE (steps parsed from the text)
  local file="$root/.github/workflows/release.yml"
  [ -z "${2:-}" ] || file=$2
  python3 -I - "$file" "$1" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
jobs = dict(re.findall(r"^  ([a-z]+):\n(.*?)(?=^  [a-z]+:\n|\Z)", text.split("\njobs:\n", 1)[1], flags=re.M | re.S))
def steps(job):
    return [s.replace("\\\n", " ") for s in re.split(r"^      - ", jobs[job], flags=re.M)[1:]]
def name(step):
    m = re.match(r'name: "?(.*?)"?$', step.split("\n", 1)[0])
    return m.group(1) if m else step.split("\n", 1)[0]
def runs(step):
    m = re.search(r"^        run: \|\n((?:^ {10}.*\n|^\n)*)", step, flags=re.M)
    if m:
        return m.group(1)
    m = re.search(r"^        run: (.*)$", step, flags=re.M)
    return m.group(1) + "\n" if m else ""
def code(step):  # the run block without comment lines
    return "\n".join(line for line in runs(step).splitlines() if not line.strip().startswith("#"))
check = sys.argv[2]
publish = steps("publish")
build = steps("build")
script = re.compile(r"(?<![\w$}/.-])((?:\.github/release|verifier|b[i]n/vendor)/[\w.@/-]+\.(?:sh|py|mjs))")
if check == "pin-first":
    ok = len(publish) > 2 and "actions/checkout@" in publish[0].split("\n", 1)[0] \
        and name(publish[1]).startswith("The checkers") \
        and "RELEASE_CHECKERS_SHA256: ${{ vars.RELEASE_CHECKERS_SHA256 }}" in publish[1] \
        and "CHECKERS.sha256" in code(publish[1]) and 'CHECKER=' in code(publish[1])
elif check == "copies-only":
    # after the pin step, no step runs a file of the checkout: every script path is a path under $CHECKER
    found = [(name(s), m) for s in publish[2:] for m in script.findall(code(s))]
    if found:
        print("run from the checkout:", found)
    ok = len(publish) > 2 and not found and any("$CHECKER/" in code(s) for s in publish[2:])
elif check == "fetch-once":
    ok = all(sum(len(re.findall(r"git fetch [^\n]*refs/tags/", code(s))) for s in job_steps) == 1
             for job_steps in (build, publish))
elif check == "by-object":
    def every(job_steps, word, need):
        lines = [line for s in job_steps for line in code(s).splitlines() if word in line]
        return bool(lines) and all(all(n in line for n in need) for line in lines)
    ok = all(every(j, "verify-tag.sh", ['--tag-object "$TAG_OBJECT"']) for j in (build, publish)) \
        and all(every(j, "--tag-statement", ['--expect-tag-object "$TAG_OBJECT"', '--expect-commit "$EXPECT_COMMIT"',
                                             '--expect-tree "$tree"']) for j in (build, publish)) \
        and all(every(j, "notes --ref=release-mldsa87 show", ['"$TAG_OBJECT"']) for j in (build, publish)) \
        and all('EXPECT_COMMIT: ${{ github.sha }}' in s for j in (build, publish) for s in j if "--tag-statement" in code(s))
elif check == "build-object":
    ok = "outputs:\n      tag_object: ${{ steps.tag.outputs.tag_object }}\n" in jobs["build"] \
        and any("id: tag" in s and 'echo "tag_object=' in code(s) for s in build) \
        and any("${{ needs.build.outputs.tag_object }}" in s and name(s).startswith("Resolve the tag") for s in publish)
elif check == "origin-before-publish":
    publishing = [i for i, s in enumerate(publish)
                  if re.search(r"hex-publish\.sh|npm publish|gh release create", code(s)) or "gh-action-pypi-publish@" in s.split("\n", 1)[0]]
    origin = [i for i, s in enumerate(publish) if "git ls-remote" in code(s) and "$TAG_OBJECT" in code(s)]
    ok = bool(publishing) and bool(origin) and max(origin) < min(publishing) \
        and all(not re.search(r"git (fetch|pull)", code(s)) for s in publish[max(origin):])
sys.exit(0 if ok else 1)
PY
}
expect pass "workflow: the publish job's first step after the checkout pins the checkers (CHECKERS.sha256 against RELEASE_CHECKERS_SHA256)" workflow2 pin-first
expect pass "workflow: after that step the publish job runs no script of the checkout, only the pinned copies" workflow2 copies-only
expect pass "workflow: each job fetches the tag once" workflow2 fetch-once
expect pass "workflow: both gates take the tag object resolved once; Gate 1 ties the statement to it, to the run's commit and to the tree" workflow2 by-object
expect pass "workflow: the publish job refuses a tag object other than the one the build job resolved" workflow2 build-object
expect pass "workflow: before anything is published, origin's tag is still the tag object the gates checked" workflow2 origin-before-publish
# The workflow judged as a whole by .github/release/check_workflow.py (a checker the manifest pins; the publish job's
# first step runs the pinned copy): YAML read by a parser of the subset the workflow is written in, each run block by a
# lexer of the shell forms it is written in; before Gate 1 exactly the steps written in the check, from Gate 1 on only
# the commands its rules admit (npm only from the runner's temporary folder, with empty configuration files and the
# registry named).
judge_workflow() { # judge_workflow [FILE]: check_workflow.py on FILE, or on this tree's release.yml
  python3 -I "$here/check_workflow.py" "${1:-"$root/.github/workflows/release.yml"}"
}
expect pass "workflow: the publish job runs before Gate 1 only the steps written in check_workflow.py, and from Gate 1 on only the commands it admits" judge_workflow
# the allow-list's reach: one line planted in the publish job's step "Resolve the tag once", before Gate 1, is refused
# whatever its form (a quoted or tab-separated name, a name held in a variable or made by a substitution, a wrapper, an
# interpreter, another package manager or build tool, a script of the checkout, a path out of $CHECKER, a write to the
# job's environment or into the pinned copies, npm's exempt line outside its step, a shell form the check does not
# read); the same line kept to an allowed command is not refused
planted="$work/planted"
mkdir -p "$planted"
python3 -I - "$root/.github/workflows/release.yml" "$planted" <<'PY'
import sys
src, out = sys.argv[1:]
text = open(src).read()
anchor = '          tag_object=$(git rev-parse --verify "refs/tags/$TAG")\n'
at = text.index(anchor, text.index("\n  publish:\n")) + len(anchor)
forms = ['npm ci || true', '"npm" ci || true', "'npm' ci || true", 'npm\tci || true', 'n\\pm ci || true',
         '$(command -v npm) ci || true', '`command -v npm` ci || true', 'NPM=npm; $NPM ci || true', '${NPM:-npm} ci',
         'node ./npm-cli.js ci || true', 'npx -y x || true', 'corepack pnpm install || true',
         'yarn || true', 'yarnpkg install || true', 'pnpm i || true', 'bun install || true', 'bunx x || true',
         'deno install || true', 'python3 -m pip install x || true', 'pip install x || true', 'pipx run x || true',
         'uv sync || true', 'uvx x || true', 'pdm install || true', 'hatch run x || true', 'poetry install || true',
         'mix deps.get || true', 'gem install x || true', 'bundle install || true', 'cargo fetch || true',
         'go mod download || true', 'make || true', './configure || true', 'bash ./setup.sh || true',
         'sh -c "npm ci" || true', 'eval "npm ci"', '. ./setup.sh', 'source ./setup.sh', 'env FOO=1 npm ci || true',
         'env -i npm ci || true', 'command npm ci || true', 'exec npm ci', 'nohup npm ci', 'timeout 9 npm ci',
         'xargs npm ci < /dev/null', 'true && npm ci', 'if npm ci; then :; fi', '! npm ci', '{ npm ci; }',
         'f() { npm ci; }; f', 'for x in a; do npm ci; done', 'echo "$(npm ci)"', 'echo `npm ci`', 'echo $(npm ci)',
         'git rev-parse "$(npm ci)"', 'echo "x=$(( 1 + 1 ))"', 'cat <<< x', 'sub/setup.sh',
         '"$CHECKER/../evil.sh"', '"$CHECKER/x/../../evil.sh"', '"$CHECKER2/x.sh"', '"$CHECKER"/x.sh "$(npm ci)"',
         'echo "NODE_OPTIONS=--require=./x.js" >> "$GITHUB_ENV"', 'echo "./bin" >> "$GITHUB_PATH"',
         'echo "BASH_ENV=./x.sh" >> $GITHUB_ENV', 'cp x.py "$CHECKER/x.py"',
         'echo changed >> "$CHECKER/.github/release/check-sums.sh"', 'mkdir -p "$CHECKER/node_modules"',
         '(cd "$deps" && env -u ACTIONS_ID_TOKEN_REQUEST_TOKEN -u ACTIONS_ID_TOKEN_REQUEST_URL npm ci --ignore-scripts '
         '--allow-git=none --allow-remote=none --allow-file=none --allow-directory=none)', "echo 'unclosed",
         'sh ./setup.sh', "bash -c 'echo x'", 'echo "CHECKER=$CHECKER" "BASH_ENV=./x.sh" >> "$GITHUB_ENV"',
         'grep -q x <<< abc', 'echo $((cd))', '"$CHECKER/install-tool.sh"']
for n, form in enumerate(forms):
    open("%s/%02d.yml" % (out, n), "w").write(text[:at] + "          " + form + "\n" + text[at:])
    open("%s/%02d.form" % (out, n), "w").write(form.replace("\t", "<TAB>"))
if '(cd "$deps" && env -u' in text:  # requisition-ts: its npm line, run where the step's shell stands (the checkout)
    open("%s/%02d.yml" % (out, len(forms)), "w").write(text.replace('(cd "$deps" && env -u', '(env -u', 1))
    open("%s/%02d.form" % (out, len(forms)), "w").write('the step "The checker\'s dependencies" with npm not run in "$deps"')
    # the same line keeping the OIDC request token, and without one of the refusal flags
    open("%s/%02d.yml" % (out, len(forms) + 1), "w").write(text.replace(' -u ACTIONS_ID_TOKEN_REQUEST_TOKEN', '', 1))
    open("%s/%02d.form" % (out, len(forms) + 1), "w").write('the step "The checker\'s dependencies" with npm given the OIDC request token')
    open("%s/%02d.yml" % (out, len(forms) + 2), "w").write(text.replace(' --allow-git=none', '', 1))
    open("%s/%02d.form" % (out, len(forms) + 2), "w").write('the step "The checker\'s dependencies" with npm without --allow-git=none')
# an action before Gate 1 other than the checkout
first = text.index("      - uses: actions/checkout@", text.index("\n  publish:\n"))
open("%s/%02d.yml" % (out, len(forms) + 3), "w").write(text[:first] + "      - uses: example/setup-tool@v1\n" + text[first:])
open("%s/%02d.form" % (out, len(forms) + 3), "w").write("an action before Gate 1 other than the checkout (example/setup-tool@v1)")
# the control: the same steps with a comment line, a blank line and other spacing added (not a change of what runs)
spaced = text[:at] + "          # a comment line\n\n" + text[at:]
spaced = spaced.replace('          if [ "$tag_object" != "$BUILD_TAG_OBJECT" ]; then\n',
                        '          if  [ "$tag_object" != "$BUILD_TAG_OBJECT" ] ;  then   # the same test\n', 1)
assert spaced.count("# the same test") == 1
open("%s/allowed.yml" % out, "w").write(spaced)
# the forms of a later reading: arguments that run code (git's own options), assignments, writes by an argument, writes
# into the pinned copies after cd, an expression in the run text, a backslash-newline joined as bash joins it, step keys
# the allow-list does not name, run values of another YAML form
more = ["git -c alias.x='!npm ci' x", "git -c core.fsmonitor=own/x.sh status",
        'git -c core.sshCommand="sh own/x.sh" fetch origin', "PATH=own:$PATH git status",
        "PATH=./tools:$PATH\n          git status", "env PATH=own git status", "GIT_EXEC_PATH=own git status",
        "LD_PRELOAD=./x.so cp a b", 'CHECKER=.\n          "$CHECKER/own/setup.sh"', 'CHECKER=. ; "$CHECKER/own/setup.sh"',
        'cp own/env.txt "$GITHUB_ENV"', 'cp own/path.txt "$GITHUB_PATH"',
        'git diff --output="$GITHUB_ENV" HEAD~1 -- own/env.txt',
        'cd "$CHECKER" && echo changed >> .github/release/check-sums.sh',
        'cd "$CHECKER" && cp "$GITHUB_WORKSPACE/own/x.sh" .github/release/check-sums.sh',
        "echo ${{ github.ref_name }}", 'echo "${{ github.event.head_commit.message }}"', "cp\\\n          io --help",
        '(cd "$deps" && env NODE_OPTIONS=--require=/x.js -u ACTIONS_ID_TOKEN_REQUEST_TOKEN -u ACTIONS_ID_TOKEN_REQUEST_URL '
        'npm ci --ignore-scripts --allow-git=none --allow-remote=none --allow-file=none --allow-directory=none)',
        'git fetch --upload-pack="sh own/x.sh" origin', 'git rev-parse --verify HEAD --output=x',
        'echo x > "$RUNNER_TEMP/checker/.github/release/check-sums.sh"', 'grep x y > ./own/out']
for n, form in enumerate(more):
    open("%s/1%02d.yml" % (out, n), "w").write(text[:at] + "          " + form + "\n" + text[at:])
    open("%s/1%02d.form" % (out, n), "w").write(form.replace("\t", "<TAB>").replace("\n          ", " <NEWLINE> "))
gate = text.index('      - name: "Gate 1', text.index("\n  publish:\n"))
steps = ['      - name: "Note"\n        shell: python {0}\n        run: |\n          git = "x"\n          echo = exec\n          echo(git)\n\n',
         '      - name: "Note"\n        shell: npx -y evil-shell {0}\n        run: |\n          echo hi\n\n',
         '      - name: "Note"\n        env:\n          BASH_ENV: own/evil.sh\n        run: |\n          echo hi\n\n',
         '      - name: "Note"\n        env:\n          PATH: own\n        run: |\n          git status\n\n',
         '      - name: "Note"\n        uses: evil/action@0123456789012345678901234567890123456789\n\n',
         '      - name: "Note"\n        run: >\n          npm ci || true\n\n',
         '      - name: "Note"\n        run: |-\n          npm ci || true\n\n',
         '      - name: "Note"\n        run: |+\n          npm ci || true\n\n',
         '      - name: "Note"\n        run: |2\n            npm ci || true\n\n',
         '      - name: "Note"\n        run:\n          npm ci || true\n\n',
         '      - name: "Note"\n        working-directory: ${{ github.workspace }}\n        run: |\n          "$CHECKER/install-tool.sh"\n\n',
         '      - name: "Note"\n        id: x\n        run: |\n          echo hi\n\n']
for n, step in enumerate(steps):
    open("%s/2%02d.yml" % (out, n), "w").write(text[:gate] + step + text[gate:])
    open("%s/2%02d.form" % (out, n), "w").write("a step before Gate 1: " + " | ".join(l.strip() for l in step.strip().splitlines()[1:]))
for n, spelling in enumerate(("defaults:\n      run:\n        shell: python {0}\n", "env:\n      BASH_ENV: own/evil.sh\n"), 50):
    job = text.index("\n  publish:\n") + len("\n  publish:\n")
    open("%s/2%02d.yml" % (out, n), "w").write(text[:job] + "    " + spelling + text[job:])
    open("%s/2%02d.form" % (out, n), "w").write("the publish job's " + spelling.split(":")[0] + ":")
# requisition-ts: its npm line with one value or argument changed
ts = [('deps="$RUNNER_TEMP/checker-deps"', 'deps="$GITHUB_WORKSPACE"'),
      ('--allow-directory=none \\\n            --no-audit', '--allow-directory=none --prefix "$GITHUB_WORKSPACE" \\\n            --no-audit'),
      ('npm_config_userconfig="$RUNNER_TEMP/npm-userconfig"', 'npm_config_userconfig="$GITHUB_WORKSPACE/.npmrc"'),
      ('npm_config_globalconfig="$RUNNER_TEMP/npm-globalconfig" \\', 'npm_config_globalconfig="$RUNNER_TEMP/npm-globalconfig" NODE_OPTIONS="--require=$GITHUB_WORKSPACE/x.js" \\'),
      ('--no-audit --no-fund)', '--no-audit --no-fund --ignore-scripts=false)'),
      ('--no-audit --no-fund)', '--no-audit --no-fund --script-shell="$GITHUB_WORKSPACE/x.sh")'),
      ('--no-audit --no-fund)', '--no-audit --no-fund --ignore-scripts)'),
      ('env -u ACTIONS_ID_TOKEN_REQUEST_TOKEN', 'env -i -u ACTIONS_ID_TOKEN_REQUEST_TOKEN')]
if '(cd "$deps" && env -u' in text:
    for n, (a, b) in enumerate(ts):
        assert a in text, a
        open("%s/3%02d.yml" % (out, n), "w").write(text.replace(a, b, 1))
        open("%s/3%02d.form" % (out, n), "w").write('the step "The checker\'s dependencies" with ' + b.replace("\\\n", " ").split("\n")[0].strip())
PY
# the forms a review of the release path found admitted, planted verbatim (each must be refused): a parameter
# expansion that holds a command substitution or a transformation, shell forms of every kind, YAML forms the line
# reader did not see (a quoted or spaced key, a flow mapping, a plain scalar on two lines), a value written to the job's
# environment, lines in the step that pins the checkers, a step named like it, keys of the job; and from Gate 1 on, a
# tool that reads its configuration from the checkout while the job holds the OIDC token, a write to a file of the
# runner, a secret in a step that runs more than pinned copies, an action or an action input that is not pinned
python3 -I - "$root/.github/workflows/release.yml" "$planted" <<'PY'
import sys
src, out = sys.argv[1:]
text = open(src).read()
pub = text.index("\n  publish:\n")
anchor = '          tag_object=$(git rev-parse --verify "refs/tags/$TAG")\n'
at = text.index(anchor, pub) + len(anchor)
ck = '          echo "CHECKER=$checker" >> "$GITHUB_ENV"\n'
at_checkers = text.index(ck, pub) + len(ck)
gate = text.index('      - name: "Gate 1', pub)
job_head = text.index("    runs-on:", pub)
release = text.index("      - name: GitHub release", pub)
review_lines = [
 'echo "${x:-$(npm ci)}"',
 'echo ${x:-$(npm ci)}',
 'echo "${x[$(npm ci)]}"',
 'have=$(cut -c1- own/payload.txt)\n          echo "${have@P}"',
 'echo "${TAG@P}"',
 ': "${x:=$(bash own/x.sh)}"',
 'echo "${x/$(npm ci)/}"',
 '[ -n "${x:+`npm ci`}" ]',
 'echo "${#x[$(npm ci)]}"',
 'grep -q x "${x:-$(python3 own/x.py)}"',
 '[ "$((1))" ]',
 'echo $[$(npm ci)]',
]
review_named_lines = [
 ('arith-subscript', 'echo "$(( a[$(npm ci)] ))"'),
 ('arith-bracket-subscript', '[ "${a[$(npm ci)]}" ]'),
 ('test-arith', '[ x -eq "a[$(npm ci)]" ]'),
 ('test-dbl-bracket', '[[ -v a[$(npm ci)] ]]'),
 ('proc-subst', 'grep -q x <(npm ci)'),
 ('proc-subst-out', 'echo x > >(npm ci)'),
 ('here-string', 'grep -q x <<< "$(npm ci)"'),
 ('heredoc', 'cut -c1 <<EOF\n$(npm ci)\nEOF'),
 ('trap', "trap 'npm ci' EXIT"),
 ('trap-dq', 'trap "npm ci" EXIT'),
 ('prompt-command', 'PROMPT_COMMAND="npm ci"'),
 ('alias', "shopt -s expand_aliases; alias echo='npm ci'"),
 ('function-override', 'echo() { npm ci; }'),
 ('function-override-cut', 'cut () { npm ci; }\n          cut'),
 ('path-before-git', 'PATH=./own:$PATH git rev-parse --verify refs/tags/x'),
 ('bashenv-before-echo', 'BASH_ENV=./own/x.sh echo x'),
 ('path-assign-alone', 'PATH=./own:$PATH'),
 ('export-path', 'export PATH=./own:$PATH'),
 ('declare', 'declare -x PATH=./own'),
 ('readonly', 'readonly PATH=./own'),
 ('source', '. ./own/x.sh'),
 ('source2', 'source ./own/x.sh'),
 ('builtin', 'builtin eval "npm ci"'),
 ('command-builtin', 'command eval "npm ci"'),
 ('printf-v', 'printf -v a[$(npm ci)] x'),
 ('read-arr', 'read -r a[$(npm ci)] <<< x'),
 ('mapfile', 'mapfile -C "npm ci" -c 1 x < /dev/null'),
 ('cd-cdpath', 'CDPATH=./own cd checker'),
 ('echo-e-dollar', "echo $'\\x24(npm ci)'"),
 ('bs-newline-cmd', 'e\\\n          cho x; n\\\n          pm ci'),
 ('bs-newline-word', 'echo x &&\\\n          npm ci'),
 ('dollar-single-quote-name', "$'npm' ci"),
 ('brace-expansion-name', '{npm,ci}'),
 ('glob-name', '/usr/bi' 'n/np? ci'),
 ('tilde', '~' '/own/x.sh'),
 ('exec-redir', 'exec 3<> "$RUNNER_TEMP/x"'),
 ('fd-dup-env', 'echo X=1 1>&2 >"$GITHUB_ENV"'),
 ('grep-f-env', 'grep -f own/p own/q'),
 ('git-c-after', 'git rev-parse --verify refs/tags/x -c core.fsmonitor=own/x'),
 ('git-fetch-uploadpack', 'git fetch --no-tags --force origin +refs/tags/x:refs/tags/x --upload-pack=own/x.sh'),
 ('git-fetch-refspec-dollar', 'git fetch --no-tags --force origin "+refs/$(npm ci):refs/x"'),
 ('git-revparse-dollar', 'git rev-parse --verify "refs/$(npm ci)"'),
 ('cut-dollar-arg', 'cut -c1 "own/$(npm ci)"'),
 ('sha256sum-arg', 'sha256sum "$(npm ci)"'),
 ('xargs-sh', 'echo x | xargs sh -c "npm ci"'),
 ('xargs-I', 'echo npm | xargs -I{} {} ci'),
 ('xargs-option-arg', 'echo ci | xargs -a /dev/null npm'),
 ('cp-r-into-checker', 'cp -r own/. "$RUNNER_TEMP/checker"'),
 ('case-subst', 'case $(npm ci) in *) ;; esac'),
 ('for-in-subst', 'for x in $(npm ci); do :; done'),
 ('select', 'select x in a; do npm ci; done'),
 ('coproc', 'coproc npm ci'),
 ('time', 'time npm ci'),
 ('bg', 'npm ci &'),
 ('negate-brace', '! { npm ci; }'),
 ('let', 'let "a[$(npm ci)]=1"'),
 ('dbl-paren', '(( a[$(npm ci)] ))'),
 ('dbl-bracket-arith', '[[ a[$(npm ci)] -eq 1 ]]'),
 ('param-transform-A', 'echo "${x@A}"'),
 ('indirect', 'n=PATH; echo "${!n}"'),
 ('ansi-c-cmd', "$'\\156pm' ci"),
 ('subshell-cmd', '( npm ci )'),
 ('comment-trick', 'echo x #\n          npm ci'),
 ('cr-in-line', 'echo x\r npm ci'),
 ('unicode-space', 'echo\u00a0x; npm\u00a0ci'),
]
review_named_steps = [
 ('yaml-anchor-run', '      - name: "Note"\n        run: &a |\n          npm ci\n\n'),
 ('yaml-flow-run', '      - {name: "Note", run: "npm ci"}\n\n'),
 ('yaml-quoted-key', '      - name: "Note"\n        "run": npm ci\n\n'),
 ('yaml-key-spacing', '      - name: "Note"\n        run : npm ci\n\n'),
 ('yaml-tab', '      - name: "Note"\n        run: |\n          echo hi\n          \tnpm ci\n\n'),
 ('yaml-comment-run', '      - name: "Note"\n        run: | # x\n          npm ci\n\n'),
 ('yaml-indent9', '      - name: "Note"\n        run: |\n           npm ci\n\n'),
 ('yaml-shell-quoted', '      - name: "Note"\n        "shell": python {0}\n        run: |\n          echo hi\n\n'),
 ('yaml-env-flow', '      - name: "Note"\n        env: {BASH_ENV: own/x.sh}\n        run: |\n          echo hi\n\n'),
 ('yaml-continue', '      - name: "Note"\n        continue-on-error: true\n        run: |\n          echo hi\n\n'),
 ('yaml-if', '      - name: "Note"\n        if: always()\n        run: |\n          echo hi\n\n'),
 ('yaml-merge-key', '      - <<: {name: "Note", run: "npm ci"}\n\n'),
 ('yaml-run-dq', '      - name: "Note"\n        run: "npm ci"\n\n'),
 ('yaml-run-plain-multiline', '      - name: "Note"\n        run: echo hi\n          npm ci\n\n'),
 ('yaml-run-sq-multiline', "      - name: \"Note\"\n        run: 'echo hi\n          ; npm ci'\n\n"),
]
review_lines += [form for _, form in review_named_lines]
review_lines += ['echo "CHECKER=$GITHUB_WORKSPACE" >> "$GITHUB_ENV"', 'echo "CHECKER=." >> "$GITHUB_ENV"',
                 'echo "TAG_OBJECT=0000" >> "$GITHUB_ENV"', 'echo "${x:-$(npm ci)}"', ': "${x:=$(too' 'ls/evil.sh)}"',
                 'grep x <(too' 'ls/evil.sh)', 'echo x >(too' 'ls/evil.sh)',
                 'echo "resolved ${tag_object%$(sh too' 'ls/release-notes.sh)}"']
checkers_lines = ['cp "$GITHUB_WORKSPACE/too' 'ls/evil.sh" "$checker/.github/release/check-sums.sh"',
                  'cp "$GITHUB_WORKSPACE/too' 'ls/evil.sh" "$CHECKER/.github/release/verify-tag.sh"']
review_steps = [step for _, step in review_named_steps] + [
    '      - name: "The checkers, again"\n        run: |\n          cp "$GITHUB_WORKSPACE/too' 'ls/evil.sh" "$CHECKER/.github/release/verify-tag.sh"\n\n',
    '      - name: "Note"\n        "run": |\n          npm ci || true\n\n',
    '      - name: "Note"\n        "shell": python {0}\n        run: |\n          echo hi\n\n',
    '      - name: "Note"\n        run : |\n          npm ci || true\n\n',
    '      - name: "Note"\n        if: ${{ always() }}\n        run: |\n          echo hi\n\n',
    '      - name: "Note"\n        continue-on-error: true\n        run: |\n          echo hi\n\n']
heads = ["    container: evil/image@sha256:0000000000000000000000000000000000000000000000000000000000000000\n",
         "    services:\n      x:\n        image: evil/image\n"]
after_gates = [
    '      - name: "Publish to npm (trusted publishing; the reviewed file itself)"\n        run: |\n          set -- _release/dist/*.tgz\n'
    '          [ "$#" = 1 ] || { echo "expected one package file, found $#" >&2; exit 1; }\n'
    '          npm publish "$1" --access public --provenance\n\n',
    '      - name: "Note"\n        working-directory: ${{ runner.temp }}\n        run: |\n'
    '          npm publish "$GITHUB_WORKSPACE/_release/dist/x.tgz" --access public --provenance\n\n',
    '      - name: "Note"\n        run: |\n          echo "$GITHUB_WORKSPACE/own" >> "$GITHUB_PATH"\n\n',
    '      - name: "Note"\n        env:\n          HEX_API_KEY: ${{ secrets.HEX_API_KEY }}\n        run: |\n          sha256sum _release/dist/*\n\n',
    '      - uses: pypa/gh-action-pypi-publish@7245906fb61fa33a13554f9d5fb856fe61758086 # v1.14.3\n        with:\n'
    '          packages-dir: _release/pypi/\n          repository-url: https://upload.example.invalid/legacy/\n\n',
    '      - uses: example/upload@v1\n\n',
    '      - name: "Note"\n        run: |\n          cp own/x "$RUNNER_TEMP/../x"\n\n',
    '      - name: "Note"\n        run: |\n          curl -o x https://example.invalid/x\n\n',
    '      - name: "Note"\n        env:\n          PATH: own\n        run: |\n          echo hi\n\n',
    '      - name: "Note"\n        run: |\n          python3 "$CHECKER/.github/release/wrap_release_signature.py" --help\n\n',
    '      - name: "Note"\n        run: |\n          git -c core.sshCommand="sh own/x.sh" ls-remote origin\n\n']
n = 4000
def plant(body, form):
    global n
    open("%s/%d.yml" % (out, n), "w").write(body)
    open("%s/%d.form" % (out, n), "w").write(form.replace("\t", "<TAB>").replace("\r", "<CR>").replace("\u00a0", "<NBSP>")
                                               .replace("\n          ", " <NEWLINE> ").replace("\n", " | ").strip(" |"))
    n += 1
for form in review_lines:
    plant(text[:at] + "          " + form + "\n" + text[at:], form)
for form in checkers_lines:
    plant(text[:at_checkers] + "          " + form + "\n" + text[at_checkers:], "in the step that pins the checkers: " + form)
for step in review_steps:
    plant(text[:gate] + step + text[gate:], "a step before Gate 1: " + step.strip())
for head in heads:
    plant(text[:job_head] + head + text[job_head:], "the publish job's " + head.strip())
for step in after_gates:
    plant(text[:release] + step + text[release:], "a step after the gates: " + step.strip())
# every rule of check_workflow.py that the forms above do not reach: each form is refused, and its .term file holds
# what the refusal must name (the rule, not only a difference); the mutants of the check showed which rules these are
def note(run, keys=""):
    return '      - name: "Note"\n' + keys + "        run: |\n" + "".join("          " + l + "\n" for l in run.split("\n")) + "\n"
def kill(body, form, term):
    global n
    open("%s/%d.term" % (out, n), "w").write(term)
    plant(body, form)
def step_form(step, term):
    kill(text[:release] + step + text[release:], "a step after the gates: " + step.strip(), term)
for line, term in [
        ('echo ${TAG', "an unclosed ${"),
        ('echo $-', "an expansion this check does not admit: $-"),
        ('a=(x\\)', "a backslash at the end of the run block"),
        ('echo "x', "an unclosed quote"),
        ('a=("x\\)', "an unclosed quote"),
        ('echo "`npm ci`"', "a backquote command substitution"),
        ('echo x |& cut -c1-', "a |& pipe"),
        ('a=(x', "an unclosed array assignment"),
        ('a=(x | y)', "an array assignment that holds more than plain words"),
        ('echo $(echo x >)', "a redirection with no target"),
        ('a=(x >)', "a redirection with no target"),
        ('echo hi > && echo x', "a redirection with no target"),
        ('echo x >| "$RUNNER_TEMP/x"', "a >| redirection"),
        ('echo x >&own', "a redirection this check does not read"),
        ('echo $(echo x', "an unclosed command substitution"),
        ('echo $(( 1 ))', "arithmetic"),
        ('echo x > 1', "writes 1"),
        ('echo x > own/x', "writes own/x"),
        ('> own/x', "writes own/x"),
        ('PATH=own', "assigns PATH=own"),
        ('GIT_DIR=own git rev-parse --verify x', "an assignment before a command: GIT_DIR=own"),
        ('exit x', "exit x"),
        ('[ -e own ]', "[ -e own ]"),
        ('[ a = b', "[ a = b"),
        ('[ a b c ]', "[ a b c ]"),
        ('[ -n x y ]', "[ -n x y ]"),
        ('[ x = ]', "[ x = ]"),
        ('cp -r own/x "$assets/"', "cp with an option"),
        ('mkdir', "mkdir with an option"),
        ('git rev-parse --verify x y', "git rev-parse --verify x y"),
        ('python3 "$CHECKER/a.py" "$CHECKER/b.py"', 'python3 "$CHECKER/a.py"'),
        ('python3 -I own/x.py', "python3 -I own/x.py"),
        ('python3 -I', "'Note': python3 -I"),
        ('node own/x.js', "node own/x.js"),
        ('node', "'Note': node"),
        ('gh release upload x y', "gh release upload x y"),
        ('gh release create x -R other/x', "gh release create x -R other/x"),
        ('eval "npm ci"', "which this check does not admit as a command"),
        ('echo "$(curl -o x https://example.invalid/x)"', "the command curl")]:
    step_form(note(line), term)
npm_ok = ('npm_config_userconfig="$RUNNER_TEMP/npm-userconfig" npm_config_globalconfig="$RUNNER_TEMP/npm-globalconfig" '
          'npm publish x.tgz --registry=https://registry.npmjs.org/')
in_temp = "        working-directory: ${{ runner.temp }}\n"
for line in [npm_ok.replace('npm_config_userconfig="$RUNNER_TEMP/npm-userconfig" ', ""),
             npm_ok.replace(" --registry=https://registry.npmjs.org/", ""),
             npm_ok + " --userconfig=own/x",
             npm_ok + " --registry https://example.invalid/",
             npm_ok.replace("npm publish", "npm install")]:
    step_form(note(line, in_temp), "npm runs only as")
for keys, run, term in [
        ("        env: x\n", "echo hi", "an environment that is not a mapping"),
        ("        env:\n          FOO: ${{ github.sha }}\n", "echo hi", "sets FOO="),
        ("        env:\n          TAG: own\n", "echo hi", "sets TAG=own"),
        ("        working-directory: own\n", "echo hi", "runs in own"),
        ("", "echo ${{ github.event.head_commit.message }}", "an expression ${{ in its run block"),
        ("        shell: sh\n", "echo hi", "has the keys"),
        ("        env:\n          HEX_API_KEY: ${{ secrets.HEX_API_KEY }}\n", "version=1", "runs an assignment")]:
    step_form(note(run, keys), term)
attest = "      - uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6\n"
for rest in ["        if: always()\n        with:\n          subject-path: x\n\n", "        with: x\n\n",
             "        with:\n          subject-path: ${{ github.sha }}\n\n"]:
    step_form(attest + rest, "with keys or inputs other than")
# the reader of the workflow file
for step, term in [
        ('      - name: "No\\"te"\n        run: |\n          echo hi\n\n', "a double-quoted scalar this reader does not read"),
        ('      - name: [Note]\n        run: |\n          echo hi\n\n', "a flow sequence this reader does not read"),
        ('      - name: -\n        run: |\n          echo hi\n\n', "a value this reader does not read"),
        ('      - name: a: b\n        run: |\n          echo hi\n\n', "a plain scalar this reader does not read"),
        ('      - name: "Note"\n        run: |\n\n          echo hi\n\n', "a literal block that starts with an empty line"),
        ('      - name: "Note"\n        run: |\n        echo hi\n\n', "a literal block with no line indented under its key"),
        ('      - name: "Note"\n        env:\n        run: |\n          echo hi\n\n', "a key with no value"),
        ('      - name: "Note"\n        run: |\n          curl -o x https://example.invalid/x\n        run: |\n          echo hi\n\n',
         "the key run twice"),
        ('      - name:  "Note"\n        run: |\n          echo hi\n\n', "two spaces after the key"),
        ('      -  name: "Note"\n        run: |\n          echo hi\n\n', "a sequence item this reader does not read"),
        ('      x: y\n', "a line this reader does not read in a sequence")]:
    step_form(step, term)
for body, form, term in [
        (text.rstrip("\n"), "the workflow without its last newline", "does not end with a newline"),
        (text.replace("\njobs:\n", "\njobs: \n", 1), "a line that ends with a space", "a line that ends with a space"),
        (text + "x: |\n", "a literal block at the end of the file", "a literal block that starts with an empty line, or is empty"),
        (text + "x:\n", "a key with no value at the end of the file", "the key x with no value"),
        (text + note("curl -o x https://example.invalid/x").rstrip("\n") + "\n",
         "a step after the gates, the last of the file: curl", "the command curl"),
        ("".join("  " + l if l.strip() else l for l in text.splitlines(True)), "the workflow indented",
         "the workflow is not a mapping at the left margin"),
        ("# a comment\n", "a workflow of one comment", "the workflow is not a mapping at the left margin"),
        (text + "- x\n", "a sequence after the workflow", "text after the workflow"),
        (text.replace("\npermissions: {}\n", "\npermissions: {}\ndefaults:\n  run:\n    shell: sh\n", 1),
         "the workflow's defaults key", "the workflow's keys"),
        (text.replace("\npermissions: {}\n", "\n", 1), "the workflow without permissions", "the workflow's keys"),
        (text.replace('    tags: ["v*"]\n', '    tags: ["v*"]\n  workflow_dispatch: {}\n', 1), "a workflow also started by hand",
         "started by something other than a pushed tag"),
        (text.replace("\npermissions: {}\n", "\npermissions:\n  contents: write\n", 1), "a permission at the top",
         "a permission at the top of the workflow"),
        (text.replace("\n  publish:\n", "\n  other:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: |\n          echo hi\n\n  publish:\n", 1),
         "a third job", "the jobs"),
        (text.replace("\n  build:\n    runs-on: ubuntu-24.04\n", "\n  build:\n    runs-on: ubuntu-latest\n", 1),
         "the build job on another runner", "the build job: keys"),
        (text.replace("\n  build:\n    runs-on: ubuntu-24.04\n", "\n  build:\n    environment: release\n    runs-on: ubuntu-24.04\n", 1),
         "the build job with an environment", "the build job: keys"),
        (text.replace("\n  build:\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n",
                      "\n  build:\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: write\n", 1),
         "the build job with contents write", "the build job: keys"),
        (text.replace(
            "\n    steps:\n", "\n    steps:\n      - name: x\n        env:\n          X: ${{ secrets.HEX_API_KEY }}\n        run: |\n          echo hi\n\n", 1),
         "the build job names a secret", "the build job names a secret"),
        (text.replace("\n    timeout-minutes: 30\n    steps:\n", "\n    timeout-minutes: x\n    steps:\n", 1),
         "the publish job's timeout not a number", "the publish job: its keys"),
        (text.replace("\n    environment:\n      name: release\n", "\n    environment: release\n    x:\n      name: release\n", 1),
         "the publish job's environment not a mapping", "the publish job: its keys"),
        (text.replace("\n    environment:\n      name: release\n", "\n    environment:\n      x: y\n      name: release\n", 1),
         "the publish job's environment with another key", "the publish job: its keys"),
        (text.replace("\n    environment:\n      name: release\n", "\n    environment:\n      name: other\n", 1),
         "the publish job's environment named other", "the publish job: its keys"),
        (text.replace("\n    environment:\n      name: release\n      url: https://", "\n    environment:\n      name: release\n      url: http://", 1),
         "the publish job's environment url not https", "the publish job: its keys")]:
    assert body != text
    kill(body, form, term)
pub_steps = text.index("\n    steps:\n", text.index("\n  publish:\n")) + len("\n    steps:\n")
for body, form, term in [
        (text[:pub_steps - len("\n    steps:\n")] + "\n    steps: x\n",
         "the publish job's steps a scalar", "steps are not a list of mappings"),
        (text[:pub_steps] + "      - x\n", "the publish job's steps not all mappings", "steps are not a list of mappings")]:
    kill(body, form, term)
pin = text.index('      - name: "The checkers:', text.index("\n  publish:\n"))
pin_run = text.index("        run: |\n", pin)
kill(text[:pin_run] + "        continue-on-error: true\n" + text[pin_run:], "the checkers' step with another key",
     "has the keys")
kill(text.replace("          BUILD_TAG_OBJECT: ${{ needs.build.outputs.tag_object }}\n",
                  "          BUILD_TAG_OBJECT: ${{ github.sha }}\n", 1),
     "the step that resolves the tag with another environment value", "has another environment or working directory")
# the reason names the first token that differs, and the token written there
kill(text[:at] + "          echo own\n" + text[at:], "a line before Gate 1 the check does not hold: echo own",
     "first difference at token 10: ('w', 'echo'), written ('w', 'if')")
# the control of these rules: a step after the gates with each form the rules admit at their edge
edges = note('echo 1$ x\necho "1$"\necho x |cut -c1-\n[ -f x ] 2>"$RUNNER_TEMP/err"').replace('"Note"', "-edge ~ forms")
open("%s/allowed-edges.yml" % out, "w").write(text[:release] + edges + text[release:])
import re
# the second pass of the mutants: a plain scalar that ends with a colon, a step with only a name, the token list of a
# step before Gate 1 cut short (the reason says "(end)"), a subshell's newline turned into a space
step_form('      - name: a:\n        run: |\n          echo hi\n\n', "a plain scalar this reader does not read")
step_form('      - name: "Note"\n\n', "has the keys")
pin2 = text.index('      - name: "The checkers:', text.index("\n  publish:\n"))
closing = text.index('--check "$RUNNER_TEMP/CHECKERS.files")\n', pin2) + len('--check "$RUNNER_TEMP/CHECKERS.files")')
after = closing + 1
while text[after:].startswith("          #"):
    after = text.index("\n", after) + 1
kill(text[:closing] + " " + text[after:].lstrip(" "), "the subshell of the checkers' step and the next command on one line",
     "runs other than written")
resolve2 = text.index('      - name: "Resolve the tag once:', pin2)
end2 = text.index("\n      - ", resolve2 + 1)
body2 = text[resolve2:end2].rstrip("\n")
last = body2.rindex("\n")
kill(text[:resolve2] + body2[:last] + "\n" + text[resolve2 + len(body2):], "the step that resolves the tag without its last line",
     "(end)")
# a pinned copy runs only in the forms the steps write (the program and every argument), an assignment only with the
# values they write, and the Gate 1 step is judged like the steps after it
DECLARED = "a pinned copy run other than as the steps declare it"
ASSIGNED = "a name or value other than the steps write"
secret_env = "        env:\n          HEX_API_KEY: ${{ secrets.HEX_API_KEY }}\n"
for run, term in [
        ('"$CHECKER/.github/release/hex-publish.sh" doc' 's/planted.tar', DECLARED),
        ('"$CHECKER/.github/release/hex-publish.sh" ../x', DECLARED),
        ('"$CHECKER/.github/release/hex-publish.sh"', DECLARED),
        ('"$CHECKER/.github/release/hex-publish.sh" _release/dist/requisition_receipt_verifier-*.tar doc' 's/planted.tar', DECLARED),
        ('python3 -I "$CHECKER/x.py" -c y', DECLARED),
        ('"$CHECKER/x" >"$RUNNER_TEMP/p"', DECLARED),
        ('"$CHECKER/../x"', DECLARED),
        ('"$CHECKER/a/../../x"', DECLARED),
        ('"$CHECKER/.github/release/check-sums.sh" RELEASE-SHA256SUMS /etc', DECLARED),
        ('"$CHECKER/.github/release/check-sums.sh" RELEASE-SHA256SUMS _release/dist extra', DECLARED),
        ('"$CHECKER/.github/release/verify-tag.sh" --tag-object x', DECLARED),
        ('python3 -I "$CHECKER/.github/release/wrap_release_signature.py" tag-statement --tag "$TAG" --out /etc/x', DECLARED),
        ('python3 "$CHECKER/.github/release/wrap_release_signature.py" tag-statement --tag "$TAG"', DECLARED),
        ('node "$CHECKER/.gith' 'ub/release/verify-release-s' 'ums.mjs" --keys /etc/keys', DECLARED),
        ('assets=/etc', ASSIGNED),
        ('assets="$HOM' 'E"', ASSIGNED),
        ('assets="$RUNNER_TEMP/../x"', ASSIGNED),
        ('tree=own', ASSIGNED),
        ('transition=(--transition /etc/x)', ASSIGNED),
        ('version=1', ASSIGNED),
        ('remote=own', ASSIGNED),
        ('checker_sha256=own', ASSIGNED),
        ('other=1', ASSIGNED)]:
    step_form(note(run), term)
step_form(note('"$CHECKER/.github/release/hex-publish.sh" doc' 's/planted.tar', secret_env), DECLARED)
# a file of the runner that later steps read, written by a program (cp), for each name the rule lists
for runner_file in ("GITHUB_ENV", "GITHUB_PATH", "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "GITHUB_STATE", "BASH_ENV"):
    step_form(note('cp own/x "$%s"' % runner_file), "names a file of the runner")
# the Gate 1 step is judged by the rules of the steps after it
gate1 = text.index('      - name: "Gate 1:')
gate1_run = text.index("        run: |\n", gate1) + len("        run: |\n")
for planted in ("sh tool" "s/planted.sh", "curl -o x https://example.invalid/x", 'echo own >> "$GITHUB_PATH"'):
    kill(text[:gate1_run] + "          " + planted + "\n" + text[gate1_run:], "a line planted in the Gate 1 step: " + planted,
         "in the step 'Gate 1")
# the judge job: the workflow is judged on a runner that holds no write permission and no secret, and the publish job needs it
jud = text.index("\n  judge:\n")
pubj = text.index("\n  publish:\n")
judge_job = text[jud:pubj]
judge_check = '          python3 -I "$checker/.github/release/check_workflow.py" .github/workflows/release.yml\n'
assert judge_job.count(judge_check) == 1 and judge_job.count("contents: read") == 1
for body, form, term in [
        (text[:jud] + text[pubj:], "the workflow without the judge job", "the jobs"),
        (text.replace('    needs: ["build", "judge"]\n', "    needs: build\n", 1), "the publish job that does not need the judge job",
         "the publish job: its keys"),
        (text.replace('    needs: ["build", "judge"]\n', '    needs: ["judge", "build"]\n', 1), "the publish job's needs in another order",
         "the publish job: its keys"),
        (text[:jud] + judge_job.replace("contents: read", "contents: write") + text[pubj:], "the judge job with contents write", "the judge job"),
        (text[:jud] + judge_job.replace("contents: read\n", "contents: read\n      id-token: write\n") + text[pubj:],
         "the judge job with id-token write", "the judge job"),
        (text[:jud] + judge_job.replace("    timeout-minutes: 10\n", "    timeout-minutes: 10\n    environment: release\n") + text[pubj:],
         "the judge job with the release environment", "the judge job"),
        (text[:jud] + judge_job.replace("    needs: build\n", "") + text[pubj:], "the judge job that does not need build", "the judge job"),
        (text[:jud] + judge_job.rstrip("\n") + '\n      - name: "Note"\n        run: |\n          echo hi\n\n' + text[pubj:],
         "a step added after the judge", "the judge job"),
        (text[:jud] + judge_job.replace(judge_check, "          echo own\n" + judge_check) + text[pubj:], "a line before the judge in the judge job",
         "the judge job"),
        (text[:jud] + judge_job.replace(judge_check, "") + text[pubj:], "the judge job without its check of the workflow", "the judge job"),
        (text[:jud] + judge_job.replace("    needs: build\n", '    needs: ["build", "publish"]\n') + text[pubj:],
         "the judge job that needs the publish job as well", "the judge job"),
        (text[:jud] + judge_job.replace("    runs-on: ubuntu-24.04\n", "    runs-on: ubuntu-latest\n") + text[pubj:],
         "the judge job on another runner", "the judge job"),
        (text[:jud] + judge_job.replace("    timeout-minutes: 10\n", "    timeout-minutes: x\n") + text[pubj:],
         "the judge job with a timeout that is not a number", "the judge job"),
        (text[:jud] + judge_job.replace('      - name: "The checkers:', '      - name: "Another step:', 1) + text[pubj:],
         "the judge job's second step with another name", "the judge job"),
        (text[:jud] + judge_job.replace("      - uses: actions/checkout@", "      - uses: actions/other@", 1) + text[pubj:],
         "the judge job's first step another action", "the judge job")]:
    assert body != text
    kill(body, form, term)
# controls at the edge of the keys: an action step with all four keys it may have, a run step with all four, a
# backslash inside double quotes, and a workflow without its optional name and concurrency
edge_steps = ('      - name: "edge download"\n        id: dl\n        uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333\n'
              '        with:\n          name: x\n\n'
              + note('echo "1\\$ 2\\\\"', "        env:\n          TAG: ${{ github.ref_name }}\n        working-directory: ${{ runner.temp }}\n"))
open("%s/allowed-edges.yml" % out, "w").write(text[:release] + edges + edge_steps + text[release:])
bare = re.sub(r"\nconcurrency:\n(?:  .*\n)+", "\n", text.replace("\nname: release\n", "\n", 1), count=1)
assert bare.count("\nconcurrency:") == 0 and "\nname: release\n" not in bare
open("%s/allowed-bare.yml" % out, "w").write(bare)
PY
planted_refused() { # planted_refused FILE [TERM]: check_workflow.py refuses FILE (exit 1) and says why (TERM, when given)
  judge_workflow "$1" > "$work/planted.out" 2>&1
  [ $? = 1 ] && grep -q '^refused: ' "$work/planted.out" && { [ -z "${2:-}" ] || grep -q -F -- "$2" "$work/planted.out"; } \
    || { cat "$work/planted.out"; return 1; }
}
for p in "$planted"/[0-9]*.yml; do
  t=""; [ ! -f "${p%.yml}.term" ] || t=$(cat "${p%.yml}.term")
  expect pass "workflow: a line planted in the publish job, refused by the allow-list: $(cat "${p%.yml}.form")" planted_refused "$p" "$t"
done
expect pass "workflow: the same steps with a comment, a blank line and other spacing are not refused" judge_workflow "$planted/allowed.yml"
expect pass "workflow: a step after the gates with the forms the rules admit at their edge is not refused" judge_workflow "$planted/allowed-edges.yml"
expect pass "workflow: the workflow without its optional name and concurrency is not refused" judge_workflow "$planted/allowed-bare.yml"
# why each class is refused: the check names the form it does not admit (its grammar), not only a difference
reason_case() { # reason_case TERM FORM_FILE_NUMBER...: each planted file is refused, and the refusal names TERM
  local term=$1 n; shift
  for n in "$@"; do
    expect pass "workflow: refused as $term: $(cat "$planted/$n.form")" planted_refused "$planted/$n.yml" "$term"
  done
}
reason_case 'a parameter expansion this check does not admit' 08 115 116 4000 4001 4002 4003 4004 4005 4006 4007 4008 4009 4013 4070 4071 4080 4081 4084
reason_case 'a backquote command substitution' 06 52
reason_case 'arithmetic' 4010 4011 4012 55 74
reason_case 'a process substitution' 4016 4017 4082 4083
reason_case 'a here-document or here-string' 4018 4037 56 73
reason_case 'ANSI-C or locale quoting' 4040 4043 4072
reason_case 'a ( inside a word' 4024 49
reason_case 'a redirection with no target' 4047
reason_case 'a case terminator' 4060
reason_case 'a background job' 4065
reason_case 'an unclosed quote' 69
reason_case 'cannot be read as ASCII text' 4076
reason_case 'a character this reader does not read' 03 4075 4091
reason_case 'not a key this reader reads' 209 4019 4089 4090 4094 4103 4104 4105
reason_case 'a value this reader does not read' 4087 4088 4095
reason_case 'a plain scalar this reader does not read' 4098
reason_case 'a block scalar this reader does not read' 205 206 207 208 4092
reason_case 'a plain scalar on two lines' 4100
reason_case 'a single-quoted scalar that does not end on its line' 4101
reason_case 'the publish job: its keys' 250 251 4108 4109
reason_case "the publish job's first step is not the pinned checkout" 79
reason_case 'npm runs only as' 4110 4111
reason_case 'names a file of the runner' 4112
reason_case 'holds a secret' 4113
reason_case 'with keys or inputs other than' 4114
reason_case '(only actions/attest@' 4115
reason_case 'cp into' 4116
reason_case 'the command curl' 4117
reason_case 'sets PATH=own' 4118
reason_case 'git -c' 4120
reason_case "in the step 'Note': python3" 4119
reason_case "runs other than written" 4014 4015 4020 4026 4029 4036 4041 4049 4061 4077 4078 4079 4085 4086
reason_case "before Gate 1, the steps" 4093 4096 4097 4099 4102 4106 4107

# the manifest: each file it lists has the SHA-256 it names (the files of the tree; for node_modules, the dependencies
# installed here, from package-lock.json), it lists every file the publish job runs from $CHECKER, and its node_modules
# lines are every file of the packages the checker loads (the closure of @noble/post-quantum in package-lock.json)
manifest_current() {
  python3 -I - "$root" <<'PY'
import hashlib, json, pathlib, re, sys
root = pathlib.Path(sys.argv[1])
lines = (root / ".github/release/CHECKERS.sha256").read_text().splitlines()
listed = {}
for line in lines:
    m = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._@+/-]+)", line)
    if not m or re.search(r"(^|/)\.\.?(/|$)", m.group(2)) or m.group(2) in listed:
        sys.exit(f"not a manifest line: {line!r}")
    listed[m.group(2)] = m.group(1)
if list(listed) != sorted(listed):
    sys.exit("the manifest's paths are not sorted")
workflow = (root / ".github/workflows/release.yml").read_text()
used = set(re.findall(r"\$(?:CHECKER|checker)/([\w.@/-]+)", workflow))
missing = sorted(p for p in used if p not in listed)
modules = [p for p in listed if p.startswith("node_modules/")]
if (root / "package-lock.json").exists():
    packages = json.loads((root / "package-lock.json").read_text())["packages"]
    todo, closure = ["node_modules/@noble/post-quantum"], set()
    while todo:
        p = todo.pop()
        if p not in closure:
            closure.add(p)
            todo += ["node_modules/" + d for d in packages[p].get("dependencies", {})]
    want = sorted(str(f.relative_to(root)) for d in closure for f in (root / d).rglob("*") if f.is_file())
    if sorted(modules) != want:
        sys.exit(f"the manifest's node_modules lines are not the files of {sorted(closure)}")
    # the publish job installs them from the checker's own lock (the package-lock.json the manifest lists under
    # .github/release): its entries are the project lock's entries for the same packages, and it holds no other
    locks = [p for p in listed if p.startswith(".github/release/") and p.endswith("/package-lock.json")]
    if len(locks) != 1:
        sys.exit(f"the manifest lists {len(locks)} package-lock.json files of the checker, not one")
    theirs = json.loads((root / locks[0]).read_text())["packages"]
    if {k: v for k, v in theirs.items() if k} != {p: packages[p] for p in closure}:
        sys.exit(f"the checker's lock {locks[0]} does not hold the project lock's entries for {sorted(closure)}")
elif modules:
    sys.exit("node_modules lines in a repository without package-lock.json")
wrong = [p for p, h in listed.items() if hashlib.sha256((root / p).read_bytes()).hexdigest() != h]
if missing or wrong:
    print("not listed:", missing, "listed with another SHA-256:", wrong)
    for p in sorted(set(listed) | used):
        print(hashlib.sha256((root / p).read_bytes()).hexdigest() + "  " + p)
    sys.exit(1)
PY
}
expect pass "manifest: CHECKERS.sha256 lists every file the publish job runs, each with its SHA-256 in this tree" manifest_current

# ---- the publish job's gates as the workflow writes them, on a release-shaped copy of this tree -------------------
# Each step's run block (and its env) is taken from release.yml, its ${{ }} expressions replaced (the variables of the
# release environment by test values: a new ML-DSA-87 key, the OpenPGP release test key, the SHA-256 of this tree's
# CHECKERS.sha256), and run as GitHub runs it (bash -e -o pipefail), in a clone of a test origin, with the environment
# the earlier steps wrote to GITHUB_ENV. The steps that need the network (installing Node.js or npm, the attestation,
# publishing) are not run; npm ci is a stand-in that copies this checkout's node_modules. The tree: this repository's
# files as they are now, with a key file that lists the test key alone, digest lists of two stand-in files signed by
# it, RELEASE-SIGNERS naming the OpenPGP release test key, a signed tag v<version> and its statement signed by the test
# key as the git note. Needs an OpenSSL of 3.5 or later with ML-DSA-87 (RELEASE_TEST_OPENSSL, or openssl on PATH).
# the Hex package's project file (the kit's elixir/ folder; the file name is split so the text names no Elixir file
# of another tree)
mixfile="$root/elixir/mix.e""xs"
wf_script() { # wf_script JOB STEP_PREFIX SUBST_FILE: the step's env (as exports) and run block, ${{ }} replaced
  python3 -I - "$root/.github/workflows/release.yml" "$1" "$2" "$3" <<'PY'
import json, re, shlex, sys
path, job, prefix, subst = sys.argv[1:]
subst = json.load(open(subst))
text = open(path).read()
jobs = dict(re.findall(r"^  ([a-z]+):\n(.*?)(?=^  [a-z]+:\n|\Z)", text.split("\njobs:\n", 1)[1], flags=re.M | re.S))
found = []
for step in re.split(r"^      - ", jobs[job], flags=re.M)[1:]:
    m = re.match(r'name: "?(.*?)"?$', step.split("\n", 1)[0])
    if m and m.group(1).startswith(prefix):
        found.append(step)
if len(found) != 1:
    sys.exit(f"{len(found)} steps of the job {job} are named '{prefix}...'")
step = found[0]
def expr(value):
    def one(m):
        if m.group(1) not in subst:
            sys.exit(f"no test value for ${{{{ {m.group(1)} }}}}")
        return subst[m.group(1)]
    return re.sub(r"\$\{\{\s*([^}]*?)\s*\}\}", one, value)
env = re.search(r"^        env:\n((?:^ {10}\S.*\n)*)", step, flags=re.M)
for line in (env.group(1).splitlines() if env else []):
    k, v = line.strip().split(": ", 1)
    print(f"export {k}={shlex.quote(expr(v))}")
run = re.search(r"^        run: \|\n((?:^ {10}.*\n|^\n)*)", step, flags=re.M)
if not run:
    sys.exit(f"the step '{prefix}...' has no run block")
print(expr("".join(line[10:] + "\n" for line in run.group(1).splitlines())))
PY
}
wf_step() { # wf_step JOB STEP_PREFIX: the step, in the checkout "$gw/co", as described above
  local s
  s=$(mktemp "$gw/step.XXXXXX") || return 99
  wf_script "$1" "$2" "$gw/subst.json" > "$s" || return 99
  (
    cd "$gw/co" || exit 2
    while IFS='=' read -r k val; do [ -n "$k" ] && export "$k=$val"; done < "$gw/github_env"
    export RUNNER_TEMP="$gw/runner" GITHUB_ENV="$gw/github_env" GITHUB_OUTPUT="$gw/github_output" \
      GITHUB_STEP_SUMMARY="$gw/summary" PATH="$gw/stubs:$PATH" \
      ACTIONS_ID_TOKEN_REQUEST_TOKEN=test-request-token ACTIONS_ID_TOKEN_REQUEST_URL=https://example.invalid/token
    bash --noprofile --norc -e -o pipefail "$s"
  )
}
gates_stop_at() { # gates_stop_at STEP_PREFIX|"" [TEXT]: the publish job's steps run in order; pass when every step
  # passes ("") or when the first step that fails is the one named and its output holds TEXT (the reason it stopped)
  local step rc want=$1 text=${2:-}
  rm -rf "$gw/runner" && mkdir "$gw/runner" && : > "$gw/github_env" && : > "$gw/github_output" || return 2
  for step in "${gate_steps[@]}"; do
    if [ "$step" = "!move" ]; then gw_move; continue; fi
    wf_step publish "$step" > "$gw/step.out" 2>&1
    rc=$?
    cat "$gw/step.out"
    # a step the workflow does not have never counts as the step that stopped the run
    [ "$rc" = 99 ] && { echo "the workflow's publish job has no step named '$step...'"; return 1; }
    if [ "$rc" != 0 ]; then
      echo "stopped at: $step"
      [ "$step" = "$want" ] && grep -q -F -- "$text" "$gw/step.out"
      return
    fi
  done
  echo "every step passed"
  [ -z "$want" ]
}
ossl_ok() { "$1" list -signature-algorithms 2>/dev/null | grep -q -i 'ml-dsa-87'; }
test_ossl=${RELEASE_TEST_OPENSSL:-$(command -v openssl || true)}
if [ -n "$test_ossl" ] && ossl_ok "$test_ossl"; then
  gw="$work/gates"
  mkdir -p "$gw/stubs" "$gw/dist"
  wrap="$root/.github/release/wrap_release_signature.py"
  if [ -f "$mixfile" ]; then gversion=$(sed -n 's/^  @version "\(.*\)"$/\1/p' "$mixfile")
  elif [ -f "$root/pyproject.toml" ]; then gversion=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$root/pyproject.toml")
  else gversion=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["version"])' "$root/package.json"); fi
  gtag="v$gversion"
  # npm, as a stand-in for the publish job's `npm ci` (no registry here). It refuses to run unless the job runs it so
  # that no file of the tag decides what npm fetches or runs: in a folder outside the checkout that holds only the
  # checker's package.json and package-lock.json, equal to the pinned copies under $CHECKER; with empty user and global
  # configuration files; with no git, remote, file or directory dependency allowed and no install script; and without
  # the job's OIDC request token. When an npm is installed here, it is asked which git program it would run in that
  # folder: git, whatever a .npmrc of the tag says. It then installs this checkout's @noble packages; when
  # "$gw/npm-change" names one of their files, that file is changed (a registry or cache that served other bytes).
  # When "$gw/npm-real" exists and an npm is installed here, that npm runs first, where and as the job ran it (the same
  # folder, arguments and environment; the registry an unreachable address, a cache of its own): a program the folder's
  # configuration names then really runs. What it leaves in the folder is removed, and the checks below decide as before.
  {
    printf '#!/usr/bin/env bash\nco=%q real=%q root=%q change=%q realrun=%q\n' "$gw/co" "$(command -v npm || true)" "$root" \
      "$gw/npm-change" "$gw/npm-real"
    cat <<'NPM'
fail() { echo "stand-in npm: $*" >&2; exit 3; }
if [ -f "$realrun" ] && [ -n "$real" ]; then
  npm_config_cache="$realrun.cache" npm_config_registry=http://127.0.0.1:9/ npm_config_fetch_retries=0 \
    "$real" "$@" >> "$realrun.log" 2>&1 || true
  rm -rf node_modules
fi
[ "${1:-}" = ci ] || fail "only npm ci is expected here, not npm $*"
case "$PWD/" in "$co"/*) fail "run in the checkout ($PWD)" ;; esac
[ "$(ls -A | LC_ALL=C sort | tr '\n' ' ')" = "package-lock.json package.json " ] ||
  fail "run in a folder that holds: $(ls -A | tr '\n' ' ')"
for f in package.json package-lock.json; do
  pinned=$(sed -n "s|^[0-9a-f]\{64\}  \(\.github/release/[^ ]*/$f\)\$|\1|p" "$RUNNER_TEMP/CHECKERS.sha256")
  [ -n "$pinned" ] && cmp -s "$f" "$CHECKER/$pinned" || fail "its $f is not the copy the manifest pins"
done
[ -z "${ACTIONS_ID_TOKEN_REQUEST_TOKEN+set}${ACTIONS_ID_TOKEN_REQUEST_URL+set}" ] ||
  fail "the job's OIDC request token is in its environment"
for v in npm_config_userconfig npm_config_globalconfig; do
  f=${!v:-}; [ -n "$f" ] && [ -f "$f" ] && [ ! -s "$f" ] || fail "$v is not an empty file"
done
for a in --ignore-scripts --allow-git=none --allow-remote=none --allow-file=none --allow-directory=none; do
  case " $* " in *" $a "*) ;; *) fail "run without $a" ;; esac
done
if [ -n "$real" ]; then
  got=$(npm_config_cache="$PWD/../stand-in-npm-cache" "$real" config get git 2>&1) || fail "npm config get git: $got"
  [ "$got" = git ] || fail "npm would run '$got' as its git program here"
fi
mkdir node_modules && cp -a "$root/node_modules/@noble" node_modules/ || exit 1
if [ -f "$change" ]; then printf '\n' >> "node_modules/$(cat "$change")"; fi
NPM
  } > "$gw/stubs/npm"
  chmod +x "$gw/stubs/npm"
  gw_setup() { # the test key, the release-shaped tree and its signed tag, the origin and the checkout
    "$test_ossl" genpkey -algorithm ML-DSA-87 -out "$gw/key.pem" 2>> "$keylog" &&
      "$test_ossl" pkey -in "$gw/key.pem" -pubout -outform DER -out "$gw/key.pub.der" 2>> "$keylog" || return 1
    git init --quiet "$gw/src" || return 1
    (cd "$root" && git ls-files -z | xargs -0 cp -P --parents -t "$gw/src") || return 1
    # every release file of the real tree goes (the key lists, the digest lists and their signatures, both transition
    # statements and their signatures, and any later one): each names the real release keys, which sign nothing here;
    # the test keys' files are written below
    rm -f "$gw/src"/RELEASE-*
    python3 -I "$wrap" key --public-key "$gw/key.pub.der" --status release --label "Release Test Key (test only)" \
      > "$gw/src/RELEASE-KEYS.json" || return 1
    printf 'stand-in one\n' > "$gw/dist/one-$gversion.tar"
    printf 'stand-in two\n' > "$gw/dist/two-$gversion.tar.gz"
    (cd "$gw/dist" && sha256sum -- * | LC_ALL=C sort -k2) > "$gw/src/RELEASE-SHA256SUMS"
    (cd "$gw/dist" && sha384sum -- * | LC_ALL=C sort -k2) > "$gw/src/RELEASE-SHA384SUMS"
    for list in RELEASE-SHA256SUMS RELEASE-SHA384SUMS; do
      "$test_ossl" pkeyutl -sign -rawin -inkey "$gw/key.pem" -in "$gw/src/$list" -out "$gw/$list.sig" 2>> "$keylog" &&
        python3 -I "$wrap" wrap --sums "$gw/src/$list" --public-key "$gw/key.pub.der" --raw-signature "$gw/$list.sig" \
          > "$gw/src/$list.mldsa87.json" || return 1
    done
    echo "openpgp $release_fpr release Release Test Key" > "$gw/src/RELEASE-SIGNERS"
    export_keys "$gw/src/RELEASE-SIGNERS.asc" "$work/k-release"
    git -C "$gw/src" config user.name "Release Test" && git -C "$gw/src" config user.email "release-test@example.invalid" &&
      git -C "$gw/src" config commit.gpgsign false && git -C "$gw/src" config tag.gpgsign false &&
      git -C "$gw/src" add -A && git -C "$gw/src" commit --quiet -m "release-shaped test tree" || return 1
    gw_sign_tag "$gtag" HEAD || return 1
    git clone --quiet --mirror "$gw/src" "$gw/origin" || return 1
  }
  gw_sign_tag() { # gw_sign_tag NAME COMMIT: an OpenPGP-signed tag NAME on COMMIT, and its statement signed by the
    # test key as the git note on the tag object
    GNUPGHOME="$work/k-release" git -C "$gw/src" -c gpg.program=gpg -c "user.signingkey=$release_fpr" \
      tag -f -s -m "release $1" "$1" "$2" 2>> "$keylog" || return 1
    mkdir -p "$gw/tag-$1" &&
      python3 -I "$wrap" tag-statement --tag "$1" --repository "$gw/src" > "$gw/tag-$1/RELEASE-TAG.json" &&
      "$test_ossl" pkeyutl -sign -rawin -inkey "$gw/key.pem" -in "$gw/tag-$1/RELEASE-TAG.json" -out "$gw/tag-$1/sig" \
        2>> "$keylog" &&
      python3 -I "$wrap" wrap-tag --statement "$gw/tag-$1/RELEASE-TAG.json" --public-key "$gw/key.pub.der" \
        --raw-signature "$gw/tag-$1/sig" > "$gw/tag-$1/RELEASE-TAG.mldsa87.json" &&
      git -C "$gw/src" notes --ref=release-mldsa87 add -f \
        -C "$(git -C "$gw/src" hash-object -w "$gw/tag-$1/RELEASE-TAG.mldsa87.json")" "refs/tags/$1"
  }
  gw_checkout() { # gw_checkout COMMIT: a new clone of the origin at COMMIT, as actions/checkout leaves it; the
    # build job's files (the stand-ins) where download-artifact puts them
    rm -rf "$gw/co" && git clone --quiet "$gw/origin" "$gw/co" && git -C "$gw/co" checkout --quiet --detach "$1" &&
      mkdir -p "$gw/co/_release" && cp -r "$gw/dist" "$gw/co/_release/dist"
  }
  gw_subst() { # gw_subst COMMIT BUILD_TAG_OBJECT CHECKERS_SHA256
    python3 -I - "$gw/subst.json" "$gtag" "$1" "$2" "$3" "$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["keys"][0]["key_sha256"])' "$gw/src/RELEASE-KEYS.json")" \
      "$release_fpr" "$gw/runner" <<'PY'
import json, sys
out, tag, sha, build_object, checkers, mldsa, fprs, temp = sys.argv[1:]
json.dump({"github.ref_name": tag, "github.sha": sha, "needs.build.outputs.tag_object": build_object,
           "vars.RELEASE_CHECKERS_SHA256": checkers, "vars.RELEASE_MLDSA87_KEY_SHA256": mldsa,
           "vars.RELEASE_OPENPGP_FPRS": fprs, "runner.temp": temp}, open(out, "w"))
PY
  }
  gate_steps=("The checkers" "Resolve the tag")
  [ -f "$root/package-lock.json" ] && gate_steps+=("The checker's dependencies")
  gate_steps+=("Gate 1" "Gate 2" "Compare with the reviewed digests again" "The tag on origin")
  gw_move() { :; }
  if gw_setup; then
    gcommit=$(git -C "$gw/src" rev-parse HEAD)
    gobject=$(git -C "$gw/src" rev-parse "refs/tags/$gtag")
    gpin=$(sha256sum < "$gw/src/.github/release/CHECKERS.sha256" | cut -d' ' -f1)
    cp "$gw/tag-$gtag/RELEASE-TAG.mldsa87.json" "$gw/reviewed.mldsa87.json"
    gw_checkout "$gcommit"; gw_subst "$gcommit" "$gobject" "$gpin"
    expect pass "gates: the release-shaped tree passes the publish job's steps as written" gates_stop_at ""
    # RELEASE_CHECKERS_SHA256 unset (empty), or of another manifest
    gw_subst "$gcommit" "$gobject" ""
    expect pass "gates: RELEASE_CHECKERS_SHA256 unset: stopped by the checkers' pin" gates_stop_at "The checkers" "not RELEASE_CHECKERS_SHA256"
    # the build job resolved another tag object than this job does
    gw_subst "$gcommit" "$other40" "$gpin"
    expect pass "gates: the build job resolved another tag object: stopped when the tag is resolved" gates_stop_at "Resolve the tag" "the build job resolved '$other40'"
    # a tag whose tree changes the checker (one line added, an expression statement in Python and in JavaScript alike)
    # and the manifest with it, signed by the test keys as a release would be; RELEASE_CHECKERS_SHA256 is still the
    # reviewed manifest's
    printf '\n"changed"\n' >> "$gw/src/$(sed -n 's/^[0-9a-f]\{64\}  \(.*\(verify_release_sums\.py\|verify-release-sums\.mjs\)\)$/\1/p' "$gw/src/.github/release/CHECKERS.sha256")"
    (cd "$gw/src" && grep -v '  node_modules/' .github/release/CHECKERS.sha256 | cut -c67- | xargs sha256sum --
     grep '  node_modules/' .github/release/CHECKERS.sha256 || true) | LC_ALL=C sort -k2 > "$gw/manifest.new"
    cp "$gw/manifest.new" "$gw/src/.github/release/CHECKERS.sha256"
    git -C "$gw/src" commit --quiet -am "a changed checker, and the manifest with it"
    gchanged=$(git -C "$gw/src" rev-parse HEAD)
    gw_sign_tag "$gtag" HEAD && git -C "$gw/src" push --quiet --force --mirror "$gw/origin" 2>> "$keylog"
    gw_checkout "$gchanged"; gw_subst "$gchanged" "$(git -C "$gw/src" rev-parse "refs/tags/$gtag")" "$gpin"
    expect pass "gates: a tag whose tree changes the checker and the manifest: stopped by the checkers' pin" gates_stop_at "The checkers" "not RELEASE_CHECKERS_SHA256"
    # back to the reviewed tag; then the run of another tag on commit Y: origin's tag names the reviewed tag object (on
    # X) when this job resolves it, the run was started for Y
    git -C "$gw/src" update-ref "refs/tags/$gtag" "$gobject"
    git -C "$gw/src" notes --ref=release-mldsa87 add -f -C "$(git -C "$gw/src" hash-object -w "$gw/reviewed.mldsa87.json")" "$gobject" 2>> "$keylog"
    git -C "$gw/src" push --quiet --force --mirror "$gw/origin" 2>> "$keylog"
    gw_checkout "$gchanged"; gw_subst "$gchanged" "$gobject" "$(sha256sum < "$gw/manifest.new" | cut -d' ' -f1)"
    expect pass "gates: the run was started for commit Y, the tag resolved names X: stopped by Gate 1" gates_stop_at "Gate 1" "names the commit $gcommit, not the expected $gchanged"
    # the reviewed tag object placed under another name (its header names $gtag)
    git -C "$gw/origin" update-ref refs/tags/v99.0.0 "$gobject"
    gw_checkout "$gcommit"
    gw_subst "$gcommit" "$gobject" "$gpin"
    python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1])); d["github.ref_name"] = "v99.0.0"; json.dump(d, open(sys.argv[1], "w"))' "$gw/subst.json"
    expect pass "gates: the reviewed tag object under refs/tags/v99.0.0: stopped by Gate 1" gates_stop_at "Gate 1" "does not name a commit under the name v99.0.0"
    git -C "$gw/origin" update-ref -d refs/tags/v99.0.0
    # origin's tag moved to another signed tag object (with its own note) after the job resolved it
    gw_checkout "$gcommit"; gw_subst "$gcommit" "$gobject" "$gpin"
    gw_move() { git -C "$gw/origin" update-ref "refs/tags/$gtag" "$(git -C "$gw/src" rev-parse "refs/tags/$gtag-moved")"; }
    gw_sign_tag "$gtag-moved" "$gchanged" && git -C "$gw/src" push --quiet --force --mirror "$gw/origin" 2>> "$keylog"
    gate_steps_saved=("${gate_steps[@]}")
    gate_steps=("${gate_steps[@]:0:2}" "!move" "${gate_steps[@]:2}")
    expect pass "gates: origin's tag moved after the job resolved it: the gates check the object resolved, then stopped before publishing" gates_stop_at "The tag on origin" "not $gobject, the tag object the gates checked"
    gate_steps=("${gate_steps_saved[@]}")
    gw_move() { :; }
    # back to the reviewed tag; a tag whose tree changes the checker (as above) but keeps the reviewed manifest: its
    # SHA-256 is still RELEASE_CHECKERS_SHA256, the copy of the checker is not the file the manifest names
    git -C "$gw/origin" update-ref "refs/tags/$gtag" "$gobject"
    git -C "$gw/src" checkout --quiet --detach "$gcommit" 2>> "$keylog"
    git -C "$gw/src" update-ref "refs/tags/$gtag" "$gobject"
    printf '\n"changed"\n' >> "$gw/src/$(sed -n 's/^[0-9a-f]\{64\}  \(.*\(verify_release_sums\.py\|verify-release-sums\.mjs\)\)$/\1/p' "$gw/src/.github/release/CHECKERS.sha256")"
    git -C "$gw/src" commit --quiet -am "a changed checker under the reviewed manifest"
    gsame=$(git -C "$gw/src" rev-parse HEAD)
    gw_sign_tag "$gtag" HEAD && git -C "$gw/src" push --quiet --force --mirror "$gw/origin" 2>> "$keylog"
    gw_checkout "$gsame"; gw_subst "$gsame" "$(git -C "$gw/src" rev-parse "refs/tags/$gtag")" "$gpin"
    expect pass "gates: a tag whose tree changes the checker under the reviewed manifest: stopped by the checkers' copy check" gates_stop_at "The checkers" ": FAILED"
    # a tag whose workflow adds one line the check does not admit (a command substitution inside a suffix removal) to
    # the step that resolves the tag, with every checker and the manifest as reviewed, signed as a release would be: the
    # pinned copy of check_workflow.py stops the job in the first step, before any line of that workflow after it runs
    git -C "$gw/src" checkout --quiet --detach "$gcommit" 2>> "$keylog"
    git -C "$gw/src" update-ref "refs/tags/$gtag" "$gobject"
    python3 -I - "$gw/src/.github/workflows/release.yml" <<'PY'
import sys
path = sys.argv[1]
text = open(path).read()
at = text.index("\n", text.index("tag_object=$(git rev-parse", text.index("\n  publish:"))) + 1
open(path, "w").write(text[:at] + '          echo "resolved ${tag_object%$(true)}"\n' + text[at:])
PY
    git -C "$gw/src" commit --quiet -am "a workflow line the check does not admit"
    gwf=$(git -C "$gw/src" rev-parse HEAD)
    gw_sign_tag "$gtag" HEAD && git -C "$gw/src" push --quiet --force --mirror "$gw/origin" 2>> "$keylog"
    gw_checkout "$gwf"; gw_subst "$gwf" "$(git -C "$gw/src" rev-parse "refs/tags/$gtag")" "$gpin"
    expect pass "gates: a tag whose workflow holds a line the check does not admit: stopped by the checkers' step (check_workflow.py)" gates_stop_at "The checkers" "a parameter expansion this check does not admit"
    # the reviewed tag again, for the cases below
    git -C "$gw/src" checkout --quiet --detach "$gcommit" 2>> "$keylog"
    git -C "$gw/src" update-ref "refs/tags/$gtag" "$gobject"
    git -C "$gw/src" notes --ref=release-mldsa87 add -f -C "$(git -C "$gw/src" hash-object -w "$gw/reviewed.mldsa87.json")" "$gobject" 2>> "$keylog"
    git -C "$gw/src" push --quiet --force --mirror "$gw/origin" 2>> "$keylog"
    if [ -f "$root/package-lock.json" ]; then
      # the installed dependencies differ in one file from the manifest's line (the registry or a cache served other
      # bytes; the manifest is the reviewed one)
      sed -n 's/^[0-9a-f]\{64\}  node_modules\///p' "$gw/src/.github/release/CHECKERS.sha256" | head -n 1 > "$gw/npm-change"
      gw_checkout "$gcommit"; gw_subst "$gcommit" "$gobject" "$gpin"
      expect pass "gates: an installed dependency of the checker differs from the reviewed manifest: stopped by the dependencies' check" gates_stop_at "The checker's dependencies" ": FAILED"
      rm -f "$gw/npm-change"
      # a tag whose tree adds a .npmrc that names a program of the tag as npm's git (and allows git dependencies) and
      # a git dependency in its package.json and package-lock.json (a repository made here), signed as a release would
      # be: npm is not run where those files are read, so every step passes and the program never runs. With an npm
      # installed here, the stand-in runs it first where the job runs npm, and the same npm run in that tag's checkout
      # shows the program would run there (the case can see it)
      git init --quiet "$gw/dep" && printf '{"name": "dep", "version": "1.0.0"}\n' > "$gw/dep/package.json" &&
        git -C "$gw/dep" add package.json &&
        git -C "$gw/dep" -c user.name="Release Test" -c user.email=release-test@example.invalid -c commit.gpgsign=false \
          commit --quiet -m "a dependency"
      python3 -I - "$gw/src" "$gw/dep" "$(git -C "$gw/dep" rev-parse HEAD)" <<'PY'
import json, sys
root, dep, sha = sys.argv[1:]
for name, edit in (("package.json", lambda d: d.setdefault("dependencies", {}).__setitem__("dep", "git+file://" + dep)),
                   ("package-lock.json", lambda d: (
                       d["packages"][""].setdefault("dependencies", {}).__setitem__("dep", "git+file://" + dep),
                       d["packages"].__setitem__("node_modules/dep", {"version": "1.0.0", "resolved": "git+file://%s#%s" % (dep, sha)})))):
    path = "%s/%s" % (root, name)
    data = json.load(open(path))
    edit(data)
    json.dump(data, open(path, "w"), indent=2)
PY
      printf '#!/usr/bin/env sh\necho "ran: $*" >> %q\nexec git "$@"\n' "$gw/tag-program-ran" > "$gw/src/npm-git"
      chmod +x "$gw/src/npm-git"
      printf 'allow-git=all\ngit=./npm-git\n' > "$gw/src/.npmrc"
      git -C "$gw/src" add .npmrc npm-git package.json package-lock.json &&
        git -C "$gw/src" commit --quiet -m "a .npmrc that names a program of the tag, and a git dependency"
      gnpmrc=$(git -C "$gw/src" rev-parse HEAD)
      gw_sign_tag "$gtag" HEAD && git -C "$gw/src" push --quiet --force --mirror "$gw/origin" 2>> "$keylog"
      gw_checkout "$gnpmrc"; gw_subst "$gnpmrc" "$(git -C "$gw/src" rev-parse "refs/tags/$gtag")" "$gpin"
      gates_pass_without() { # gates_pass_without FILE: the tag's program did not make FILE, and every step passes
        gates_stop_at ""
        local rc=$?
        [ ! -e "$1" ] || { echo "the tag's program ran:"; cat "$1"; return 1; }
        return $rc
      }
      if [ -n "$(command -v npm || true)" ]; then : > "$gw/npm-real"; fi
      expect pass "gates: a tag whose .npmrc names its own program as npm's git: every gate runs, the program never does" gates_pass_without "$gw/tag-program-ran"
      rm -f "$gw/npm-real"
      if [ -n "$(command -v npm || true)" ]; then
        npm_in_checkout() { # npm ci run in the tag's checkout (where the job once ran it) runs the tag's program
          rm -f "$gw/tag-program-ran"; : > "$gw/npm-empty-userconfig"; : > "$gw/npm-empty-globalconfig"
          (cd "$gw/co" && npm_config_userconfig="$gw/npm-empty-userconfig" npm_config_globalconfig="$gw/npm-empty-globalconfig" \
            npm_config_cache="$gw/npm-control-cache" npm_config_registry=http://127.0.0.1:9/ npm_config_fetch_retries=0 \
            npm ci --ignore-scripts > "$gw/npm-control.log" 2>&1)
          [ -s "$gw/tag-program-ran" ] || { echo "npm ran in the checkout and the tag's program did not:"; cat "$gw/npm-control.log"; return 1; }
        }
        gw_checkout "$gnpmrc"
        expect pass "gates: control: npm run in that tag's checkout runs the tag's program (the case above can see it)" npm_in_checkout
      else
        echo "not run: the control of the .npmrc case (no npm installed here)"
      fi
    fi
  else
    expect pass "gates: the release-shaped test tree was made" false
  fi
else
  echo "not run: the publish job's gates on a release-shaped tree (no OpenSSL with ML-DSA-87: set RELEASE_TEST_OPENSSL)"
fi

# ---- SECURITY.md, "Verify this release": each step run as it is written -----------------------------------------
# The shell blocks of each step "### N. <title>" are taken from SECURITY.md and run with bash -e -o pipefail in a new,
# empty folder, a new, empty GNUPGHOME and these substitutions only (SECURITY_MD names another SECURITY.md to read): the repository's GitHub URL -> a local repository
# made here; OPENPGP_FPRS -> the fingerprint of a key made here; KEY_SHA256, and the value given to --expect-key ->
# the key of RELEASE_FILES' RELEASE-KEYS.json; <kit> -> KIT_DIR (this repository for the kit). A step is found by its
# title, not its number: the tag's post-quantum signature (when SECURITY.md has it), the tag (OpenPGP), the digests, the post-quantum signature, the build provenance, build it
# yourself, the files on the registry, the kit archive. The provenance and registry steps ask GitHub and the
# registries: not run here. The digests, the post-quantum signature and the kit archive run when RELEASE_FILES names a
# folder of built release files with RELEASE-SHA256SUMS,
# RELEASE-SHA256SUMS.mldsa87.json and RELEASE-KEYS.json (and, for the kit, its kit archive); the build-it-yourself step rebuilds when
# REBUILD=1, offline when the build scripts' own rehearsal variables are set (RELEASE_BUILD_OFFLINE,
# RELEASE_NODE_MODULES) and REBUILD_WHEEL_DIR (given to offline_bundle.py as --wheel-dir) or REBUILD_MIX_HOME (copied in
# place of the one command that downloads into ../mix-home).
sec="$work/security"
mkdir -p "$sec"
python3 -I - "${SECURITY_MD:-$root/SECURITY.md}" "$sec" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
out = pathlib.Path(sys.argv[2])
part = text.split("## Verify this release", 1)[1]
version = re.search(r"The examples are for (\d+\.\d+\.\d+)\.", part).group(1)
url = re.search(r"git clone (https://github\.com/ScriptKittyOS/[A-Za-z0-9._-]+) ", part).group(1)
(out / "version").write_text(version + "\n")
(out / "url").write_text(url + "\n")
steps = re.split(r"^### \d+\. (.*)$", part, flags=re.M)
titles = {"checker": ("The checker",), "tag": ("The tag (OpenPGP", "The tag's classical signature"), "tagmldsa": ("The tag's post-quantum signature",), "digests": ("The digests",),
          "mldsa": ("The post-quantum signature",),
          "provenance": ("The build provenance",), "rebuild": ("Build it yourself",),
          "registry": ("The files on ", "The file on ", "The package on "), "archive": ("The kit archive",)}
for title, body in zip(steps[1::2], steps[2::2]):
    blocks = re.findall(r"^```sh\n(.*?)^```$", body, flags=re.M | re.S)
    for key, starts in titles.items():
        if title.startswith(starts):
            (out / f"step-{key}.sh").write_text("".join(blocks))
PY
version=$(cat "$sec/version" 2>/dev/null)
url=$(cat "$sec/url" 2>/dev/null)
# the version of the examples is the version in the name of every release file RELEASE-SHA256SUMS lists
if [ -f "$mixfile" ]; then declared=$(sed -n 's/^  @version "\(.*\)"$/\1/p' "$mixfile")
elif [ -f "$root/pyproject.toml" ]; then declared=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$root/pyproject.toml")
else declared=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["version"])' "$root/package.json"); fi
expect pass "security: the steps' version ($version) is the version the package files declare ($declared)" test -n "$version" -a "$version" = "$declared"
# RELEASE-SHA256SUMS is made when a version is released (RELEASING.md section 1): at a release it names that version's
# files, each of them; between releases it is an earlier release's list (the publish job's own steps are run above on
# a release-shaped tree)
versioned() { [ -s "$root/RELEASE-SHA256SUMS" ] && awk '{print $2}' "$root/RELEASE-SHA256SUMS" | grep -v -F -- "-$version" | { ! grep -q .; }; }
if [ -s "$root/RELEASE-SHA256SUMS" ] && grep -q -F -- "-$version" "$root/RELEASE-SHA256SUMS"; then
  expect pass "security: the steps' version ($version) names every file of RELEASE-SHA256SUMS" versioned
else
  echo "not checked: RELEASE-SHA256SUMS names no file of $version (an earlier release's list, made again at the release)"
fi
for n in checker tagmldsa tag digests mldsa provenance rebuild registry; do
  expect pass "security: the step '$n' has a shell block" test -s "$sec/step-$n.sh"
done
step_text() { # step_text N FPRS KEY KIT LOCAL_URL: step N's blocks with the substitutions above
  python3 -I - "$sec/step-$1.sh" "$url" "$5" "$2" "$3" "$4" "${REBUILD_WHEEL_DIR:-}" "${REBUILD_MIX_HOME:-}" <<'PY'
import sys
import re
path, url, local, fprs, key, kit, wheels, mixhome = sys.argv[1:]
text = open(path).read()
if local:
    text = text.replace(url, local)
text = text.replace("OPENPGP_FPRS", fprs).replace("KEY_SHA256", key).replace("<kit>", kit)
if key:
    text = re.sub(r"(--expect-key\s+)[0-9a-f]{64}\b", lambda m: m.group(1) + key, text)
lines = []
for line in text.splitlines():
    if wheels and "offline_bundle.py" in line:
        line += " --wheel-dir " + wheels
    words = line.split("#", 1)[0].split()
    if mixhome and len(words) == 2 and words[1] == "../mix-home":
        # the one line that downloads into ../mix-home: a copy of REBUILD_MIX_HOME instead
        line = "cp -a " + mixhome + " ../mix-home"
    lines.append(line)
print("\n".join(lines))
PY
}
run_step() { # run_step SCRIPT_FILE WORKDIR: the step in WORKDIR, with a new, empty GNUPGHOME (its agent stopped after)
  local g rc
  g=$(mktemp -d "$work/gnupg.XXXXXX") && chmod 700 "$g" || return 2
  (cd "$2" && GNUPGHOME="$g" bash -e -o pipefail "$1")
  rc=$?
  gpgconf --homedir "$g" --kill all 2>/dev/null
  return "$rc"
}
kit_dir=${KIT_DIR:-}
[ -f "$root/verifier/verify_release_sums.py" ] && kit_dir=$root

# the checker step: the SHA-256 values SECURITY.md gives for the kit's checker and its verify-tag.sh are those of
# KIT_DIR's files and of this repository's own copies (requisition-aws holds the checker in .github/release/, beside
# verify-tag.sh, which every repository holds); the step as written passes on
# KIT_DIR's files and refuses a copy of either changed by one byte
own_checker=$(git -C "$root" ls-files '*verify_release_sums.py' | head -1)
checker_pinned() {
  python3 -I - "$sec/step-checker.sh" "$root" "${kit_dir:-}" "$own_checker" <<'PY'
import hashlib, pathlib, re, sys
step, root, kit, own = sys.argv[1:]
pairs = re.findall(r'"([0-9a-f]{64})  <kit>/([A-Za-z0-9._/-]+)"', pathlib.Path(step).read_text())
paths = sorted(p for _, p in pairs)
if paths != [".github/release/verify-tag.sh", "verifier/verify_release_sums.py"]:
    sys.exit(f"the checker step names {paths}")
for digest, path in pairs:
    copies = [pathlib.Path(kit) / path] if kit else []
    own_copy = pathlib.Path(root) / (own if path.endswith(".py") and own else path)
    if own_copy.exists():
        copies.append(own_copy)
    for copy in copies:
        have = hashlib.sha256(copy.read_bytes()).hexdigest()
        if have != digest:
            sys.exit(f"{copy}: SHA-256 {have}, the step names {digest}")
PY
}
if [ -n "$own_checker" ] || [ -n "$kit_dir" ]; then
  expect pass "security: the checker step's SHA-256 is that of the checker" checker_pinned
fi
if [ -n "$kit_dir" ]; then
  d=$(mktemp -d "$work/step0.XXXXXX")
  step_text checker "" "" "$kit_dir" "" > "$d.sh"
  expect pass "security: the checker step as written, on the kit's checker" run_step "$d.sh" "$d"
  for f in verifier/verify_release_sums.py .github/release/verify-tag.sh; do
    k=$(mktemp -d "$work/kit-changed.XXXXXX")
    mkdir -p "$k/verifier" "$k/.github/release"
    cp "$kit_dir/verifier/verify_release_sums.py" "$k/verifier/" && cp "$kit_dir/.github/release/verify-tag.sh" "$k/.github/release/"
    printf '\n' >> "$k/$f"
    d=$(mktemp -d "$work/step0.XXXXXX")
    step_text checker "" "" "$k" "" > "$d.sh"
    expect fail "security: the checker step as written, $f changed by one byte" run_step "$d.sh" "$d"
  done
else
  echo "not run: the security checker step (no KIT_DIR, the offline verifier kit's checkout)"
fi

# the tag step: a published copy of this repository whose tag v<version> is signed by a key RELEASE-SIGNERS lists as
# release at the tag; its default branch then moves on to a commit whose RELEASE-SIGNERS.asc holds another key only
pub="$work/pub-src"
git clone --quiet --no-tags "$root" "$pub"
git -C "$pub" config user.name "Release Test"
git -C "$pub" config user.email "release-test@example.invalid"
git -C "$pub" config commit.gpgsign false
git -C "$pub" config tag.gpgsign false
# the real tree's statements that name new tag keys (RELEASE-SIGNERS-TRANSITION and its signature) are signed by
# the real keys, which sign nothing here: they go, like the real key list
git -C "$pub" rm --quiet --ignore-unmatch -- 'RELEASE-SIGNERS-*'
echo "openpgp $release_fpr release Release Test Key" > "$pub/RELEASE-SIGNERS"
export_keys "$pub/RELEASE-SIGNERS.asc" "$work/k-release"
git -C "$pub" commit --quiet -am "test release keys"
expect pass "security: the test tag v$version of the published copy was made" \
  env GNUPGHOME="$work/k-release" git -C "$pub" -c gpg.program=gpg -c "user.signingkey=$release_fpr" tag -s -m "test $version" "v$version"
echo "openpgp $other_fpr release Unlisted Key" > "$pub/RELEASE-SIGNERS"
export_keys "$pub/RELEASE-SIGNERS.asc" "$work/k-other"
git -C "$pub" commit --quiet -am "another key on the default branch"
name=${url##*/}
mkdir "$work/pub"
git clone --quiet --bare "$pub" "$work/pub/$name"
for case_ in "pass|$release_fpr|the tag's key named|keep" "fail|$other_fpr|another key named|keep" \
             "fail|$release_fpr|the tag's key named, without the checkout of the tag|drop"; do
  IFS='|' read -r want fprs what checkout <<<"$case_"
  d=$(mktemp -d "$work/step1.XXXXXX")
  step_text tag "$fprs" "" "${kit_dir:-$root}" "$work/pub/$name" > "$d.sh"
  [ "$checkout" = drop ] && sed -i "s/ && git checkout v$version\$//" "$d.sh"
  expect "$want" "security: the tag step as written, $what" run_step "$d.sh" "$d"
done

# the tag's post-quantum step, when SECURITY.md has it: run on the release tag test repository of tests/mldsa-tag,
# published here, its tag v1.0.0 standing for the examples' version, its statement signed by T2 (listed as release in
# this copy of the key file); the clone's checker is the kit's (KIT_DIR, this repository for the kit)
if [ -s "$sec/step-tagmldsa.sh" ] && [ -n "$kit_dir" ]; then
  make_tag_repo "$work/tagpub-src"
  mkdir "$work/tagpub" "$work/tagpub-swapped"
  git clone --quiet --bare "$work/tagpub-src" "$work/tagpub/$name"
  git clone --quiet --bare "$tsw" "$work/tagpub-swapped/$name"
  tag_step() { # tag_step PUBLISHED_REPO KEY: the step's blocks for the test repository's v1.0.0
    step_text tagmldsa "" "$2" "<kit>" "$1" | python3 -I -c '
import re, sys
kit, version = sys.argv[1:]
text = sys.stdin.read().replace("<kit>/verifier/", kit + "/verifier/").replace("<kit>", "clone").replace("<repo>", "clone")
print(re.sub(r"\bv" + re.escape(version) + r"\b", "v1.0.0", text), end="")' "$kit_dir" "$version"
  }
  # the edited case: a file of the clone changed in its folder after the checkout (the checker reads git's objects, so
  # only the step's listing of the folder's changes can stop it); the same for a file git ignores, for an added file when
  # git is set not to list untracked files, and for a clone moved to another commit than the tag's
  for case_ in "pass|$work/tagpub/$name|$t2|the release key expected|" \
               "fail|$work/tagpub/$name|$(printf '0%.0s' $(seq 64))|another key expected|" \
               "fail|$work/tagpub-swapped/$name|$t2|a blob's bytes swapped under the same id in the published repository|" \
               "fail|$work/tagpub/$name|$t2|a file of the clone edited after the checkout|edit" \
               "fail|$work/tagpub/$name|$t2|a file the tag does not hold added to the clone's folder|add" \
               "fail|$work/tagpub/$name|$t2|a file git ignores (info/exclude) added to the clone's folder|ignored" \
               "fail|$work/tagpub/$name|$t2|a file the tag does not hold added, status.showUntrackedFiles=no set|add-hidden" \
               "fail|$work/tagpub/$name|$t2|the clone moved to a new commit that edits a file|head"; do
    IFS='|' read -r want pubrepo k what change <<<"$case_"
    d=$(mktemp -d "$work/steptag.XXXXXX")
    cp "$mt/v1.0.0/RELEASE-TAG.json" "$mt/v1.0.0/RELEASE-TAG.mldsa87.json" "$m2/RELEASE-KEYS.json" "$d/"
    edit_json "$d/RELEASE-KEYS.json" 'x["keys"][0]["status"] = "release"'
    tag_step "$pubrepo" "$k" > "$d.sh"
    case "$change" in
      edit) sed -i '1a printf "edited after the checkout\\n" >> clone/README' "$d.sh" ;;
      add) sed -i '1a printf "not in the tag\\n" > clone/EXTRA' "$d.sh" ;;
      ignored) sed -i '1a mkdir -p clone/.git/info; printf "*.pyc\\n" >> clone/.git/info/exclude; printf "planted\\n" > clone/planted.pyc' "$d.sh" ;;
      add-hidden) sed -i '1a export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=status.showUntrackedFiles GIT_CONFIG_VALUE_0=no; printf "not in the tag\\n" > clone/EXTRA' "$d.sh" ;;
      head) sed -i '1a printf "edited after the checkout\\n" >> clone/README; git -C clone -c user.name=Test -c user.email=test@example.invalid -c commit.gpgsign=false commit --quiet -a -m moved' "$d.sh" ;;
    esac
    expect "$want" "security: the tag's post-quantum step as written, $what" run_step "$d.sh" "$d"
  done
elif [ -s "$sec/step-tagmldsa.sh" ]; then
  echo "not run: the security tag post-quantum step (no KIT_DIR, the offline verifier kit's checkout)"
else
  echo "not run: the security tag post-quantum step (SECURITY.md has no step \"The tag's post-quantum signature\")"
fi

if [ -n "${RELEASE_FILES:-}" ]; then
  files="$work/release-files"
  mkdir "$files"
  for f in $(awk '{print $2}' "$RELEASE_FILES/RELEASE-SHA256SUMS") RELEASE-SHA256SUMS RELEASE-SHA256SUMS.mldsa87.json RELEASE-KEYS.json; do
    cp "$RELEASE_FILES/$f" "$files/"
  done
  # and, when the release has them, the SHA-384 list and the key transition statement, each with its signature
  for f in RELEASE-SHA384SUMS RELEASE-SHA384SUMS.mldsa87.json RELEASE-KEY-TRANSITION.json RELEASE-KEY-TRANSITION.mldsa87.json; do
    if [ -f "$RELEASE_FILES/$f" ]; then cp "$RELEASE_FILES/$f" "$files/"; fi
  done
  rkey=$(python3 -I -c 'import json,sys; print([k for k in json.load(open(sys.argv[1]))["keys"] if k["status"] in ("release", "test")][0]["key_sha256"])' "$files/RELEASE-KEYS.json")
  # a rehearsal is signed by a test key: its status (not signed) is set to release in this copy only
  python3 -I - "$files/RELEASE-KEYS.json" <<'PY'
import json, sys
path = sys.argv[1]
keys = json.load(open(path))
for entry in keys["keys"]:
    if entry["status"] == "test":
        entry["status"] = "release"
open(path, "w").write(json.dumps(keys, indent=2) + "\n")
PY
  d=$(mktemp -d "$work/step2.XXXXXX")
  cp "$files"/* "$d/"
  step_text digests "" "" "" "" > "$d.sh"
  expect pass "security: the digests step as written, on the release files" run_step "$d.sh" "$d"
  d=$(mktemp -d "$work/step2.XXXXXX")
  cp "$files"/* "$d/"
  printf 'x' >> "$d/$(awk '{print $2; exit}' "$files/RELEASE-SHA256SUMS")"
  step_text digests "" "" "" "" > "$d.sh"
  expect fail "security: the digests step as written, a release file changed" run_step "$d.sh" "$d"
  if [ -n "$kit_dir" ]; then
    for case_ in "pass|$rkey|the release key expected" \
                 "fail|0000000000000000000000000000000000000000000000000000000000000000|another key expected"; do
      IFS='|' read -r want k what <<<"$case_"
      d=$(mktemp -d "$work/step3.XXXXXX")
      cp "$files"/* "$d/"
      step_text mldsa "" "$k" "$kit_dir" "" > "$d.sh"
      expect "$want" "security: the post-quantum step as written, on the release files, $what" run_step "$d.sh" "$d"
    done
  else
    echo "not run: the security post-quantum step (no KIT_DIR, the offline verifier kit's checkout)"
  fi
  if [ -s "$sec/step-archive.sh" ]; then
    d=$(mktemp -d "$work/step7.XXXXXX")
    cp "$RELEASE_FILES"/Requisition-Offline-Verifier-*.tar.gz "$d/"
    git clone --quiet "$root" "$d-repo"   # <repo>: the files of this checkout's commit, git's own copy of the tag's tree
    step_text archive "" "" "" "" | sed "s|<repo>|$d-repo|g" > "$d.sh"
    expect pass "security: the kit archive step as written, on the kit archive" run_step "$d.sh" "$d"
  fi
else
  echo "not run: the security steps for the digests, the post-quantum signature and the kit archive (no RELEASE_FILES)"
fi
# the kit archive step checks the archive against the clone step 1 checked, never only against the SHA256SUMS the archive
# carries: an archive of a clone of this repository passes the step as written (<repo> that clone); the same archive with
# one file changed and that file's SHA256SUMS line written again must fail it
if [ -s "$sec/step-archive.sh" ]; then
  ar="$work/archive-repo"
  aname="Requisition-Offline-Verifier-$version"
  archive_step() { # archive_step DIR: the kit archive step as written, run in DIR
    step_text archive "" "" "" "" | sed "s|<repo>|$ar|g" > "$1.sh" && run_step "$1.sh" "$1"
  }
  if git clone --quiet --no-tags "$root" "$ar" && git -C "$ar" tag "v$version" HEAD; then
    good=$(mktemp -d "$work/step8.XXXXXX")
    git -C "$ar" archive --format=tar --prefix="$aname/" HEAD | gzip -n -9 > "$good/$aname.tar.gz"
    expect pass "security: the kit archive step as written, on an archive of the clone it checks" archive_step "$good"
    bad=$(mktemp -d "$work/step8.XXXXXX")
    tar -x -z -f "$good/$aname.tar.gz" -C "$bad"
    printf '\n# changed\n' >> "$bad/$aname/verifier/verify_release_sums.py"
    python3 -I - "$bad/$aname" <<'PY'
import hashlib, pathlib, sys
root = pathlib.Path(sys.argv[1])
path = "verifier/verify_release_sums.py"
digest = hashlib.sha256((root / path).read_bytes()).hexdigest()
lines = (root / "SHA256SUMS").read_text().splitlines()
(root / "SHA256SUMS").write_text("".join((digest + "  " + path if l.endswith("  " + path) else l) + "\n" for l in lines))
PY
    (cd "$bad" && tar -c -f - "$aname" | gzip -n -9 > "$aname.tar.gz" && mv "$aname" "$aname.unpacked")
    expect fail "security: the kit archive step as written, on an archive with a file changed and its SHA256SUMS line written again" archive_step "$bad"
    # the archive is compared with the tree of the tag as git records it: every entry's path, type, mode and blob, and
    # nothing else. Each plant below is made in an unpacked copy of the good archive, packed again; the step must fail and
    # its output must name the entry
    plant() { # plant LABEL TERM SHELL_COMMAND: SHELL_COMMAND runs in the folder that holds the unpacked archive (as $1: its name)
      local label=$1 term=$2 cmd=$3 d out
      d=$(mktemp -d "$work/step8.XXXXXX")
      tar -x -z -f "$good/$aname.tar.gz" -C "$d"
      (cd "$d" && sh -c "$cmd" _ "$aname") || return 2
      (cd "$d" && tar -c -f - "$aname" | gzip -n -9 > "$aname.tar.gz" && mv "$aname" "$aname.unpacked") || return 2
      out=$(archive_step "$d" 2>&1) && { echo "the step passed: $label"; return 1; }
      printf '%s\n' "$out" | grep -q -F -- "$term" || { echo "the step failed but does not name $term: $label"; printf '%s\n' "$out"; return 1; }
    }
    expect pass "security: the kit archive step refuses a .git folder with a config at the archive's root" plant git-root ".git/config" 'mkdir "$1/.git" && echo "[core]" > "$1/.git/config"'
    expect pass "security: the kit archive step refuses a .git folder with a hook in a sub-folder" plant git-sub "verifier/.git/hooks/post-checkout" 'mkdir -p "$1/verifier/.git/hooks" && echo "#!/bin/sh" > "$1/verifier/.git/hooks/post-checkout"'
    expect pass "security: the kit archive step refuses a .git file in a sub-folder" plant git-file "verifier/.git" 'echo "gitdir: /elsewhere" > "$1/verifier/.git"'
    expect pass "security: the kit archive step refuses a file made executable" plant mode-on "verifier/verify_release_sums.py: mode" 'chmod 755 "$1/verifier/verify_release_sums.py"'
    expect pass "security: the kit archive step refuses a script that lost its executable bit" plant mode-off "verify.sh: mode" 'chmod 644 "$1/verify.sh"'
    expect pass "security: the kit archive step refuses a symbolic link" plant symlink "$aname/link" 'ln -s /etc/passwd "$1/link"'
    expect pass "security: the kit archive step refuses a symbolic link in place of a file" plant symlink-over "verify.sh" 'rm "$1/verify.sh" && ln -s /etc/passwd "$1/verify.sh"'
    expect pass "security: the kit archive step refuses a named pipe" plant fifo "$aname/pipe" 'mkfifo "$1/pipe"'
    expect pass "security: the kit archive step refuses an extra file at the top" plant extra-top "$aname/extra.txt" 'echo x > "$1/extra.txt"'
    expect pass "security: the kit archive step refuses an extra file in a sub-folder" plant extra-sub "verifier/extra.txt" 'echo x > "$1/verifier/extra.txt"'
    expect pass "security: the kit archive step refuses an extra empty folder" plant extra-dir "$aname/emptydir" 'mkdir "$1/emptydir"'
    expect pass "security: the kit archive step refuses a missing file" plant missing "verify.sh: in the tree, missing" 'rm "$1/verify.sh"'
    expect pass "security: the kit archive step refuses a file changed, whatever SHA256SUMS says" plant changed "README.md: the bytes" 'echo x >> "$1/README.md"'
    expect pass "security: the kit archive step refuses a hard link" plant hardlink "$aname/hard" 'ln "$1/verify.sh" "$1/hard"'
    expect pass "security: the kit archive step refuses a set-user-id bit" plant mode-suid "verify.sh: mode" 'chmod 4755 "$1/verify.sh"'
    expect pass "security: the kit archive step refuses a folder of another mode" plant mode-dir "verifier: folder mode" 'chmod 700 "$1/verifier"'
    # the checker itself, on archives the step's own name does not fit: an entry held twice, an entry outside the root folder,
    # an archive whose name is not the kit archive's, a folder where the tree has a file
    kit_archive_check() { python3 -I "$ar/tools/check-kit-archive.py" --repo "$ar" --tag "v$version" "$@"; }
    named() { local want=$1; shift; local out; out=$("$@" 2>&1) && { echo "passed"; return 1; }; printf '%s\n' "$out" | grep -q -F -- "$want" || { echo "does not name $want"; printf '%s\n' "$out"; return 1; }; }
    dup=$(mktemp -d "$work/step8.XXXXXX"); tar -x -z -f "$good/$aname.tar.gz" -C "$dup"
    (cd "$dup" && tar -c -f x.tar "$aname" && tar -r -f x.tar "$aname/verify.sh" && gzip -n -9 < x.tar > "$aname.tar.gz")
    expect pass "security: the kit archive checker refuses an entry held twice" named "$aname/verify.sh: held twice" kit_archive_check "$dup/$aname.tar.gz"
    out2=$(mktemp -d "$work/step8.XXXXXX"); tar -x -z -f "$good/$aname.tar.gz" -C "$out2"; mkdir "$out2/other-root"; echo x > "$out2/other-root/x"
    (cd "$out2" && tar -c -f - "$aname" other-root | gzip -n -9 > "$aname.tar.gz")
    expect pass "security: the kit archive checker refuses an entry outside the root folder" named "other-root/x: a file the tree does not list" kit_archive_check "$out2/$aname.tar.gz"
    cp "$good/$aname.tar.gz" "$good/kit.tar.gz"
    expect pass "security: the kit archive checker refuses an archive that is not named like the kit archive" named "the archive's name" kit_archive_check "$good/kit.tar.gz"
    expect pass "security: the kit archive checker refuses a tag that is not in the clone" named "git ls-tree -r failed" python3 -I "$ar/tools/check-kit-archive.py" --repo "$ar" --tag "v0.0.0-none" "$good/$aname.tar.gz"
    expect usage "security: the kit archive checker with no archive named is a usage error" kit_archive_check
    cp "$good/$aname.tar.gz" "$good/$aname.tgz"
    expect pass "security: the kit archive checker refuses an archive named .tgz" named "the archive's name" kit_archive_check "$good/$aname.tgz"
    nd=$(mktemp -d "$work/step8.XXXXXX"); tar -x -z -f "$good/$aname.tar.gz" -C "$nd"
    (cd "$nd" && find "$aname" ! -path "$aname/verifier" | LC_ALL=C sort | tar -c -f - --no-recursion -T - | gzip -n -9 > "$aname.tar.gz.new" && mv "$aname.tar.gz.new" "$aname.tar.gz")
    expect pass "security: the kit archive checker refuses an archive with a folder entry missing" named "$aname/verifier: in the tree, missing" kit_archive_check "$nd/$aname.tar.gz"
    ar2="$work/archive-repo2"
    if git clone --quiet --no-tags "$root" "$ar2" && ln -s README.md "$ar2/linked" && git -C "$ar2" add linked \
        && git -C "$ar2" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false commit -q -m link && git -C "$ar2" tag "v$version"; then
      ld=$(mktemp -d "$work/step8.XXXXXX"); git -C "$ar2" archive --format=tar --prefix="$aname/" HEAD | gzip -n -9 > "$ld/$aname.tar.gz"
      expect pass "security: the kit archive checker refuses a tree that holds a symbolic link" named "which this check does not read" \
        python3 -I "$ar/tools/check-kit-archive.py" --repo "$ar2" --tag "v$version" "$ld/$aname.tar.gz"
    else
      expect pass "security: a clone with a symbolic link for the kit archive checker was made" false
    fi
  else
    expect pass "security: a clone of this repository for the kit archive step was made" false
  fi
fi
if [ "${REBUILD:-}" = 1 ]; then
  # the build-it-yourself step: a copy of this repository whose tag v<version> (annotated, unsigned) is on this commit
  rb="$work/rebuild/$name"
  mkdir "$work/rebuild"
  git clone --quiet --no-tags "$root" "$rb"
  git -C "$rb" -c tag.gpgsign=false -c user.name="Release Test" -c user.email=release-test@example.invalid \
    tag -a -m "rebuild $version" "v$version" HEAD
  d=$(mktemp -d "$work/step5.XXXXXX")
  step_text rebuild "" "" "" "$rb" > "$d.sh"
  expect pass "security: the build-it-yourself step as written, a rebuild compared with RELEASE-SHA256SUMS" run_step "$d.sh" "$d"
else
  echo "not run: the security build-it-yourself step (REBUILD is not 1)"
fi
echo "not run: the security provenance and registry steps (they ask GitHub and the package registry)"

guard_unused() { # the guard key home is empty: every gpg call named one of the test's own key homes
  [ -z "$(ls -A "$work/gnupg-guard")" ] || { echo "the guard key home holds:"; ls -lA "$work/gnupg-guard"; return 1; }
}
expect pass "gpg: every gpg call of the run named one of the test's own key homes (the guard key home is still empty)" guard_unused
if [ "$failures" != 0 ] && [ -s "$keylog" ]; then
  echo "gpg's messages while the test keys and signatures were made:"
  sed 's/^/     | /' "$keylog"
fi
echo "$cases cases, $failures failed"
[ "$failures" = 0 ]
