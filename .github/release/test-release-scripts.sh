#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
# Tests the release workflow's checks: verify-tag.sh, check-sums.sh and the ML-DSA-87 check of RELEASE-SHA256SUMS; then
# runs the steps of SECURITY.md ("Verify this release") as they are written (the section at the end says which).
# Each case states the expected answer; any other answer fails the run. The OpenPGP keys are made here, in new
# keyrings in a new folder, and are thrown away at the end; no other keyring is read. The ML-DSA-87 case files in
# tests/mldsa/ were made once with a test key (OpenSSL 3.5.9): its public key, a digest list and its signature.
# Offline. Usage: [RELEASE_FILES=DIR] [KIT_DIR=DIR] [REBUILD=1] test-release-scripts.sh
# Exit status 0 only if every case answers as expected.
set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(git -C "$here" rev-parse --show-toplevel)
work=$(mktemp -d "${RUNNER_TEMP:-$root/..}/release-scripts-test.XXXXXX") || exit 2
trap 'rm -rf "$work"' EXIT
failures=0
cases=0
expect() { # expect pass|fail|usage NAME COMMAND...   (fail: any exit but 0; usage: exit 2)
  local want=$1 name=$2 got rc
  shift 2
  cases=$((cases + 1))
  if "$@" > "$work/out" 2>&1; then got=pass; else rc=$?; got=fail; [ "$want" = usage ] && [ "$rc" = 2 ] && got=usage; fi
  if [ "$got" = "$want" ]; then
    echo "ok   $name ($got)"
  else
    failures=$((failures + 1))
    echo "FAIL $name: expected $want, got $got"
    sed 's/^/     | /' "$work/out"
  fi
}

# ---- verify-tag.sh -----------------------------------------------------------------------------------------------
newkey() { # newkey HOME UID -> prints fingerprint
  mkdir -p "$1" && chmod 700 "$1"
  GNUPGHOME=$1 gpg --batch --quiet --passphrase '' --quick-gen-key "$2" ed25519 sign never 2>/dev/null
  GNUPGHOME=$1 gpg --batch --with-colons --list-keys 2>/dev/null | awk -F: '/^fpr/ {print $10; exit}'
}
release_fpr=$(newkey "$work/k-release" "Release Test Key (test only)")
test_fpr=$(newkey "$work/k-test" "Test-Status Key (test only)")
other_fpr=$(newkey "$work/k-other" "Unlisted Key (test only)")
missing_fpr=$(newkey "$work/k-missing" "Key Absent From The Keyring (test only)")
[ -n "$release_fpr" ] && [ -n "$test_fpr" ] && [ -n "$other_fpr" ] && [ -n "$missing_fpr" ] || { echo "could not make test keys"; exit 2; }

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
for k in release test other; do GNUPGHOME="$work/k-$k" gpg --batch --armor --export 2>/dev/null; done > "$repo/RELEASE-SIGNERS.asc"
git -C "$repo" add verify-tag.sh RELEASE-SIGNERS RELEASE-SIGNERS.asc
git -C "$repo" commit --quiet -m one
first=$(git -C "$repo" rev-parse HEAD)
signtag() { # signtag KEYHOME NAME
  GNUPGHOME=$1 git -C "$repo" -c gpg.program=gpg -c "user.signingkey=$(GNUPGHOME=$1 gpg --with-colons --list-keys | awk -F: '/^fpr/ {print $10; exit}')" \
    tag -s -m "release $2" "$2" > /dev/null 2>&1
}
signtag "$work/k-release" v1.0.0
signtag "$work/k-test" v1.0.1
signtag "$work/k-other" v1.0.2
signtag "$work/k-missing" v1.0.3
git -C "$repo" tag -a -m "unsigned" v1.0.4
git -C "$repo" tag v1.0.5
signtag "$work/k-release" v2.0.0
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
grep -v "^openpgp $release_fpr " "$work/signers.good" > "$repo/RELEASE-SIGNERS"
expect fail "tag: the signer is no longer listed" vt v1.0.0 1.0.0
cp "$work/signers.good" "$repo/RELEASE-SIGNERS"
mv "$repo/RELEASE-SIGNERS.asc" "$work/asc"
expect fail "tag: RELEASE-SIGNERS.asc missing" vt v1.0.0 1.0.0
mv "$work/asc" "$repo/RELEASE-SIGNERS.asc"
expect pass "tag: restored" vt v1.0.0 1.0.0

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

# ---- SECURITY.md, "Verify this release": each step run as it is written -----------------------------------------
# The shell blocks of each step "### N." are taken from SECURITY.md and run with bash -e -o pipefail in a new, empty
# folder, a new, empty GNUPGHOME and these substitutions only: the repository's GitHub URL -> a local repository made
# here; OPENPGP_FPRS -> the fingerprint of a key made here; KEY_SHA256 -> the key of RELEASE_FILES' RELEASE-KEYS.json;
# <kit> -> KIT_DIR (this repository for the kit). Steps 4 and 6 ask GitHub and the registries: not run here.
# Steps 2, 3 and 7 run when RELEASE_FILES names a folder of built release files with RELEASE-SHA256SUMS,
# RELEASE-SHA256SUMS.mldsa87.json and RELEASE-KEYS.json (and, for the kit, its kit archive); step 5 rebuilds when
# REBUILD=1, offline when the build scripts' own rehearsal variables are set (RELEASE_BUILD_OFFLINE,
# RELEASE_NODE_MODULES) and REBUILD_WHEEL_DIR (given to offline_bundle.py as --wheel-dir) or REBUILD_MIX_HOME (copied in
# place of the one command that downloads into ../mix-home).
sec="$work/security"
mkdir -p "$sec"
python3 -I - "$root/SECURITY.md" "$sec" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
out = pathlib.Path(sys.argv[2])
part = text.split("## Verify this release", 1)[1]
version = re.search(r"The examples are for (\d+\.\d+\.\d+)\.", part).group(1)
url = re.search(r"git clone (https://github\.com/ScriptKittyOS/[A-Za-z0-9._-]+) ", part).group(1)
(out / "version").write_text(version + "\n")
(out / "url").write_text(url + "\n")
steps = re.split(r"^### (\d+)\. .*$", part, flags=re.M)
for number, body in zip(steps[1::2], steps[2::2]):
    blocks = re.findall(r"^```sh\n(.*?)^```$", body, flags=re.M | re.S)
    (out / f"step-{number}.sh").write_text("".join(blocks))
PY
version=$(cat "$sec/version" 2>/dev/null)
url=$(cat "$sec/url" 2>/dev/null)
# the version of the examples is the version in the name of every release file RELEASE-SHA256SUMS lists
versioned() { [ -n "$version" ] && [ -s "$root/RELEASE-SHA256SUMS" ] && awk '{print $2}' "$root/RELEASE-SHA256SUMS" | grep -v -F -- "-$version" | { ! grep -q .; }; }
expect pass "security: the steps' version ($version) names every file of RELEASE-SHA256SUMS" versioned
for n in 1 2 3 4 5 6; do
  expect pass "security: step $n has a shell block" test -s "$sec/step-$n.sh"
done
step_text() { # step_text N FPRS KEY KIT LOCAL_URL: step N's blocks with the substitutions above
  python3 -I - "$sec/step-$1.sh" "$url" "$5" "$2" "$3" "$4" "${REBUILD_WHEEL_DIR:-}" "${REBUILD_MIX_HOME:-}" <<'PY'
import sys
path, url, local, fprs, key, kit, wheels, mixhome = sys.argv[1:]
text = open(path).read()
if local:
    text = text.replace(url, local)
text = text.replace("OPENPGP_FPRS", fprs).replace("KEY_SHA256", key).replace("<kit>", kit)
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
run_step() { # run_step SCRIPT_FILE WORKDIR: the step in WORKDIR, with a new, empty GNUPGHOME
  local g
  g=$(mktemp -d "$work/gnupg.XXXXXX") && chmod 700 "$g"
  (cd "$2" && GNUPGHOME="$g" bash -e -o pipefail "$1")
}
kit_dir=${KIT_DIR:-}
[ -f "$root/verifier/verify_release_sums.py" ] && kit_dir=$root

# step 1: a published copy of this repository whose tag v<version> is signed by a key RELEASE-SIGNERS lists as
# release at the tag; its default branch then moves on to a commit whose RELEASE-SIGNERS.asc holds another key only
pub="$work/pub-src"
git clone --quiet "$root" "$pub"
git -C "$pub" config user.name "Release Test"
git -C "$pub" config user.email "release-test@example.invalid"
git -C "$pub" config commit.gpgsign false
git -C "$pub" config tag.gpgsign false
echo "openpgp $release_fpr release Release Test Key" > "$pub/RELEASE-SIGNERS"
GNUPGHOME="$work/k-release" gpg --batch --armor --export 2>/dev/null > "$pub/RELEASE-SIGNERS.asc"
git -C "$pub" commit --quiet -am "test release keys"
GNUPGHOME="$work/k-release" git -C "$pub" -c gpg.program=gpg -c "user.signingkey=$release_fpr" \
  tag -s -m "test $version" "v$version" > /dev/null 2>&1
echo "openpgp $other_fpr release Unlisted Key" > "$pub/RELEASE-SIGNERS"
GNUPGHOME="$work/k-other" gpg --batch --armor --export 2>/dev/null > "$pub/RELEASE-SIGNERS.asc"
git -C "$pub" commit --quiet -am "another key on the default branch"
name=${url##*/}
mkdir "$work/pub"
git clone --quiet --bare "$pub" "$work/pub/$name"
for case_ in "pass|$release_fpr|the tag's key named|keep" "fail|$other_fpr|another key named|keep" \
             "fail|$release_fpr|the tag's key named, without the checkout of the tag|drop"; do
  IFS='|' read -r want fprs what checkout <<<"$case_"
  d=$(mktemp -d "$work/step1.XXXXXX")
  step_text 1 "$fprs" "" "" "$work/pub/$name" > "$d.sh"
  [ "$checkout" = drop ] && sed -i "s/ && git checkout v$version\$//" "$d.sh"
  expect "$want" "security: step 1 as written, $what" run_step "$d.sh" "$d"
done

if [ -n "${RELEASE_FILES:-}" ]; then
  files="$work/release-files"
  mkdir "$files"
  for f in $(awk '{print $2}' "$RELEASE_FILES/RELEASE-SHA256SUMS") RELEASE-SHA256SUMS RELEASE-SHA256SUMS.mldsa87.json RELEASE-KEYS.json; do
    cp "$RELEASE_FILES/$f" "$files/"
  done
  rkey=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["keys"][0]["key_sha256"])' "$files/RELEASE-KEYS.json")
  # a rehearsal is signed by the test key: its status (not signed) is set to release in this copy only
  python3 -I - "$files/RELEASE-KEYS.json" <<'PY'
import json, sys
path = sys.argv[1]
keys = json.load(open(path))
for entry in keys["keys"]:
    entry["status"] = "release"
open(path, "w").write(json.dumps(keys, indent=2) + "\n")
PY
  d=$(mktemp -d "$work/step2.XXXXXX")
  cp "$files"/* "$d/"
  step_text 2 "" "" "" "" > "$d.sh"
  expect pass "security: step 2 as written, on the release files" run_step "$d.sh" "$d"
  d=$(mktemp -d "$work/step2.XXXXXX")
  cp "$files"/* "$d/"
  printf 'x' >> "$d/$(awk '{print $2; exit}' "$files/RELEASE-SHA256SUMS")"
  step_text 2 "" "" "" "" > "$d.sh"
  expect fail "security: step 2 as written, a release file changed" run_step "$d.sh" "$d"
  if [ -n "$kit_dir" ]; then
    for case_ in "pass|$rkey|the release key expected" \
                 "fail|0000000000000000000000000000000000000000000000000000000000000000|another key expected"; do
      IFS='|' read -r want k what <<<"$case_"
      d=$(mktemp -d "$work/step3.XXXXXX")
      cp "$files"/* "$d/"
      step_text 3 "" "$k" "$kit_dir" "" > "$d.sh"
      expect "$want" "security: step 3 as written, on the release files, $what" run_step "$d.sh" "$d"
    done
  else
    echo "not run: security step 3 (no KIT_DIR, the offline verifier kit's checkout)"
  fi
  if [ -s "$sec/step-7.sh" ]; then
    d=$(mktemp -d "$work/step7.XXXXXX")
    cp "$RELEASE_FILES"/Requisition-Offline-Verifier-*.tar.gz "$d/"
    step_text 7 "" "" "" "" > "$d.sh"
    expect pass "security: step 7 as written, on the kit archive" run_step "$d.sh" "$d"
  fi
else
  echo "not run: security steps 2, 3 and 7 (no RELEASE_FILES)"
fi
if [ "${REBUILD:-}" = 1 ]; then
  # step 5: a copy of this repository whose tag v<version> (annotated, unsigned) is on this commit
  rb="$work/rebuild/$name"
  mkdir "$work/rebuild"
  git clone --quiet "$root" "$rb"
  git -C "$rb" -c tag.gpgsign=false -c user.name="Release Test" -c user.email=release-test@example.invalid \
    tag -a -m "rebuild $version" "v$version" HEAD
  d=$(mktemp -d "$work/step5.XXXXXX")
  step_text 5 "" "" "" "$rb" > "$d.sh"
  expect pass "security: step 5 as written, a rebuild compared with RELEASE-SHA256SUMS" run_step "$d.sh" "$d"
else
  echo "not run: security step 5 (REBUILD is not 1)"
fi
echo "not run: security steps 4 and 6 (they ask GitHub and the package registry)"

echo "$cases cases, $failures failed"
[ "$failures" = 0 ]
