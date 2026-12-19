# Releasing requisition-aws

A release is published by the workflow `.github/workflows/release.yml`, never from a laptop. It starts when a signed
tag `vV` is pushed, and it publishes only files whose SHA-256 and SHA-384 equal the digests committed, and signed,
before the tag. The workflow's build job holds no secret; its publish job runs only after the required reviewer
approves it in the GitHub environment `release`. How a user checks the result: `SECURITY.md`, "Verify this release".

The trust root is held outside the repository: the variables `RELEASE_MLDSA87_KEY_SHA256` (the SHA-256 of the ML-DSA-87
release key's raw public key) and `RELEASE_OPENPGP_FPRS` (the accepted OpenPGP fingerprints of the classical tag keys, separated by spaces) of the
environment `release`, set by the owner (Settings, Environments, `release`, Environment variables), together with the
required reviewer. Before it writes anything, the publish job passes two gates. Gate 1, the ML-DSA-87 check: first the
release tag (the statement `RELEASE-TAG.json`, which names the tag object, its commit, its tree and the SHA-384 of
its files, section 2), then
`RELEASE-SHA256SUMS` and `RELEASE-SHA384SUMS`, are each signed by that ML-DSA-87 key, `RELEASE-KEYS.json` lists it with
the status `release` and no other release or test key, and, when `RELEASE-KEYS.json` lists a retired key,
`RELEASE-KEY-TRANSITION.json` is signed by a retired key it lists and names that key (section 6). Gate 2, the tag's
OpenPGP signature, a classical second line (Ed25519 or ECDSA P-384): it is signed by one of those OpenPGP keys and
`RELEASE-SIGNERS` lists exactly them as release keys. Any difference fails the job. The signatures and the key files in
the repository are checked against those values, never trusted alone. The workflow that runs is the one at the tag, so a
tag whose workflow leaves that check out is stopped only by the reviewer: approve only a run of the reviewed workflow
(section 3).

The files the publish job runs are pinned the same way. `.github/release/CHECKERS.sha256` lists each of them (the
checkers, the scripts the job runs) with its SHA-256, and the environment's variable `RELEASE_CHECKERS_SHA256` holds the
SHA-256 of that manifest. The publish job's first step after the checkout copies the manifest and each file it lists
out of the checkout, refuses them unless they match, and every later step runs only those copies: a tag that changes
a checker, or the manifest with it, is stopped there even when nothing else in it looks changed. Each job also
resolves the tag once, to its tag object, and checks that object only: Gate 1 requires the tag statement to name that
object, the commit the run was started for and the tree checked out; the publish job requires the object the build job
resolved, and, before it publishes anything, that the tag on origin still names it.

The judge job: the workflow is first judged in a job of its own, `judge` (the pinned checkout, then the same step that pins
the checkers and runs the judge), on a runner that holds the permission `contents: read`, no secret and no environment.
The publish job needs it, so a step planted in the publish job before its own first check never ran on the runner that
refuses the workflow. The judge job does not use the environment `release`, so it reads `RELEASE_CHECKERS_SHA256` as a
repository variable: set the repository variable to the same value as the environment's (section 3).

One of the pinned files judges the workflow itself: the same first step runs the pinned copy of
`.github/release/check_workflow.py` on the tag's `.github/workflows/release.yml` and stops the job unless it admits it.
It reads the workflow with a parser of the YAML subset the file is written in and each `run:` block with a lexer of the
shell forms it is written in, and refuses any other form (a parameter expansion other than `${NAME}`, `${NAME[@]}` and
its prefix or suffix removal by a literal pattern, a command substitution inside one, arithmetic, process
substitution, here-documents, ANSI-C quoting, a quoted or spaced key, a flow mapping, a plain value on two lines, and
more). Before Gate 1 the publish job may run exactly the steps written in the check, token for token (comments and
spacing aside); from Gate 1 on only the commands, actions, inputs and environment its rules admit: no file of the
runner (`GITHUB_ENV`, `GITHUB_PATH` and the like) is written after the pin, a secret reaches only a step that runs only
pinned copies, and npm runs only from the runner's temporary folder with empty configuration files and the registry
named, never in the checkout, where a `.npmrc` of the tag would decide where the job's OIDC token goes. A change to
the release path that the check does not admit is a change to the check, reviewed with it (section 3).

`V` below is the version to publish, already set in `version` in `pyproject.toml` in the commit to release.

## 1. Build the reviewed files and record their digests

Before anything below is signed, the tools that make, wrap and check what the release key signs are reviewed and
taken out of the tree. Run the review of section 3 first (every change since the last release to the workflow, the
manifest and each file it lists, read line by line) and note the manifest's SHA-256 it prints. Then copy the files the
manifest lists, from the commit to release as git holds it, into a folder outside the tree and check them against the
manifest. Every command of sections 1, 2, 6, 7 and 9 that makes a statement for the release key to sign, wraps what
it signs or checks its signature (`wrap_release_signature.py` and `verify_release_sums.py`) runs those copies (`$T`), never a file of
the checkout: a change merged after the review cannot choose the bytes the key signs or the check that passes them.
The build (`build.sh`) and the check of the tag's OpenPGP signature (`verify-tag.sh`) run from the checkout, as the commands
show.

```sh
T=$(cd .. && pwd)/release-tools-V
mkdir "$T"
git show HEAD:.github/release/CHECKERS.sha256 > "$T/CHECKERS.sha256"
sha256sum < "$T/CHECKERS.sha256"        # must be the SHA-256 the review of section 3 printed
cut -c67- "$T/CHECKERS.sha256" | while IFS= read -r f; do
  mkdir -p "$T/$(dirname "$f")"
  case $f in node_modules/*) cp "$f" "$T/$f" ;; *) git show "HEAD:$f" > "$T/$f" ;; esac
done
(cd "$T" && sha256sum --strict --quiet -c CHECKERS.sha256) && echo "tools: PASS"
```

It must print `tools: PASS`. Run sections 1 and 2 in that shell, or set `T` again to the same folder.

From a clean checkout of the commit to release (the same scripts the workflow runs):

```sh
.github/release/build.sh HEAD ../release-out          # uv 0.13.4; the wheel and the source distribution
python3 -I .github/release/offline_bundle.py V ../release-out/requisition_aws-V-py3-none-any.whl ../release-out
(cd ../release-out && sha256sum -- * | LC_ALL=C sort -k2) > RELEASE-SHA256SUMS
(cd ../release-out && sha384sum -- * | LC_ALL=C sort -k2) > RELEASE-SHA384SUMS
```

The SHA-256 list stays for the tools that expect it; the SHA-384 list is the one to prefer. Review those files
(unpack each, check what the registry will show), then sign each list with the ML-DSA-87 release key: two signatures,
one per list. The release key is in AWS KMS (section 5); `KEY` is its alias or key id, and the commands run with the
owner's administrator sign-in, the only one allowed to sign with it. Both lists are a few lines, far under the
4,096 bytes AWS KMS signs as a RAW message. AWS KMS's `ML_DSA_SHAKE_256` with `RAW` makes the pure ML-DSA-87
signature (FIPS 204) with the empty context over the file's exact bytes:

```sh
aws kms get-public-key --key-id KEY --output text --query PublicKey | base64 -d > RELEASE-KEY.pub.der
for list in RELEASE-SHA256SUMS RELEASE-SHA384SUMS; do
  aws kms sign --key-id KEY --signing-algorithm ML_DSA_SHAKE_256 --message-type RAW \
      --message "fileb://$list" --output text --query Signature | base64 -d > "$list.sig"
  python3 -I "$T/.github/release/wrap_release_signature.py" wrap --sums "$list" \
      --public-key RELEASE-KEY.pub.der --raw-signature "$list.sig" > "$list.mldsa87.json"
done
python3 -I "$T/.github/release/verify_release_sums.py" --mldsa "$T/bin/vendor/mldsa.py" --keys RELEASE-KEYS.json \
    --sums RELEASE-SHA256SUMS --signature RELEASE-SHA256SUMS.mldsa87.json --expect-key e3a5a8901d97f2b6e7f4d8c9d3e56ea2ce254c6bd6415a556b9bfdabd77f98f2
python3 -I "$T/.github/release/verify_release_sums.py" --mldsa "$T/bin/vendor/mldsa.py" --keys RELEASE-KEYS.json \
    --sums RELEASE-SHA384SUMS --signature RELEASE-SHA384SUMS.mldsa87.json --expect-key e3a5a8901d97f2b6e7f4d8c9d3e56ea2ce254c6bd6415a556b9bfdabd77f98f2
```

Each check must print `PASS: ...`. Commit `RELEASE-SHA256SUMS`, `RELEASE-SHA384SUMS` and their two `.mldsa87.json` files
(and, when the release keys change, `RELEASE-KEYS.json`, `RELEASE-KEY-TRANSITION.json` with its signature,
`RELEASE-SIGNERS` and `RELEASE-SIGNERS.asc`; the workflow refuses a key file that lists a `test` key, and refuses a
signature made on a release by a key with the status `standby` or `test`; a listed `standby` key is expected, and a
retired key only verifies the digest lists its entry names).

## 2. The signed tag, and the release key's signature of it

The tag carries two signatures. The OpenPGP signature in the tag object is the classical one: an Ed25519 or ECDSA
P-384 key that `RELEASE-SIGNERS` lists with the status `release` (the hardware keys sign with ECDSA P-384, SHA-384).

Before the tag is made, check that the AWS sign-in that signs it below (section 1's, the owner's administrator
sign-in) is live and reaches the release key: a session that ends after `git tag -s` leaves a tag here without the
signature that counts. `KEY` is that of section 1:

```sh
aws sts get-caller-identity --query Arn --output text
aws kms describe-key --key-id KEY --query 'KeyMetadata.[KeyState,KeySpec]' --output text
```

The first must print the ARN of that sign-in, the second `Enabled` and `ML_DSA_87`. When either fails (an expired
session answers `ExpiredToken`, or asks for a new sign-in), sign in again and run both again; make the tag only
after both pass.

```sh
git tag -s vV -m "requisition-aws V"
git verify-tag vV
.github/release/verify-tag.sh vV V
```

The tag must be an annotated tag on the commit to release; `verify-tag.sh` must print `verify-tag: PASS`.

The ML-DSA-87 signature is the one that counts: the release key signs the statement `RELEASE-TAG.json` (format
`requisition-release-tag/v1`), which names the tag, the tag object's id and the SHA-384 of its content, the commit,
the commit's tree and `tree_sha384`, the SHA-384 of the commit's files. `tag-statement` derives it from the repository,
as every checker does; it is written outside the tree. Its members, in this order:

```json
{"format": "requisition-release-tag/v1", "tag": "vV", "tag_object": "<40 hex>", "tag_object_sha384": "<96 hex>",
 "commit": "<40 hex>", "tree": "<40 hex>", "tree_sha384": "<96 hex>"}
```

`tree_sha384` is computed from the files' bytes as the repository's git objects hold them (what `git checkout`
writes), so that the statement does not rest on git's SHA-1 object ids alone. A file edited in the working tree after
the checkout is not read, so it is not covered.
Its definition, requisition-tree-sha384/v1:

1. Walk the tagged commit's tree recursively.
2. For each entry write one record: the octal mode as ASCII exactly as git prints it (100644, 100755 or 120000), one
   space, the full path bytes, one NUL byte, then the 48 raw bytes of SHA-384 over the blob's bytes. A symlink's blob
   is its target bytes.
3. Sort the records by full path bytes, byte order.
4. A submodule entry (160000) or any other mode is refused.
5. digest = SHA-384( "requisition-tree-sha384/v1\n" || all records concatenated ), lower-case hex in the statement.

Every checker computes it again from the blobs' bytes as git gives them (`git cat-file --batch`, replace objects not
read) and refuses the statement when it differs. The checkers, `tag-statement` and `verify-tag.sh` refuse a repository
that holds a ref under `refs/replace/`, a grafts file (`info/grafts`) or a shallow history, in which git would show
other objects or another history than the objects hold: make the tag in a full clone (the release workflow checks out
the whole history). `KEY` and `RELEASE-KEY.pub.der` are those of section 1:

```sh
python3 -I "$T/.github/release/wrap_release_signature.py" tag-statement --tag vV > ../RELEASE-TAG.json
cat ../RELEASE-TAG.json; echo        # read it before it is signed: one JSON object, the members above
STATEMENT_OK=no
python3 -I - ../RELEASE-TAG.json vV "$(git rev-parse refs/tags/vV)" "$(git rev-parse 'vV^{commit}')" "$(git rev-parse 'vV^{tree}')" <<'PY' && STATEMENT_OK=yes
import json, re, sys
path, tag, tag_object, commit, tree = sys.argv[1:]
def once(pairs):
    if len({k for k, _ in pairs}) != len(pairs):
        raise SystemExit("STOP: a member is given twice")
    return dict(pairs)
statement = json.loads(open(path, "rb").read().decode("utf-8"), object_pairs_hook=once)
members = ["format", "tag", "tag_object", "tag_object_sha384", "commit", "tree", "tree_sha384"]
if not (isinstance(statement, dict) and list(statement) == members and statement["format"] == "requisition-release-tag/v1"
        and [statement["tag"], statement["tag_object"], statement["commit"], statement["tree"]] == [tag, tag_object, commit, tree]
        and all(isinstance(statement[k], str) and re.fullmatch("[0-9a-f]{96}", statement[k]) for k in ("tag_object_sha384", "tree_sha384"))):
    raise SystemExit("STOP: ../RELEASE-TAG.json is not the requisition-release-tag/v1 statement of %s on %s" % (tag, commit))
print("statement: PASS: requisition-release-tag/v1, %s, tag object %s, commit %s, tree %s" % (tag, tag_object, commit, tree))
PY
if [ "$STATEMENT_OK" = yes ]; then
  aws kms sign --key-id KEY --signing-algorithm ML_DSA_SHAKE_256 --message-type RAW \
      --message fileb://../RELEASE-TAG.json --output text --query Signature | base64 -d > ../RELEASE-TAG.sig
  python3 -I "$T/.github/release/wrap_release_signature.py" wrap-tag --statement ../RELEASE-TAG.json \
      --public-key RELEASE-KEY.pub.der --raw-signature ../RELEASE-TAG.sig > ../RELEASE-TAG.mldsa87.json
  python3 -I "$T/.github/release/verify_release_sums.py" --mldsa "$T/bin/vendor/mldsa.py" --keys RELEASE-KEYS.json \
      --tag-statement ../RELEASE-TAG.json --tag-signature ../RELEASE-TAG.mldsa87.json --tag vV \
      --expect-key e3a5a8901d97f2b6e7f4d8c9d3e56ea2ce254c6bd6415a556b9bfdabd77f98f2
else
  echo "STOP: the statement was not checked as the one of vV; nothing was signed"
fi
git ls-remote --exit-code origin refs/notes/release-mldsa87 >/dev/null; echo "notes reference on origin: $?"
git fetch origin refs/notes/release-mldsa87:refs/notes/release-mldsa87
git notes --ref=release-mldsa87 add -C "$(git hash-object -w ../RELEASE-TAG.mldsa87.json)" refs/tags/vV
```

The check must print `PASS: ...`. The `ls-remote` line prints 0 when origin already holds the notes reference (every
release after the first): the `fetch` line then brings it here, so the new note is added to the earlier ones and the
push of section 3 needs no force. It prints 2 at the first release: skip the `fetch` line. Any other number: stop
and find out why. The last line keeps the signature file, byte for byte, as a git note on the tag
object, in the notes reference `refs/notes/release-mldsa87`: the workflow reads it from there, checks it first, and
publishes the statement and the signature with the release. A tag made again is a new tag object, and needs a new
signature.

## 3. Push, then approve

Push the commit, then the notes reference that holds the tag's ML-DSA-87 signature, then the tag:

```sh
git push origin HEAD
git push origin refs/notes/release-mldsa87
git push origin vV
```

The workflow starts when the tag arrives; it fetches the note with the tag and refuses a tag without it (pushing the
note and running the workflow again is enough). The build job checks the ML-DSA-87 signature on the tag first, then the
signatures on `RELEASE-SHA256SUMS` and `RELEASE-SHA384SUMS` (and the transition statement, when the tree holds one),
then the tag's OpenPGP signature, runs the tests, rebuilds every file from the tag and compares it with both lists; its
summary shows the digests. Approve the `release` environment only when all of these hold:

- the build job passed and its summary shows the digests you committed;
- the run is of the tag and the commit you made, and its `.github/workflows/release.yml` is the reviewed one;
- the files `.github/release/CHECKERS.sha256` lists, and the manifest itself, are those of the last release, or
  their diff was reviewed line by line and `RELEASE_CHECKERS_SHA256` was set to the new manifest's SHA-256 for this
  release (below);
- `RELEASE-SIGNERS`, `RELEASE-SIGNERS.asc` and `RELEASE-KEYS.json` are those of the last release, or the release keys
  were changed on purpose (section 6) and the environment's two variables were changed to the new keys for this
  release.

When a file the manifest lists changes, write the manifest again in the commit to release and set the variable to its
SHA-256 (Settings, Environments, `release`, Environment variables).

The variable is the one pin a tag cannot change, so its value comes from the reviewed manifest, never from whatever
the commit to release holds: a tag that changes a checker and rewrites the manifest to match would otherwise be
blessed by the variable set from it. Before you change the variable, in a clone of the repository (`vLAST` is the last
released tag, `COMMIT` the reviewed commit to release):

```sh
# every change since the last release to the workflow, the manifest and each file it lists: nothing, or each diff
# read line by line (a change to the workflow itself is reviewed here too: no file of the tree can stop a tag that
# edits it, only this review, the environment's approval and the tag rulesets)
git diff vLAST COMMIT -- .github/workflows/release.yml .github/release/CHECKERS.sha256 \
  $(git show COMMIT:.github/release/CHECKERS.sha256 | cut -c67- | grep -v '^node_modules/')
# the value of RELEASE_CHECKERS_SHA256: the manifest of that commit, read from git, not from a working tree
git show COMMIT:.github/release/CHECKERS.sha256 | sha256sum
```

A file the manifest no longer matches is caught when `.github/release/test-release-scripts.sh` runs; no hook or workflow
runs it, so run it before committing;
a new file the publish job runs is added to the manifest by hand.
`.github/release/test-release-scripts.sh` checks that the manifest names every file the publish job runs, each with its SHA-256.

The publish job then runs these steps, in this order:

0. it copies the files the manifest lists out of the checkout and checks them against it, and the manifest against
   `RELEASE_CHECKERS_SHA256`; it resolves the tag once and requires the tag object the build job resolved;
1. gate 1, the ML-DSA-87 check of the tag and then of both digest lists against `RELEASE_MLDSA87_KEY_SHA256`, then gate
   2, the tag's classical OpenPGP signature against `RELEASE_OPENPGP_FPRS`, then it compares the files again with
   `RELEASE-SHA256SUMS` and `RELEASE-SHA384SUMS`, and checks that the tag on origin still names the tag object it
   resolved: nothing is public yet, and a failure here publishes nothing;
2. it attests the files (SLSA build provenance): from here on, what a step wrote stays written;
3. it publishes the wheel and the source distribution to PyPI by trusted publishing, with PEP 740 attestations;
4. it creates the GitHub release with every file, the signed digest list, the key file, the bill of materials and the
   attestation bundle; its notes name the values of the three variables and the SHA-256 of the checker it ran.

A failure in step 2 or 3 leaves what was written before it stopped (the attestation; in step 3, any file PyPI had
accepted). A failure in step 4 leaves the version on PyPI without its GitHub release. In every case fix the cause in a new commit, rebuild and re-sign the digests, and tag
a new version: a pushed tag is never moved, and PyPI never takes a file name again, even after a deletion.

## 4. After the release, on PyPI (`requisition-aws`)

```sh
curl -s https://pypi.org/pypi/requisition-aws/V/json \
  | python3 -I -c 'import json, sys; [print(u["digests"]["sha256"] + "  " + u["filename"]) for u in json.load(sys.stdin)["urls"]]'
```

Expected: exactly the two PyPI lines of `RELEASE-SHA256SUMS` (the offline bundles are on the GitHub release only).

Last, bring the files the release changed back into the branch the next change is made on, before that change is made: the digest lists and their signatures (`RELEASE-SHA256SUMS`, `RELEASE-SHA384SUMS` and their `.mldsa87.json` files) and, when the release keys changed, `RELEASE-KEYS.json`, `RELEASE-KEY-TRANSITION.json` with its signature, `RELEASE-SIGNERS`, `RELEASE-SIGNERS.asc` and the statement of section 8 with its signature. A tree cut from the branch without them carries the key files of an earlier release, and the checks of section 1 refuse a tag signed by the current keys. Check each file against the published tag: `git diff TAG -- FILE` prints nothing.

Then the checks of `SECURITY.md`, "Verify this release", on the published files.

## 5. Where the release keys are, and who can use them

- **The ML-DSA-87 release key** (from 2026-12-03), SHA-256 of its raw public key
  `e3a5a8901d97f2b6e7f4d8c9d3e56ea2ce254c6bd6415a556b9bfdabd77f98f2`. It is an AWS KMS key (key spec `ML_DSA_87`,
  signing algorithm `ML_DSA_SHAKE_256`, message type `RAW`) in an account of the company's AWS organisation, in
  us-east-2. Its key policy allows `kms:Sign` only to that account's administrator sign-in role, which the owner holds,
  and only with `ML_DSA_SHAKE_256` on a `RAW` message; the key policy's other statements grant key administration and
  `kms:Verify`, never `kms:Sign`. No step of the release workflow calls AWS: it only verifies. It signs the digest lists
  of all four release lines: the offline verifier kit, the Hex package `requisition_receipt_verifier` (built from the
  kit's `elixir/` folder and released with the kit), `requisition-aws` and `requisition-ts`, and the statement of each
  release tag (section 2). The same value is the environment variable `RELEASE_MLDSA87_KEY_SHA256` and is printed in the
  notes of each GitHub release.
- **The retired ML-DSA-87 key**, SHA-256 `f9f126a107bf1be822f4c5be069ddbd5778b421e25ba4c7619293348c153ec3e`: a key file
  held offline by the owner, on no server. `RELEASE-KEYS.json` lists it with the status `retired` and the SHA-256 of
  each digest list it signed; the checks accept its signature on those lists only, so it signs no new release. It signed
  the transition statement of section 6 once (2026-12-06) and signs nothing else.
- **The ML-DSA-87 standby key**, SHA-256 of its DER SubjectPublicKeyInfo
  `25d0c4b7202f2d78f3897fc1a74831087c5da0fed7e09bc3ee453868eaa16172`: an AWS KMS key (key spec `ML_DSA_87`)
  in another account of the company's AWS organisation than the release key. It signs only the revocation of the
  release key (section 9); the checks refuse its signature on anything else. Section 7 lists it in `RELEASE-KEYS.json`.
- **The OpenPGP tag keys (classical)**: `RELEASE-SIGNERS` and `RELEASE-SIGNERS.asc`; the environment variable
  `RELEASE_OPENPGP_FPRS`, which may name several keys (separated by spaces), any one of which may sign a tag. Each is an
  Ed25519 or ECDSA P-384 key; `verify-tag.sh` refuses any other kind. OpenPGP is the classical line of the tag's two
  signatures; the ML-DSA-87 release key's signature (section 2) is checked first. The tag keys are the two hardware
  keys, either of which may sign: `C771A5665D5CF034B41C088F30B6E419A791420A` and
  `EB19574E7D29DA1CFF689BF0E134CB4A761F7132`, each an ECDSA P-384 primary key that signs itself (with an authentication
  and an encryption subkey beside it), made 2026-12-04 and expiring 2028-12-03. The earlier tag key, the Ed25519 key
  `D7680C0A98097814BEA0D39041CF37DDAE6B3873`, is retired: it signed the tag of release 0.3.0 and, once, the statement
  `RELEASE-SIGNERS-TRANSITION` (2026-12-06), and it signs no tag now. The value of `RELEASE_OPENPGP_FPRS` is set at the
  release step, from the keys themselves (`gpg --fingerprint`), never copied from this file: there, the two fingerprints
  separated by a space.

A tag key's expiry: `verify-tag.sh` accepts a signature by a key that has expired since, when the signature is dated
before the expiry of the key and of its primary key, so the tags of past releases keep checking. The date of a
signature is set by its signer: whoever still holds an expired key's secret can date a new signature before the expiry.
So before a tag key expires, either extend its expiry (a new self-signature, exported again into `RELEASE-SIGNERS.asc`
in the release commit) or change the keys (section 8), which moves the old key to the status `retired`, where it signs
no tag. A revoked key signs nothing that is accepted. The ML-DSA-87 signature, checked first, does not depend on this.

## 6. Changing the release key: the transition statement

When the release key changes, the key that is retired signs, once, a statement that names its successor:
`RELEASE-KEY-TRANSITION.json` (format `requisition-release-key-transition/v1`: the retired key's SHA-256, the new
key's SHA-256 and the date), with its signature in `RELEASE-KEY-TRANSITION.mldsa87.json` (format
`requisition-release-key-transition-signature/v1`). A user who trusted the retired key can check the new one with it,
and the publish job refuses a key file that lists a retired key unless the statement names the release key. The
statement is the same file in each of the three repositories: make and sign it once, then copy the two files into
each.

When the release key changes (release 0.4.0 was the first under the key `e3a5a8901d97f2b6e7f4d8c9d3e56ea2ce254c6bd6415a556b9bfdabd77f98f2`), the owner signs the statement, after `RELEASE-KEYS.json` lists the new key with the status `release` and the retired key with the status `retired`, with the retired key's file (`OLD-RELEASE-KEY.pem`, the PEM private key; OpenSSL 3.5 or later makes the
pure ML-DSA-87 signature with the empty context over the file's exact bytes). The `openssl` a system provides may be
older (OpenSSL 3.0 has no ML-DSA): set `OPENSSL` to the full path of an OpenSSL 3.5 or later binary and check it
first. If it prints a line that starts with `STOP`, do not go on; use another binary. The next block signs nothing
unless that check set `OPENSSL_OK` to `yes` in the same shell.

```sh
OPENSSL=FULL-PATH-OF-AN-OPENSSL-3.5-OR-LATER-BINARY
"$OPENSSL" version
OPENSSL_OK=no
case "$("$OPENSSL" version)" in
  "OpenSSL 3."[5-9]*|"OpenSSL 3."[1-9][0-9]*|"OpenSSL "[4-9]*) echo "OpenSSL: 3.5 or later"; OPENSSL_OK=yes ;;
  *) echo "STOP: this OpenSSL is older than 3.5 and cannot sign with ML-DSA-87" ;;
esac
"$OPENSSL" list -signature-algorithms | grep -q 'ML-DSA-87' \
  || { echo "STOP: this OpenSSL lists no ML-DSA-87"; OPENSSL_OK=no; }
```

Then, in the same shell, with `DATE` the day it is signed, `YYYY-MM-DD`:

```sh
if [ "${OPENSSL_OK:-}" = yes ]; then
  python3 -I "$T/.github/release/wrap_release_signature.py" transition --keys RELEASE-KEYS.json \
      --retired-key-sha256 f9f126a107bf1be822f4c5be069ddbd5778b421e25ba4c7619293348c153ec3e \
      --new-key-sha256 e3a5a8901d97f2b6e7f4d8c9d3e56ea2ce254c6bd6415a556b9bfdabd77f98f2 \
      --date DATE > RELEASE-KEY-TRANSITION.json
  "$OPENSSL" pkeyutl -sign -rawin -inkey OLD-RELEASE-KEY.pem -in RELEASE-KEY-TRANSITION.json -out transition.sig
  python3 -I "$T/.github/release/wrap_release_signature.py" wrap-transition --statement RELEASE-KEY-TRANSITION.json \
      --raw-signature transition.sig > RELEASE-KEY-TRANSITION.mldsa87.json
  python3 -I "$T/.github/release/verify_release_sums.py" --mldsa "$T/bin/vendor/mldsa.py" --keys RELEASE-KEYS.json \
      --transition RELEASE-KEY-TRANSITION.json --transition-signature RELEASE-KEY-TRANSITION.mldsa87.json \
      --expect-retired-key f9f126a107bf1be822f4c5be069ddbd5778b421e25ba4c7619293348c153ec3e \
      --expect-key e3a5a8901d97f2b6e7f4d8c9d3e56ea2ce254c6bd6415a556b9bfdabd77f98f2
else
  echo "STOP: OPENSSL_OK is not yes: run the OpenSSL check above first; nothing was signed"
fi
```

The check must print `PASS: ...`, ending with the new release key's SHA-256 above and the date. Commit both files
with the release's digest lists. A later change of release key repeats this section: `wrap_release_signature.py
retire` gives the outgoing key the status `retired` with the SHA-256 of each digest list it signed, `add` lists the
new key, and the outgoing key signs the new statement.

## 7. The standby key

A second ML-DSA-87 key, held apart from the release key (section 5), for the day the release key is lost or exposed.
It signs one thing only: the revocation of the release key (section 9). `RELEASE-KEYS.json` lists it with the status
`standby`, so that users record its SHA-256 before they need it; the checks refuse any tag, digest list or transition
statement it signs. It was listed at release 0.4.0, the first under the release key above, from its public key `STANDBY-RELEASE-KEY.pem`, written outside the tree; a new standby key is listed the same way. `STANDBY_KEY` is the standby key's alias or key id; the first
command runs with the administrator sign-in of the standby key's account (as in section 9) and writes the PEM from
the DER SubjectPublicKeyInfo that `aws kms get-public-key` returns in base64; the second refuses a public key whose DER
SubjectPublicKeyInfo does not have the SHA-256 recorded in section 5:

```sh
{ echo "-----BEGIN PUBLIC KEY-----"
  aws kms get-public-key --key-id STANDBY_KEY --output text --query PublicKey | fold -w 64
  echo "-----END PUBLIC KEY-----"; } > ../STANDBY-RELEASE-KEY.pem
python3 -I "$T/.github/release/wrap_release_signature.py" add --keys RELEASE-KEYS.json \
    --public-key ../STANDBY-RELEASE-KEY.pem \
    --expect-spki-sha256 25d0c4b7202f2d78f3897fc1a74831087c5da0fed7e09bc3ee453868eaa16172 \
    --status standby --label "Standby release key of Sudo Apt Holdings LLC (Script Kitty OS & Labs), ML-DSA-87" \
    > NEW-RELEASE-KEYS.json && mv NEW-RELEASE-KEYS.json RELEASE-KEYS.json
```

Commit `RELEASE-KEYS.json` with the release's digest lists. To use the standby key as the release key, after the
revocation of section 9, a new key file lists it with the status `release`, the environment variable
`RELEASE_MLDSA87_KEY_SHA256` is changed to its SHA-256 (the `key_sha256` of its entry), and, if the lost key can no
longer sign a transition statement, the release notes say so.

## 8. Changing the OpenPGP tag keys (the classical line): the old key's statement

When the classical OpenPGP tag keys change (release 0.4.0 was the first with the hardware keys, ECDSA P-384), the old tag key signs,
once, a statement that names the new ones: `RELEASE-SIGNERS-TRANSITION` (text, format
`requisition-release-openpgp-transition/v1`) with its detached signature `RELEASE-SIGNERS-TRANSITION.asc`.
`RELEASE-SIGNERS` lists the old key with the status `retired` (its public key stays in `RELEASE-SIGNERS.asc`) and the
new keys with the status `release`; `verify-tag.sh` then refuses the tag unless the statement is there, signed by the
retired key, and names exactly the release keys; a retired key signs no tag. At release 0.4.0 the old key was `D7680C0A98097814BEA0D39041CF37DDAE6B3873` and the new keys were the two of section 5, in ascending order; for a later change, check each against `gpg --fingerprint` before signing. `DATE` is the day, `YYYY-MM-DD`:

```sh
printf 'requisition-release-openpgp-transition/v1\nretired %s\nnew %s\nnew %s\ndate %s\n' \
    D7680C0A98097814BEA0D39041CF37DDAE6B3873 \
    C771A5665D5CF034B41C088F30B6E419A791420A \
    EB19574E7D29DA1CFF689BF0E134CB4A761F7132 \
    DATE > RELEASE-SIGNERS-TRANSITION
gpg --armor --local-user 'D7680C0A98097814BEA0D39041CF37DDAE6B3873!' --detach-sign \
    --output RELEASE-SIGNERS-TRANSITION.asc RELEASE-SIGNERS-TRANSITION
.github/release/verify-tag.sh --retired-signer D7680C0A98097814BEA0D39041CF37DDAE6B3873 vV V
```

The last line runs after the commit and the tag of section 2, and must print `verify-tag: PASS`. A later change of
tag keys repeats this section with the keys of that day (one `new` line per key, in ascending order). When both
hardware keys are replaced, `RELEASE-SIGNERS` lists both with the status `retired`: one of them signs the statement and
is the one on its `retired` line (`verify-tag.sh` accepts several retired keys; a retired key signs no tag).

Commit both files with `RELEASE-SIGNERS` and `RELEASE-SIGNERS.asc`, and set `RELEASE_OPENPGP_FPRS` to the new keys. A
user who trusted the old key checks the new ones with `verify-tag.sh --retired-signer
D7680C0A98097814BEA0D39041CF37DDAE6B3873`.

## 9. Revoking the release key with the standby key

If the release key is lost or exposed, the standby key signs a statement that revokes it:
`RELEASE-KEY-REVOCATION.json` (format `requisition-release-key-revocation/v1`) with its signature
`RELEASE-KEY-REVOCATION.mldsa87.json`. It verifies against the key file of the last release, which lists the revoked
key with the status `release` and the standby key with the status `standby`; given with it, the checks refuse a tag or
a digest list signed by the revoked key. `STANDBY_KEY` is the standby key's alias or key id, `STANDBY_SHA256` its
`key_sha256` in `RELEASE-KEYS.json`, `DATE` the day; the commands run with the administrator sign-in of the standby
key's account:

```sh
python3 -I "$T/.github/release/wrap_release_signature.py" revocation --keys RELEASE-KEYS.json \
    --revoked-key-sha256 e3a5a8901d97f2b6e7f4d8c9d3e56ea2ce254c6bd6415a556b9bfdabd77f98f2 \
    --standby-key-sha256 STANDBY_SHA256 \
    --date DATE > RELEASE-KEY-REVOCATION.json
aws kms sign --key-id STANDBY_KEY --signing-algorithm ML_DSA_SHAKE_256 --message-type RAW \
    --message fileb://RELEASE-KEY-REVOCATION.json --output text --query Signature | base64 -d > revocation.sig
python3 -I "$T/.github/release/wrap_release_signature.py" wrap-revocation --statement RELEASE-KEY-REVOCATION.json \
    --raw-signature revocation.sig > RELEASE-KEY-REVOCATION.mldsa87.json
python3 -I "$T/.github/release/verify_release_sums.py" --mldsa "$T/bin/vendor/mldsa.py" --keys RELEASE-KEYS.json \
    --revocation RELEASE-KEY-REVOCATION.json --revocation-signature RELEASE-KEY-REVOCATION.mldsa87.json \
    --expect-standby-key STANDBY_SHA256
```

The check must print `PASS: ...`. Publish both files, with the key file they were checked against, where users look for
release keys (the GitHub release notes and the organisation's profile); then section 7's last paragraph.
