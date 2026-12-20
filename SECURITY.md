# Security

## Reporting a vulnerability

Report a suspected vulnerability privately, through GitHub's private vulnerability reporting: open the Security tab of
this repository and choose "Report a vulnerability". Do not open a public issue for a suspected vulnerability.

Please include:

- the version, or the commit, you used;
- what you ran;
- what you expected;
- what happened.

You get a first answer within 14 days. A fix is released as a new version, and the entry of that version in
[`CHANGELOG.md`](CHANGELOG.md) names the change. The reporter is credited in that entry unless they ask not to be.

Fixes are made for the newest release only; the newest version is the first heading of [`CHANGELOG.md`](CHANGELOG.md).

Ordinary bugs and questions go to the repository's issues, as [`CONTRIBUTING.md`](CONTRIBUTING.md) describes.

## Records of version 1

Records of version 1 (ML-DSA-87 and ECDSA P-384 signature lines, judged under `--floor nss` or `--floor commercial`) and
the cutover instant `--pq-required-from` are read by the offline verifier kit's receipt verifier from its release 0.4.0
(`verifier/verify_receipt.py` and the Hex package `requisition_receipt_verifier`); its release 0.3.0 answers usage (exit
2) on a record of version 1. This package's verifiers (`bin/verify_offline.py`, `bin/verify_chain.py`, `KeyRegistry`) do
not read records of version 1 in release 0.4.0. From release 0.5.0, `bin/verify_offline.py` (with `--floor`, through
`bin/lab-verify`) and `bin/verify_chain.py` (with `--registry-v1` and `--floor`) read them with the kit's verdict and
the kit's codes, measured on every case of `tests/vectors/record_v1_reader_vectors.v1.json`; no signer set applies to a
record of version 1, so a pass rests on the key file of version 1 you give. `bin/verify_chain.py` also refuses a row
of version 1 whose seat (an approval it names, or the enrolment of that approval's key) is a record of version 0 or is
not in the chain (`seat_record_version_0`, `seat_record_absent`); who the seats are is not re-derived. `KeyRegistry` and
the gate still read version 0 only, and refuse a record of version 1.

`VERSIONS` maps every version published before this release to the source commit and tree it was made from, and says
which are not traceable. A tree cannot name its own commit, so this release's own rows are added by the next one.

## Verify this release

Every release of requisition-aws is built by the workflow `.github/workflows/release.yml` from a signed tag. The
release files listed in `RELEASE-SHA256SUMS` (the wheel, the source distribution and the two offline bundles) are
published only when each one is byte for byte the file that was reviewed before the tag. The bill of materials and the
attestation bundle are written by the workflow when it releases, so they have no reviewed digest: the attestation
(step 5) covers the release files and the bill of materials. These steps check that, from the outside. Each step names
the files it needs; all of them are attached to the GitHub release
(`https://github.com/ScriptKittyOS/requisition-aws/releases/tag/v0.5.1`). The examples are for 0.5.1.

What the release holds:

| File | What it is |
|---|---|
| `requisition_aws-0.5.1-py3-none-any.whl`, `requisition_aws-0.5.1.tar.gz` | the release files |
| `RELEASE-SHA256SUMS`, `RELEASE-SHA384SUMS` | the SHA-256 and the SHA-384 of each release file, as reviewed (also in the repository at the tag) |
| `RELEASE-SHA256SUMS.mldsa87.json`, `RELEASE-SHA384SUMS.mldsa87.json` | the ML-DSA-87 signature of each list by the release key |
| `RELEASE-KEY-TRANSITION.json`, `RELEASE-KEY-TRANSITION.mldsa87.json` | the statement, signed by the earlier release key, that names the release key (step 8) |
| `RELEASE-TAG.json`, `RELEASE-TAG.mldsa87.json` | the statement that names the release tag, its commit, its tree and the SHA-384 of its files, and its ML-DSA-87 signature by the release key (step 1) |
| `RELEASE-KEYS.json` | the release's ML-DSA-87 public keys: the release key, the earlier key with the status `retired`, and the standby key with the status `standby` |
| `requisition_aws-0.5.1-offline-linux_x86_64.tar.gz`, `requisition_aws-0.5.1-offline-linux_aarch64.tar.gz` | the offline bundles: the wheel, every dependency wheel and a requirements.txt pinning each by SHA-256 (README.md, "Install") |
| `requisition_aws-0.5.1.cdx.json` | the software bill of materials (CycloneDX 1.5) |
| `v0.5.1.provenance.sigstore.json` | the build provenance attestation (SLSA v1, Sigstore bundle) |
| `CHECKERS.sha256` | the manifest of the checker files the publish job ran, with the SHA-256 of each (its own SHA-256 is in the release notes and on the company's domain) |
| `ALL-ASSETS.sha256` | the SHA-256 of every file attached to the release |

The ML-DSA-87 release key, from 2026-12-03, has this SHA-256 (of its raw 2,592-byte public key):

    e3a5a8901d97f2b6e7f4d8c9d3e56ea2ce254c6bd6415a556b9bfdabd77f98f2

The same value is printed in the notes of each GitHub release (the workflow writes there the value its `release`
environment holds, outside the repository) and on the profile of the project's GitHub organisation
(`https://github.com/ScriptKittyOS`). A value read from the same place as the release proves only that the two agree:
compare the three, or use the value you recorded at an earlier release. `RELEASE-KEYS.json` at the tag lists the release
keys; `RELEASE-SIGNERS` lists the OpenPGP keys that sign the tags, with the status `release`, and the retired one, which
signs none (the classical second line, step 4), and the steps below take their fingerprints, obtained the same way, as
`OPENPGP_FPRS` (40 hexadecimal digits each).

The registries' own signatures and attestations (npm, PyPI, Hex) are made with the registries' keys, not with the
release key: they are not the check to rely on. Steps 1 and 2 are.

Outside GitHub, the same values (the release key's SHA-256, the OpenPGP fingerprints and the checker's SHA-256 of
step 0) are published at `https://scriptkittyos.com/.well-known/release-keys.txt`, on the company's own domain over
HTTPS, and each OpenPGP release key can be fetched by its fingerprint from `https://keys.openpgp.org`. The release
notes, this file and the organisation profile are all edited through the same GitHub account; the domain is not. When
the places disagree, trust none of them.

Take the release key's value from two places that agree: the key listed in `RELEASE-KEYS.json` at the signed tag, and the
value at `https://scriptkittyos.com/.well-known/release-keys.txt`. If the two differ, trust neither and stop.

Some release files are made with the release key only when a version is released (RELEASING.md sections 1, 2 and 6):
`RELEASE-SHA256SUMS`, `RELEASE-SHA384SUMS` and their signatures, the tag statement `RELEASE-TAG.json` and its
signature, and, when the release key changed, `RELEASE-KEY-TRANSITION.json` and its signature. They are attached to
that version's GitHub release, and the digest lists and the transition statement are in the repository at its tag.
Between releases the default branch can hold an earlier release's lists, or none: check a release at its tag, never
at the default branch.

### 0. The checker

Steps 1, 2 and the other ML-DSA-87 steps run the checker of the offline verifier kit
(`https://github.com/ScriptKittyOS/Requisition-Offline-Verifier`), `verifier/verify_release_sums.py` (one
standard-library Python file, short enough to read before you run it), with the ML-DSA-87 verifier it pins by its
SHA-256 (`verifier/vendor/mldsa.py`); step 4 runs its `.github/release/verify-tag.sh`. Do not take them from the release
you are checking: a release whose checker was changed would pass its own check. `<kit>` is a copy you checked at an
earlier release, or a new clone of the kit whose two files you compare, before you run anything, with the SHA-256 values
published outside the release: in the notes of the kit's GitHub release (its publish job prints there the SHA-256 of
`verifier/verify_release_sums.py` and the SHA-256 of the manifest `CHECKERS.sha256`, which lists the SHA-256 of
`verify-tag.sh`; it has checked both against the manifest pinned by its release environment) and on the company's
domain, which lists both files (above). For this release:

```sh
echo "9e87a5c158e6e3fcc3b6f3c7094244e7127ed57ac5d3fd69036a8fad28f5c1df  <kit>/verifier/verify_release_sums.py" | sha256sum --strict -c
echo "9661f391438553d758b3f304b13c8ff58497c4cbd6beb316f71d1efd4677c74f  <kit>/.github/release/verify-tag.sh" | sha256sum --strict -c
```

Each line must print `OK`. Offline.

### 1. The tag's post-quantum signature (ML-DSA-87)

The release tag is signed twice; this signature is the one that counts. The release key signs, with ML-DSA-87
(FIPS 204, the pure form, empty context), the statement `RELEASE-TAG.json`: it names the tag, the tag object's id and
the SHA-384 of its content, the commit the tag names, that commit's tree, and `tree_sha384`, the SHA-384 of every
file of that commit (requisition-tree-sha384/v1, defined in RELEASING.md section 2: one record per file, its mode, its
path and the SHA-384 of its bytes, sorted by path). The checker derives the statement again from your clone of the tag,
reading each file's bytes as the clone's git objects hold them (what `git checkout` writes), and refuses the file unless
it is the same, byte for byte. It reads git's objects, not the files in the clone's folder: a file edited there after
the checkout is not covered, which is why the two lines after the clone check that the folder is at the tag's commit
and holds that commit's files and no others.
The checker also refuses a clone that holds a ref under `refs/replace/`, a grafts file or a shallow history (a
clone made with `--depth`), in which git would show other objects or another history than the objects hold. `<repo>` is a clone of this repository at the tag you check, and `<kit>` the kit's checker, checked in step 0. In the folder that holds
`RELEASE-TAG.json`, `RELEASE-TAG.mldsa87.json` and `RELEASE-KEYS.json` from the release:

```sh
git clone https://github.com/ScriptKittyOS/requisition-aws <repo> && git -C <repo> checkout v0.5.1
test "$(git -C <repo> rev-parse HEAD)" = "$(git -C <repo> rev-parse 'v0.5.1^{commit}')"
git -C <repo> status --porcelain --untracked-files=all --ignored | (! grep .)
python3 -I <kit>/verifier/verify_release_sums.py --mldsa <kit>/verifier/vendor/mldsa.py --keys RELEASE-KEYS.json \
    --tag-statement RELEASE-TAG.json --tag-signature RELEASE-TAG.mldsa87.json --tag v0.5.1 --repository <repo> \
    --expect-key e3a5a8901d97f2b6e7f4d8c9d3e56ea2ce254c6bd6415a556b9bfdabd77f98f2
```

The second line compares the commit the clone's folder is at (`HEAD`) with the tag's; its exit status is 1 when they
differ. The third must print nothing: it lists each file of the clone's folder that is edited, deleted, not tracked by
git, or ignored by git (`.gitignore`, `.git/info/exclude` or your own `core.excludesFile`), and its exit status is 1
when there is one. Both rely on the clone's git folder (`.git`) being as `git clone` made it: a flag written into its
index, such as `git update-index --assume-unchanged`, hides an edited file from the third. The last must print
`PASS: ...` and name the key above; then use the files of that clone. The repository holds the same signature file as a git note on the
tag object (`git -C <repo> fetch origin refs/notes/release-mldsa87:refs/notes/release-mldsa87`, then
`git -C <repo> notes --ref=release-mldsa87 show v0.5.1`). git names the commit and its tree by object ids it computes
with SHA-1; the statement does not rest on them alone: the tag object is named by the SHA-384 of its content, and the
files by `tree_sha384`, computed from their bytes as git's objects hold them. A retired or standby key's
signature on a tag is refused. Offline once cloned.

### 2. The post-quantum signature on the digests (ML-DSA-87)

`RELEASE-SHA256SUMS` and `RELEASE-SHA384SUMS` are each signed with ML-DSA-87 (FIPS 204, the pure form, empty context)
by the release key before the tag is made. In the folder that holds the downloaded release files, the two lists,
their two `.mldsa87.json` signatures and `RELEASE-KEYS.json`, check both with the kit's checker.
`<kit>` is the kit's checker, checked in step 0:

```sh
python3 -I <kit>/verifier/verify_release_sums.py --mldsa <kit>/verifier/vendor/mldsa.py --keys RELEASE-KEYS.json \
    --sums RELEASE-SHA384SUMS --signature RELEASE-SHA384SUMS.mldsa87.json \
    --expect-key e3a5a8901d97f2b6e7f4d8c9d3e56ea2ce254c6bd6415a556b9bfdabd77f98f2
python3 -I <kit>/verifier/verify_release_sums.py --mldsa <kit>/verifier/vendor/mldsa.py --keys RELEASE-KEYS.json \
    --sums RELEASE-SHA256SUMS --signature RELEASE-SHA256SUMS.mldsa87.json \
    --expect-key e3a5a8901d97f2b6e7f4d8c9d3e56ea2ce254c6bd6415a556b9bfdabd77f98f2
```

Each must print `PASS: ...` and name the key above. Offline (standard library Python and the vendored pure-Python ML-DSA
verifier, which the script refuses unless its SHA-256 is the pinned one). `--expect-key` is what ties the lists to the
release key. The statuses in `RELEASE-KEYS.json` (a `retired` key accepted only on the digest lists the file names for
it, a `standby` key never, a `test` key only with `--allow-test-keys`, which the release workflow never gives) are read
from a file that comes with the release: they bind only when that file is the one at a tag you checked (step 1), or when
the release key is pinned, as here.

### 3. The digests

In the folder of step 2, now that both lists are known to be the reviewed ones:

```sh
sha384sum --strict -c RELEASE-SHA384SUMS
sha256sum --strict -c RELEASE-SHA256SUMS
```

Every line must say `OK`. Offline.

### 4. The tag's classical signature (OpenPGP)

```sh
git clone https://github.com/ScriptKittyOS/requisition-aws && cd requisition-aws && git checkout v0.5.1
<kit>/.github/release/verify-tag.sh --release-signers "OPENPGP_FPRS" v0.5.1 0.5.1
```

`<kit>` is the copy of step 0, by its full path (the lines run in the clone; `verify-tag.sh` is the same file in the kit
and in this repository). It must print `verify-tag: PASS`: it makes the check the workflow's publish job makes, in a
new, empty keyring of its own, into which it imports the tag's `RELEASE-SIGNERS.asc` and which it removes when it ends;
your own keyring is neither read nor changed. Do not import `RELEASE-SIGNERS.asc` into your own keyring: its keys come
with the release you are checking, and once imported they would be trusted by every later `git verify-tag` and `git
verify-commit` on your machine. The fingerprints in `OPENPGP_FPRS` are the ones obtained outside the release (above),
never read from it. The two hardware keys carry the user id of their holder, not the company's name: the fingerprint is
what you compare. It checks: an annotated tag on the commit checked out, signed by one of the keys `OPENPGP_FPRS` names
(one or more, separated by spaces; any one of them may sign), and `RELEASE-SIGNERS` at the tag lists exactly those keys,
each with the status `release`. Offline once cloned. This OpenPGP signature is the classical second line (Ed25519 or
ECDSA P-384, no post-quantum algorithm); step 1 is the first. A signature by a key that has expired since is accepted
when it is dated before the expiry; that date is set by the signer. When the tag keys changed at this release,
`RELEASE-SIGNERS` lists the old keys with the status `retired`, and `RELEASE-SIGNERS-TRANSITION`, signed by one of them
(the one on its `retired` line), names the new ones; if you trusted the old key, add `--retired-signer` and its
fingerprint to the `verify-tag.sh` line: it then requires that statement, signed by that key.

### 5. The build provenance (GitHub artifact attestation)

The publishing job attests every release file. With the GitHub CLI:

```sh
gh attestation verify requisition_aws-0.5.1.tar.gz --repo ScriptKittyOS/requisition-aws \
    --signer-workflow ScriptKittyOS/requisition-aws/.github/workflows/release.yml \
    --source-ref refs/tags/v0.5.1 --deny-self-hosted-runners
```

This asks GitHub for the attestation. To check it offline, fetch the trusted root once
(`gh attestation trusted-root > trusted_root.jsonl`) and give the bundle attached to the release:

```sh
gh attestation verify requisition_aws-0.5.1.tar.gz --repo ScriptKittyOS/requisition-aws --bundle v0.5.1.provenance.sigstore.json \
    --custom-trusted-root trusted_root.jsonl --signer-workflow ScriptKittyOS/requisition-aws/.github/workflows/release.yml
```

The attestation states that the file was built by that workflow, from that tag, on a GitHub-hosted runner (SLSA v1.0
Build Level 2, as GitHub describes its artifact attestations).

### 6. Build it yourself

The build is reproducible: the same tag and the pinned tools give the same bytes.

```sh
git clone https://github.com/ScriptKittyOS/requisition-aws && cd requisition-aws && git checkout v0.5.1
# the uv that .github/release/uv-requirements.txt pins at this tag, on PATH (for example:
#   python3 -m pip install --require-hashes -r .github/release/uv-requirements.txt)
.github/release/build.sh v0.5.1 ../rebuilt
python3 -I .github/release/offline_bundle.py 0.5.1 ../rebuilt/requisition_aws-0.5.1-py3-none-any.whl ../rebuilt
.github/release/check-sums.sh RELEASE-SHA256SUMS ../rebuilt
```

`build.sh` writes the wheel and the source distribution; `offline_bundle.py` writes the two offline bundles from that
wheel and the dependency wheels, each downloaded from the URL `uv.lock` names and refused unless its SHA-256 is the one
`uv.lock` gives (`--wheel-dir DIR` reads them from a folder instead). `check-sums.sh` must print `PASS`: the folder
holds exactly the four files `RELEASE-SHA256SUMS` lists, each with the reviewed SHA-256.

### 7. The files on PyPI

PyPI serves the wheel and the source distribution (the offline bundles are on the GitHub release only). The digests
PyPI lists must be their lines in `RELEASE-SHA256SUMS` (no output means they are):

```sh
curl -s https://pypi.org/pypi/requisition-aws/0.5.1/json   | python3 -I -c 'import json, sys; [print(u["digests"]["sha256"] + "  " + u["filename"]) for u in json.load(sys.stdin)["urls"]]'   | sort -k2 | diff - <(grep -v offline RELEASE-SHA256SUMS | sort -k2)
```

Each file also carries a PEP 740 attestation made at upload by the release workflow: its page on PyPI shows it under
"Provenance", and `https://pypi.org/integrity/requisition-aws/0.5.1/<file name>/provenance` returns it.
### 8. If you trusted the earlier release key

The earlier ML-DSA-87 release key (retired), SHA-256 `f9f126a107bf1be822f4c5be069ddbd5778b421e25ba4c7619293348c153ec3e`,
signed once a statement naming the release key: `RELEASE-KEY-TRANSITION.json`, attached to the release and in the
repository at the tag. If you recorded the earlier key, check the statement with it, in the folder of step 2:

```sh
python3 -I <kit>/verifier/verify_release_sums.py --mldsa <kit>/verifier/vendor/mldsa.py --keys RELEASE-KEYS.json \
    --transition RELEASE-KEY-TRANSITION.json --transition-signature RELEASE-KEY-TRANSITION.mldsa87.json \
    --expect-retired-key f9f126a107bf1be822f4c5be069ddbd5778b421e25ba4c7619293348c153ec3e \
    --expect-key e3a5a8901d97f2b6e7f4d8c9d3e56ea2ce254c6bd6415a556b9bfdabd77f98f2
```

It must print `PASS: ...` ending in `it names the new release key`, the release key's SHA-256 given above in full, and
the date. Then check each new
release with the release key pinned (step 2), not with the earlier key: which digest lists the earlier key signed
before is written in `RELEASE-KEYS.json`, which comes with the release, so its `retired` status holds only when that
file is the one at a tag you checked (step 1). Given a digest list and this statement together, the checker requires
the list to be signed by the key the statement names.

### 9. If the release key is revoked

If the release key is ever lost or exposed, the standby release key (listed in `RELEASE-KEYS.json` with the status
`standby`) signs a statement that revokes it: `RELEASE-KEY-REVOCATION.json`, with its signature
`RELEASE-KEY-REVOCATION.mldsa87.json`, published with the release notes. Check it against the `RELEASE-KEYS.json` of
the last release you checked, with the standby key's `key_sha256` from that file as `STANDBY_KEY_SHA256`:

```text
python3 -I <kit>/verifier/verify_release_sums.py --mldsa <kit>/verifier/vendor/mldsa.py --keys RELEASE-KEYS.json \
    --revocation RELEASE-KEY-REVOCATION.json --revocation-signature RELEASE-KEY-REVOCATION.mldsa87.json \
    --expect-standby-key STANDBY_KEY_SHA256
```

Given beside a tag or a digest list, the revocation makes the checker refuse the revoked key's signature on them.
