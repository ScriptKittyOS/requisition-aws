# Releasing requisition-aws

A release is published by the workflow `.github/workflows/release.yml`, never from a laptop. It starts when a signed
tag `vV` is pushed, and it publishes only files whose SHA-256 equals the digests committed, and signed, before the
tag. The workflow's build job holds no secret; its publish job runs only after the required reviewer approves it in
the GitHub environment `release`. How a user checks the result: `SECURITY.md`, "Verify this release".

The trust root is held outside the repository: the variables `RELEASE_OPENPGP_FPRS` (the accepted OpenPGP
fingerprints, separated by spaces) and `RELEASE_MLDSA87_KEY_SHA256` (the SHA-256 of the ML-DSA-87 release key) of the
environment `release`, set by the owner (Settings, Environments, `release`, Environment variables), together with the
required reviewer. Before it writes anything, the publish job checks that the tag is signed by one of those OpenPGP
keys and that `RELEASE-SIGNERS` lists exactly them, and that `RELEASE-SHA256SUMS` is signed by that ML-DSA-87 key and
that `RELEASE-KEYS.json` lists exactly it; any difference fails the job. The signatures and the key files in the
repository are checked against those values, never trusted alone. The workflow that runs is the one at the tag, so a
tag whose workflow leaves that check out is stopped only by the reviewer: approve only a run of the reviewed workflow
(section 3).

`V` below is the version to publish, already set in `version` in `pyproject.toml` in the commit to release.

## 1. Build the reviewed files and record their digests

From a clean checkout of the commit to release (the same scripts the workflow runs):

```sh
.github/release/build.sh HEAD ../release-out          # uv 0.10.8; the wheel and the source distribution
python3 -I .github/release/offline_bundle.py V ../release-out/requisition_aws-V-py3-none-any.whl ../release-out
(cd ../release-out && sha256sum -- * | LC_ALL=C sort -k2) > RELEASE-SHA256SUMS
```

Review those files (unpack each, check what the registry will show), then sign the list with the ML-DSA-87 release
key. Any ML-DSA-87 signer works; both of these make the pure signature with the empty context:

```sh
openssl pkeyutl -sign -rawin -inkey RELEASE-KEY.pem -in RELEASE-SHA256SUMS -out sums.sig      # OpenSSL 3.5+
# or: aws kms sign --key-id KEY --signing-algorithm ML_DSA_SHAKE_256 --message-type RAW \
#       --message fileb://RELEASE-SHA256SUMS --output text --query Signature | base64 -d > sums.sig
python3 -I .github/release/wrap_release_signature.py wrap --sums RELEASE-SHA256SUMS \
    --public-key RELEASE-KEY.pub.der --raw-signature sums.sig > RELEASE-SHA256SUMS.mldsa87.json
```

Commit `RELEASE-SHA256SUMS` and `RELEASE-SHA256SUMS.mldsa87.json` (and, the first time, the release keys in
`RELEASE-KEYS.json`, `RELEASE-SIGNERS` and `RELEASE-SIGNERS.asc`; a key with the status `test` is refused by the
workflow).

## 2. The signed tag

```sh
git tag -s vV -m "requisition-aws V"
git verify-tag vV
.github/release/verify-tag.sh vV V
```

The tag must be an annotated tag signed by a key that `RELEASE-SIGNERS` lists with the status `release`.

## 3. Push, then approve

Push the commit and the tag. The build job checks the tag, the signature on `RELEASE-SHA256SUMS`, runs the tests,
rebuilds every file from the tag and compares it with `RELEASE-SHA256SUMS`; its summary shows the digests. Approve
the `release` environment only when all of these hold:

- the build job passed and its summary shows the digests you committed;
- the run is of the tag and the commit you made, and its `.github/workflows/release.yml` is the reviewed one;
- `RELEASE-SIGNERS`, `RELEASE-SIGNERS.asc` and `RELEASE-KEYS.json` are those of the last release, or the release keys
  were changed on purpose and the environment's two variables were changed to the new keys for this release.

The publish job then runs these steps, in this order:

1. it checks the release keys against the environment's variables, then compares the files again with
   `RELEASE-SHA256SUMS`: nothing is public yet, and a failure here publishes nothing;
2. it attests the files (SLSA build provenance): from here on, what a step wrote stays written;
3. it publishes the wheel and the source distribution to PyPI by trusted publishing, with PEP 740 attestations;
4. it creates the GitHub release with every file, the signed digest list, the key file, the bill of materials and the
   attestation bundle; its notes name the values of the two variables.

A failure in step 2 or 3 leaves what was written before it stopped (the attestation; in step 3, any file PyPI had
accepted). A failure in step 4 leaves the version on PyPI without its GitHub release. In every case fix the cause in a new commit, rebuild and re-sign the digests, and tag
a new version: a pushed tag is never moved, and PyPI never takes a file name again, even after a deletion.

## 4. After the release, on PyPI (`requisition-aws`)

```sh
curl -s https://pypi.org/pypi/requisition-aws/V/json \
  | python3 -I -c 'import json, sys; [print(u["digests"]["sha256"] + "  " + u["filename"]) for u in json.load(sys.stdin)["urls"]]'
```

Expected: exactly the two PyPI lines of `RELEASE-SHA256SUMS` (the offline bundles are on the GitHub release only).

Then the checks of `SECURITY.md`, "Verify this release", on the published files.
