# Test case files for the release tag's ML-DSA-87 signature and the revocation by the standby key

Made once with the four ML-DSA-87 test keys of `../mldsa-v2/` and its attacker case (OpenSSL 3.5.9, `openssl pkeyutl
-sign -rawin`; T1 retired, T2 new, T3 standby, T4 the attacker's), and two OpenPGP test keys made for them (ECDSA
P-384 and Ed25519, `gpg --quick-gen-key`). No private key was kept in this repository.

| File | What it is |
|---|---|
| `repo/` | the files of the release tag test repository's one commit; `../../test-release-scripts.sh` builds that commit again, byte for byte (author and committer `Release Test <release-test@example.invalid>`, 2026-12-04T00:00:00Z, message `release tag test commit`), and `commit` holds its id |
| `commit` | the id of that commit, as a text file; the test script checks that the commit it builds again has this id |
| `v1.0.0.tag`, `v1.0.1.tag` | two annotated tag objects on that commit, as `git cat-file tag` prints them: v1.0.0 signed with the OpenPGP ECDSA P-384 key, v1.0.1 with the Ed25519 key (`repo/RELEASE-SIGNERS` lists both) |
| `v1.0.0/`, `v1.0.1/` | each tag's statement `RELEASE-TAG.json` (`requisition-release-tag/v1`), signed by T2 |
| `v1.0.0-T1/`, `v1.0.0-T3/`, `v1.0.0-T4/` | v1.0.0's statement signed by T1, T3 and T4 |
| `malformed-tag/` | statements of a wrong form or naming other objects, each signed by T2: another format, a member more, a member less, a commit in upper-case hex, another commit, another tree, another SHA-384, a SHA-256 in its place, another tag object, the members in another order, another tree_sha384, tree_sha384 in upper-case hex, no tree_sha384 (the member set before tree_sha384 was added) |
| `revocation/` | `RELEASE-KEY-REVOCATION.json` (`requisition-release-key-revocation/v1`): T3 revokes T2, signed by T3; and, each signed by T3, statements that revoke T1 (retired), T4 (not listed) or T3 itself, a date that does not exist, a member more, another format |
| `renamed/` | the statement of `v1.0.9`, a second ref to v1.0.0's tag object (whose own name is v1.0.0), signed by T2 |
| `forged/` | `v1.0.3.tag`, a tag object that says `type commit` but names v1.0.1's tag object (written with `git hash-object`), and its statement (its `commit` member is that tag object's id), signed by T2 |
| `standby-transition/` | the transition statement of `../mldsa-v2/` (T1 names T2), signed by T3 |

The statements were derived with plain git, apart from the checkers, and `wrap_release_signature.py tag-statement`
writes the same bytes (a case of the test script). `renamed/` and `forged/`, made later the same way, are
statements that a checker without its tag-name and target-type checks would accept.

Every statement names `tree_sha384`, the `requisition-tree-sha384/v1` digest of the commit's files (RELEASING.md,
section 2), derived for the case files from `git ls-tree -r -z` and `git cat-file blob` of each file, apart from the
checkers' `git cat-file --batch`. For the test repository's commit it is
`58d65887ea154ae881333492edaaf26000cfcc138812c5a1ba3e54a31316459d7633acffe3de45dc46cd15522faaa036`. The statements
of the tags and the signatures were made again when the member was added; the repository, the tag objects and the
revocation cases are unchanged.
