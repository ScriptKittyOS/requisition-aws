# Changelog

## 0.5.1

The conformance corpus is corrected: its `needs` marks (`tests/vectors/conformance/`, the byte copy of the offline
verifier kit's release 0.5.1; `tests/conformance_run.py` is the kit's runner of the same release). Release 0.5.0 marked
219 rows `needs: ["mldsa87"]` by hand. Run without ML-DSA-87, the Python receipt verifier answers 166 of them usage,
`mldsa87_unavailable_in_runtime`, and the other 53 as their rows say (42 rows of class `V1D` and 11 of class `LK`);
those 53 marks are removed, none was added, so 166 rows carry the mark now. The mark says that the reference verifier reaches the row's expected answer only after its ML-DSA-87 step: of the 166 rows, 52 expect a pass and 114 a refusal (66 `lab_authority_group_inconsistent`, 22 `lab_record_family_unsupported`, 6 `signature_invalid`, 4 `checkpoint_key_fork`, 4 `checkpoint_no_trusted_signature`, 4 `checkpoint_transition_unendorsed`, 3 `signature_malformed`, 2 `key_revoked`, 1 `line_algorithm_unknown`, 1 `pq_missing` and 1 `required_line_missing`), and most of these refusals are not about the ML-DSA-87 signature itself; a verifier without ML-DSA-87 must answer usage, `mldsa87_unavailable_in_runtime`, on all 166, so the order of the checks is part of the rule. The `note` of 14 rows of the corpus no longer begins with an internal label (the corpus is the kit's); no id, input or expected answer changed. Comments, tests and docs of this repository no longer carry the labels of the review that found a case, and the tests that scan the tracked files refuse such a label and read a file that is not UTF-8 instead of skipping it. Two things keep one, unchanged in this release: `tests/fixtures/verify_receipt_r4/verify_receipt.py`, a byte copy of a Requisition file that the label census does not read (its list of exempt files names it), in one comment; and the name of the script `deploy/gateway/g12-change-set.sh`, with the names it gives its outputs (`g12-change-set-out`, `template.g12.yaml`, `template.g12.diff`, `template.before-g12.yaml`, change sets `reqdemo-g12-<time>`), the word `g12` in the two lines it adds to its log of AWS writes, and the texts that name the script. In the corpus's `codes.json`, the meaning of `signed_payload_unreadable` named the wrong code for the receipt verifiers and lab-verify in 0.5.0 (`signed_instant_unreadable`; on a record signed with Ed25519 whose signed bytes the reading rule does not read, they answer `signed_occurred_at_unreadable`); it is corrected, and no row and no answer changed. The conformance corpus still holds 2,744 cases. No expected answer of a row changed.
Except for the demos' module `requisition_aws/demo_flow.py` (the first fault below), no check, no answer and no code
path of the package changed: its other Python files, compared as syntax trees with their strings set aside, are the
same. The text of these five messages no longer carries a review label: the refusal of
`requisition_aws/gate.py` when no key file is pinned now reads `no pinned key file: an unverified record is never
remembered; refused` (a label in parentheses after "remembered" is removed); the description of the command
`python -m requisition_aws.catalog` reads `Clear the interceptor's catalog marks (the operator's command).` (a label
before "catalog marks" is removed); the single-instance notice of `requisition_aws/store.py`, which the store's and
the Strands hook's warnings print, and the store's refusal to start without `REQUISITION_ALLOW_SINGLE_INSTANCE_STORE`
say `the rollback memory is per instance` (a label in parentheses after "rollback memory" is removed); and
`deploy/gateway/g12-change-set.sh` refuses with `refused: the template already carries this change` (it named the
change by two labels). One text of data changed the same way: the `note` member of
`deploy/registration/aws_demo_v2.INCOMPLETE.json`, the incomplete registration payload of the demo's tool at
`schema_version` 2 that `deploy/registration/fill_gateway_digest.py` completes, now begins with `payments.refund_send at
schema_version 2` (a label before it is removed). Comments and docstrings were reworded the same way. Comments
that were wrong in 0.5.0 about what `deploy/gateway/g12-change-set.sh` does are corrected: it writes the changed template
back to `$TEMPLATE` only with `--go --execute` (its header said with `--go`); without `--go` it writes the patched
template and its diff to a local folder (`tests/test_gateway_change_set.py` said that it writes nothing); and the Lambda
permission in its change set only adds an allow, so by itself it does not restrict who can invoke the interceptor (the
same test file said that invoke is restricted to the Gateway); and a test of this repository runs the script without
`--go`, with a stand-in for `aws` (its header said that nothing in this repository runs it). The runner, told `--without mldsa87`,
expects the held-state file of every marked row that has a held-state input as the relying party started with it,
whether or not the row names `held_after`. A correction to the 0.5.0 entry below: of the 2,369 rows of 0.4.0, two did change
(compared by script: none removed, 375 added, 2 changed): `c10-offline-pass-writes` and `c10-receipt-pass-writes` now
also expect the held log keys (`log_keys`) in `held_after`; the other 2,367 are unchanged.
A correction to the 0.3.0 entry below: it says the offline verifiers answer one set of rules shared with every public
verifier of Requisition's records; that set is the rules of the offline verifier kit's verifiers and of the
`requisition-aws` and `requisition-ts` packages, which the conformance corpus pins, and `README.md` now says so of the
code table.

Release 0.5.0 has these faults, corrected here:

- The demos' check without a network refused good records. `demo/run_airgap.py`, `demo/run_demo.py --airgap` and step 4
  of `demo/rehearse.sh` run `bin/verify_offline.py` in a container, and did not tell it to accept the signers `dev` and
  `kms`, as the same check outside the container does. So every record signed by a development key was refused there.
  Both checks now take the two signers from one constant, and a test compares the two command lines flag by flag.
- The interceptor demo refused the approved call. `demo/run_interceptor_local.py` (step 2 of `demo/rehearse.sh`) used
  the interceptor's default, which accepts the signer `kms` alone, so with a server that signs with a development key
  every record was refused, `signer_not_accepted`. The demo now accepts `dev` and `kms`, and its transcript says so; when
  `REQUISITION_ACCEPT_SIGNERS` is set, that value is used. The interceptor's default is unchanged: `kms` alone.
- The interceptor demo reported success (exit 0) whenever the records it had received verified, even when the approved
  call was refused. It now exits 1, and its transcript says why, when the approved call is not passed on or when a call
  is passed on without an approval of its own.
- No test that runs by default showed either of the first two faults (the test of the container runs only when asked
  for, and needs docker). Now one test runs the interceptor demo to its end, and one runs steps 1 to 3 of
  `demo/rehearse.sh`, both against the tests' stand-in for the server.
- The commands given for two demos did not run as written: the commands for `demo/run_demo.py` in `README.md` did not
  set `REQUISITION_LAB_KEY_FILE`, and the text at the head of `demo/run_interceptor_local.py` named neither that variable
  nor `REQUISITION_DEMO_DIR`; the demos stop without them. Both texts now name them, and the head of
  `demo/run_target_local.py` names `REQUISITION_DEMO_DIR`. The list of what a demo needs in `README.md` names the key
  file too. `README.md` now gives the name of the folder the demo writes its records to as the demo makes it: the
  transcript's name without its extension, then `-records`.
- The list of variables in `deploy/lambda/interceptor_entry.py` did not name `REQUISITION_ACCEPT_SIGNERS`, which the
  interceptor reads (default: `kms` alone). It does now.
- The tests could not be loaded with `cryptography` 46, which the package accepts: they sign with its ML-DSA-87, and
  48.0.0 is the first release whose published wheel can do that (measured on Linux x86_64). The development requirements
  and `CONTRIBUTING.md` now say 48.0.0 or later for the tests. The package's own requirement is unchanged.
- `deploy/gateway/capture_tools_list.py --go` without usable AWS credentials ended in a traceback. It now says in one line
  that it has none and exits 1; nothing is sent.
- `README.md` told the reader to install from the unpacked offline bundle and named the check of the bundle after that.
  It now gives the order: check the bundle file against the release's signed digest lists, unpack it, install. It also
  says that the bundle's own list of digests does not prove where the bundle came from.
- `.github/release/test-release-scripts.sh` failed in a checkout that holds the tag of its own version, because it made a
  test tag of the same name in a clone; those clones now take no tags.

The test suite passes with CPython 3.12.3, 3.13.12 and 3.14.3 on Linux x86-64.

## 0.5.0

The offline verifiers answer the conformance corpus of 2,744 cases (`tests/vectors/conformance/`, the byte copy of
the offline verifier kit's): the 2,369 of 0.4.0 unchanged, and 375 rows over records of version 1 the issuing system
itself wrote and signed (its README, "Minted records"), whose 42 rows of class `V1W` run through `bin/verify_offline.py`
and 18 rows of class `V1C` through `bin/verify_chain.py` here, with the rows of class `LK` (the log's key changes) and the chain rows of class `V1D`, and whose record files `tests/test_minted_records.py`
reads through `gate.read_record_file`. Changes a caller can see:

- A SIGNATURE LINE OF A RECORD OF VERSION 1 IS CLOSED. `bin/verify_chain.py` refuses (`envelope_malformed`) a row of
  version 1 whose signature line holds a member besides `key_id`, `algorithm` and `signature`, or two lines of one
  `key_id` and `algorithm`, as the offline verifier kit's verifier does.
- THE LOG'S KEY CHANGES AND THE HELD LOG KEYS. `bin/verify_offline.py` is the kit's again (a held-state file it writes
  names `log_keys`, the SHA-384 of the log key(s) that signed the checkpoint it holds) and `CHECKPOINTS.md` states the
  rules of a list of key changes (one successor per key: `checkpoint_key_fork`; only the last key of the chain signs).
  `tests/fixtures/kit-verifier/` holds the kit's `lab-verify` and `verify_receipt.py` (the verifier a relying party
  pairs with `bin/verify_offline.py`): the conformance rows, the rows of class `LK` included, and the held-state tests
  run through it. Requisition's own copies under `tests/fixtures/requisition/` are not changed.
- ONE RECORD FILE, ONE RECORD. A record file that is itself a record (a four-field envelope, one whose receipt_hash
  is not text, an AgentReceipt form, a record of version 1) and also holds a record form under `decision`,
  `statement`, `record` or `receipt` is two records: `gate.read_record_file` raises `gate.RecordFormAmbiguous` (a
  `ValueError`, `code` `record_form_ambiguous`), and `bin/verify_offline.py` (the kit's, byte for byte) answers it
  `record_form_ambiguous`, usage, exit 2. Before, the reader took the outer record and the gate the inner one. The
  code table's row `record_form_ambiguous` names `aws_lib`.
- THE SEATS OF A RECORD OF VERSION 1 ARE BOUND TO IT. `bin/verify_chain.py` holds each approval a statement or an
  allow decision seats to that record: its act hash and `act_id`, an approving event (`approved` for the first seat,
  `coapproved` for each later one), its principal (the record's sanctioner of that seat, never its requester), its
  seat index and count, its window (holding the statement's `iat`) and its passkey's enrolment (the same principal),
  else `seat_record_unbound`. An allow decision carries the authority group of the statement its `statement_id`
  names, else `authority_group_mismatch`. Both are new codes of the chain verifier. Before, an approval for another
  act, by another principal or of a refusing event counted as a seat.
- A verdict is signed by its kind only: `bin/verify_chain.py` refuses a refusal or any kind other than a decision that
  signs `allow` or `deny`, and a decision or refusal that signs another verdict
  (`lab_authority_group_inconsistent`), as the kit's verifiers do.
- `bin/verify_chain.py` judges a row of version 1 without its export's member `cosignature`: a co-signature riding
  with it is `cosignature_invalid`, as before, and any other member beside the envelope is `envelope_malformed`. An
  allow decision whose `statement_id` names a row that does not verify is judged by that row's refusal: neither its
  authority group nor its seats' binding is judged through a row that is no record.

- `redact_text` (and so `would_redact` and the intake checks of display values) now redacts a run of 65 or more key characters (letters, digits, `_`, `-`) that holds
  `secret` or `SECRET`, whatever follows the run (`.` or `/` included) and whatever the case of its letters. Before, such
  a run was left when a `.` or `/` followed it or when its letters were of mixed case. A run of 64 or fewer characters is
  answered as before. Every step of the redactor now takes time linear in the length of its text (a long run of `-`, a
  long run of `secret-`, or a long run of scheme-like text used to take time quadratic in its length).
- `gate.read_record_file` takes the record forms `bin/verify_offline.py` takes, so one record file gets one answer: a
  file that is a four-field envelope is the record, whatever members ride beside its fields; otherwise the record is the
  envelope under `decision`, `statement` or `record`, and a member under one of those names that is not an envelope
  holds no record. A file holding two records (two of those names, or one beside an AgentReceipt form under
  `receipt`) is not read (`ValueError`). Before, it read only `decision`: a file under `statement` or `record` was
  refused `record_malformed`, and a file holding a record under both `decision` and `statement` was judged by its
  `decision`.
- The release is built with uv 0.13.4 (`.github/release/uv-requirements.txt`, hash-pinned), the lowest release that
  fixes GHSA-hq85-5cpj-mr62, GHSA-4gg8-gxpx-9rph and GHSA-pjjw-68hj-v9mw; `build.sh` reads its version with
  `uv self version --short`.
- The package summary names the MCP server target and the account-chain check; the package has keywords.
- `RELEASING.md` of the repository (the source distribution does not hold it): the AWS sign-in and the release key are checked before the tag is made.
- Records of version 1 are read (the record format, chapters 6a and 7.5), with the offline verifier kit's verdict:
  `bin/verify_offline.py` takes `--floor nss|commercial` and a key file of version 1 as `--registry`, binds the record
  to the arguments as before (the approval and the enrolment record bind no act: `act_hash_mismatch`, exit 1), and
  runs `bin/lab-verify`, which judges the signatures by the kit's verifier of version 1, then holds the record to its
  family (a `receipt_type` of the closed list of the twelve kinds of version 1, the schema `requisition.receipt.v1`,
  the profile `production`: else `lab_record_family_unsupported`) and to the authority group of the record format
  (else `lab_authority_group_inconsistent`, a new row of the code table), and answers `lab_v1_verified` (a new row)
  on a pass; any other answer is FAIL exit 3 with its code. `bin/verify_chain.py` takes `--registry-v1` and `--floor`
  and reads a chain of rows of both versions: a row of version 1 is judged as the kit judges it (an in-file port of
  its order, ECDSA P-384 by a copy of its arithmetic, ML-DSA-87 by the vendored verifier) and then held to the same
  family and authority group, under the same two codes; its link is the SHA-384 of the row before it, and two new
  FAIL codes say a chain went back from version 1 (`record_version_downgrade`) or a row of version 1 is dated before
  the row it follows (`occurred_at_backwards`). `--registry` is needed only when the chain holds a row of version 0.
  No verdict on a record of version 0 changed.
- `bin/verify_chain.py`, the seats of a record of version 1: no record of version 0 counts as one (every approver
  enrols again at the switch). Each approval a row of version 1 names in its signed `approval_records` must be an
  approval of version 1 of the chain before it, and the key it names must be enrolled by an enrolment record of
  version 1 of the chain before the approval, with the same key and credential digests. Three new FAIL codes, rows of
  the code table: `seat_record_version_0` (the approval, or the only enrolment of its key, is of version 0),
  `seat_record_absent` (the chain does not hold the seat, or the seats are not as many as the signed `approval_rule`
  requires) and `seat_record_shared` (two seats name one approval, or approvals that rest on one key or are given by
  one approver).
- What a pass says: a statement of record version 1 (signed `receipt_type` `requisition.statement.v1`, with `exp` and
  no `verdict`) is reported as a statement, "This statement was valid until" its `exp`, as a lab statement is
  (`bin/verify_offline.py` and `bin/verify_chain.py`, the same text as the Requisition verifiers).
- `bin/export_chain.sh` writes a ninth column, `signatures` (a record of version 1's lines as one JSON array; empty for
  a record of version 0).
- `tests/vectors/record_v1_reader_vectors.v1.json`: records of version 1 the issuing system's lab path wrote, 509
  cases over them, each with the kit's answer, forgeries of each chain and single forged records signed by the
  issuing system's keys, each with the code every reader refuses it with, and a bank of authority groups with the
  issuing system's answer on each; `tests/test_record_v1_readers.py` runs both tools over all of them. The
  conformance corpus's code table gains the rows above and names `chain` beside the kit's codes of version 1 it now
  prints (the corpus's 2,369 cases are unchanged). `tests/fixtures/requisition/` gains the receipt verifier's
  vendored ML-DSA-87 file, which the kit's verifier of version 1 loads, and the refreshed `bin/lab-verify`.

- Plain http no longer goes to the name `localhost`: a name resolves where a resolver or a hosts file says, and the
  bearer credential would follow it in clear text. Loopback by IP literal (127.0.0.0/8, `::1`) is unchanged; use
  `http://127.0.0.1` or `https`.

- Every key of the conformance corpus's key files is one that `tests/vectors/conformance/tools/build.py` derives from the corpus's published seed: the records of the 375 rows over records of version 1 and a log are the issuing system's output signed under the development keys the seed gives (`lab-dev-ed25519`, `lab-dev-mldsa87`) and under fresh log keys, and `tests/vectors/conformance/tools/check_lab_keys.py` refuses a key file with any other entry (over the corpus's 3 key files, 6 entries, 0 not derived). The rows keep their ids and their expected answers; only the held states the log rows write changed, as the log key's digest did. The corpus here is the offline verifier kit's, byte for byte.

- `bin/verify_offline.py` opens the vendored ML-DSA file (`bin/vendor/mldsa.py`) without following a link and without waiting, and reads it (at most 1 MiB + 1) only when it is a regular file; a pipe, a device or a link at its name is refused at once, where a pipe made it wait for ever.

- Community documents: `SECURITY.md` gains the section "Reporting a vulnerability" (a private report, what to include, the time to a first answer, which versions get fixes), and the repository gains `CONTRIBUTING.md` and `GOVERNANCE.md`.

## 0.4.0

The offline verifiers answer the conformance corpus of 2,369 cases (`tests/vectors/conformance/`, the byte copy of the
offline verifier kit's corpus): the 2,168 of 0.3.0 with their expected answers unchanged, and 201 new rows. Changes a
caller can see:

- The idempotency store, its lock file and the target's refund ledger are this account's alone
  (`requisition_aws/safefile.py`): their folder is made with mode 0700, and a folder that is a link, that another
  account owns, or that another account may write (every account without the sticky bit, or a group other than the
  process's own) is refused when the store or the ledger is built. The three files are never opened through a link,
  and a file another account owns, or that others may read or write, is refused (an `OSError` naming the path and the
  reason). The defaults stay under `/tmp/requisition-aws/`: a folder there that another account made first is
  refused, never trusted.
- `bin/verify_offline.py`, the held-state file: its temporary file is created new (`O_CREAT | O_EXCL | O_NOFOLLOW`),
  mode 0600, at a random name; a name that is already there (a link included) is refused and never written through.
- `Client` over https: every connection uses a TLS context of its own (`requisition_aws.client.tls_context()`): TLS 1.3
  only, the certificate and host name verified against the default CA store, whatever `PYTHONHTTPSVERIFY` or a
  replaced `ssl._create_default_https_context` says. A server that offers TLS 1.2 only is refused
  (`RequisitionUnavailable`). The key-exchange groups are the server profile's (`PROFILE_GROUPS`: X25519MLKEM768,
  SecP384r1MLKEM1024, secp384r1) as far as the runtime can name them (`offered_groups()`): with an OpenSSL older than
  3.5, secp384r1 alone; with an `ssl` module that has `SSLContext.set_groups`, the three; a server that shares only a
  group outside them (x25519 alone, for one) is refused. With OpenSSL 3.5 or later under an `ssl` module without
  `set_groups` (Python 3.12 among them), the linked OpenSSL's own list is kept: it offers X25519MLKEM768 first, and
  also x25519; it does not offer SecP384r1MLKEM1024, so a server that offers that group alone is not reached (measured
  with Python 3.12.3 on OpenSSL 3.5.9). An operator who needs exactly the profile on such a runtime can set it for the
  whole process with `OPENSSL_CONF`, a configuration whose `system_default` section says
  `Groups = X25519MLKEM768:SecP384r1MLKEM1024:secp384r1` (measured on the same runtime: x25519 and secp256r1 refused, the
  profile's three groups reached); it applies to every TLS connection of that process, not to this client alone.
  Plain http and the unix socket are unchanged.
- `KeyRegistry.pq_expected`: holding an ML-DSA-87 key is enough on every construction path. A registry built with the
  constructor (not read from a key file) that holds an ML-DSA-87 key now expects a post-quantum signature, and a `Gate`
  on it refuses a classical-only decision, `pq_missing`.
- CO-SIGNATURES (`bin/verify_offline.py`). A co-signature beside a bare record envelope is judged as one beside a
  wrapped record; a co-signature inside a wrapped record's own four fields is the record's; a different one beside the
  wrapper as well is two co-signatures, usage (exit 2), since which one is meant is not read; the same bytes in both
  places are one. A member beside the wrapper that is no co-signature is none, and the report says so. A second
  co-signature given with `--cosignature` beside the record's own is usage. A co-signature that does not verify, or that
  the record's signed bytes do not announce, is refused, `cosignature_invalid`, never read as no co-signature.
- `bin/verify_chain.py`: a co-signature beside a record is judged on every row form (bare, wrapped, CSV), announced or
  not, as the gate and `bin/verify_offline.py` judge it; a co-signature inside a wrapped record's own four fields is the
  record's; a different one beside the wrapper as well is refused, `cosignature_invalid`.
- Records of version 1 (`--floor nss|commercial`) and the cutover instant (`--pq-required-from`) are read by the offline
  verifier kit's receipt verifier 0.4.0 (`verifier/verify_receipt.py` and the Hex package); the verifiers of this
  package do not read them in this release.
- RELEASE CHECKS (`.github/release/verify-tag.sh` and `.github/release/verify_release_sums.py`, the offline verifier
  kit's files). The release tag carries an ML-DSA-87 signature of its tag statement (`RELEASE-TAG.json`, a git note; the
  statement binds the tag object, the commit, the tree and `tree_sha384`, the SHA-384 of every file's bytes), checked
  before its OpenPGP signature. The release key file is of version 2 (release, retired, standby and test keys: a retired
  key verifies only the digest lists it signed, a standby key signs only a revocation of the release key); `RELEASE-SHA384SUMS` beside
  `RELEASE-SHA256SUMS`; a key transition statement signed by the retired key names the new one. The OpenPGP check reads
  ECDSA P-384 keys beside Ed25519, key sets, expiry and several retired tag keys, and refuses a NUL byte in
  `RELEASE-SIGNERS` or the transition statement. Both tag checks refuse a repository with a ref under `refs/replace/`, a
  grafts file or a shallow history. verify-tag.sh refuses a signed tag object whose own `tag` header names another tag
  than the ref it is checked under, and `--tag-object OID` binds the ref to the object the caller resolved; the
  checker's `--expect-tag-object`, `--expect-commit` and `--expect-tree` tie the tag statement to the objects the caller
  resolved.
- RELEASE WORKFLOW. The publish job runs only copies of the files `.github/release/CHECKERS.sha256` lists, each checked
  against it, and the manifest against `RELEASE_CHECKERS_SHA256`, a value of the release environment held outside the
  repository; each job resolves the tag once, to its tag object, and both gates and every later step use that object;
  Gate 1 requires the tag statement to name the run's commit and the tree checked out; before anything is written, the
  tag on origin must still name the object the gates checked. PyPI is published to by trusted publishing, with no
  secret. SECURITY.md's steps take the checker from outside the release (step 0, by SHA-256) and check the tag's OpenPGP
  signature in a throwaway keyring.
- `LOCK-NOTES.md` lists every package name `uv.lock` holds and why, with what was checked for the four names that
  resemble well-known packages (`httpx2`, `httpcore2`, `mcp-types`, `httpx2-jsfetch`, dependencies of `mcp` 2.3.0
  through `strands-agents`); a test fails when the lock gains a name without a line there.
- One record, one answer, in the library: the gate (statement, decision, outcome) and the new
  `requisition_aws.gate.read_record_file` read a record's co-signature by one function, `gate.cosignature_of`, the
  rule `bin/verify_offline.py` and `bin/verify_chain.py` already applied. Verdict changes for the gate: a co-signature
  beside the four fields of the record's own envelope (inside the `decision` of a `/v1` answer) is now the record's
  co-signature (it was ignored: `cosignature_stripped` or `pq_missing`); one there and a different one beside it are
  refused `cosignature_invalid` (a pass before); a value that is not a four-field envelope of text members (`False`,
  `""`, `[]`, `{}`, a partial envelope) is now no co-signature beside a record that announces none too (it was
  `cosignature_malformed`; a record that announces a co-signature still answers `cosignature_stripped`).
  `bin/verify_offline.py` now reads such a value beside the wrapped record of a `/v1` answer by the same rule (it
  refused it `cosignature_malformed`, exit 4); a file named by `--cosignature` is still a co-signature, whatever it
  holds. The conformance corpus (`tests/vectors/conformance/`, the offline verifier kit's) has 72 new rows of class Q
  for these values beside a record that announces none, each value in both forms; each passes as with no member.
  `Decision.cosignature` is the decision's one co-signature, and the local interceptor demo's transcript
  (`demo/run_interceptor_local.py`) now takes it, not the answer's member as sent. The conformance runner (`tests/conformance_run.py`) now
  gives the record file's bytes to `read_record_file` and reads none of it itself.
- The caller credential is read in Requisition's form only (`client.credential_well_formed`:
  `rqc_<16 hex>_<64 hex>_<8 hex>`, lower-case hex, whole): `Client` refuses any other value when it is built and
  whenever its credential is set (`ValueError`, one fixed text, `client.CREDENTIAL_REFUSED`, that names the form and
  never the value); the interceptor's credential re-read answers a value outside the form as a refused re-read; the
  Lambda entry refuses a caller secret whose credential is outside it. Before, a credential with a trailing CR or LF
  reached `http.client`, whose `ValueError` carries the header value (`Bearer <credential>`), and the Strands hook's
  catch-all logged it with its traceback. A transport `ValueError` is now `RequisitionUnavailable` naming its type
  alone, and the hook's catch-all logs the error's type only.
- The interceptor passes on an allow-listed set, each message built from its parsed form (as requisition-ts's proxy
  builds them), never the message as sent. Before, `initialize`, `ping`, `tools/list`, `server/discover` and every
  `notifications/*` method passed untouched, with the caller's extra members, params and `_meta`, and a request with
  an id named `notifications/tools/call` passed as well. Now a message with an `id` is a request whatever its name:
  only `initialize` (the interceptor's own `clientInfo`, no capabilities, a version from `INITIALIZE_VERSIONS`),
  `ping` (no params), `tools/list` (a string `cursor` of at most 1,024 UTF-8 bytes) and `server/discover` pass, the
  protocol version `_meta` member set from the declared header; any other request is -32601, and an id that is not a
  string or an integer -32600. A message without an `id` is a notification: `notifications/initialized` (no params)
  passes; every other one is dropped and answered 202 with no body, a `tools/call` without an id and
  `notifications/cancelled` (whatever `requestId` it names: the interceptor holds no call in flight, and
  requisition-ts's proxy passes a cancellation only for a call the client has in flight through it) included.
- `Client` trust: the trust anchors of an https connection are `REQUISITION_CA_FILE` (`Client(ca_file=...)`) when it is
  set, and otherwise the system store at the paths this Python's OpenSSL was built with. `SSL_CERT_FILE` and
  `SSL_CERT_DIR` no longer change whom the client trusts (they did through `ssl.create_default_context()`, even under
  `python3 -I`). A deployment that relied on either for a private CA sets `REQUISITION_CA_FILE` instead. A set but empty
  or unreadable `REQUISITION_CA_FILE` refuses to start.
- Plain http with `REQUISITION_ALLOW_PLAINTEXT_PRIVATE=1` goes only to an IP literal in 10.0.0.0/8, 172.16.0.0/12,
  192.168.0.0/16, 169.254.0.0/16, fc00::/7 or fe80::/10 (loopback is always allowed). It no longer goes to `0.0.0.0`,
  `::`, an IPv4-mapped IPv6 address, the NAT64 prefix 64:ff9b:1::/48, or a documentation or reserved range, which
  `ipaddress`'s `is_private` counted. The list is the same as requisition-ts's, one vector file for both
  (`tests/vectors/plaintext_hosts_vectors.v1.json`).

## 0.3.0

The offline verifiers answer one set of rules shared with every public verifier of Requisition's records (the
Python and Elixir receipt verifiers, lab-verify, the TypeScript client), and a conformance corpus of 2,168 cases pins
them (`tests/vectors/conformance/`). Changes a caller can see:

- `bin/verify_offline.py`: an input that is not read (over 1,048,576 bytes, not strict JSON, a lone surrogate, `-0e5`)
  is usage, exit 2 (it was 1). A record file holding two record forms, a receipt beside a decision included, is usage
  (`record_form_ambiguous`). An empty `--act-type` is usage. A lab pass of `bin/lab-verify` is accepted only with exit
  8 (lab-verify 0.3.0's status for it; an older lab-verify answers 5 and fails closed, exit 3). New flags
  `--expect-receipt-type` and `--expect-statement-id`. The signed bytes are read by the reading rule on every path; a
  displayed member that differs from the signed one is refused on the ML-DSA-87 path too. The `--held-state` file is
  written only by this tool, only after its PASS, replaced whole under a lock and never lowered. Every refusal, and a
  usage error that names the form of an input it read, ends with `verdict_code: <code>`.
- `bin/verify_chain.py`: every input file is read within 1,048,576 bytes; `--allow-classical-only`; post-quantum is
  expected per record that binds an act when the key file pins an ML-DSA-87 key; a key entry needs its fingerprint;
  a member an export row displays beside its envelope that differs from the signed member of its name, by type or by
  value (`1.0`, `true` or `"1"` beside a signed `1`), is refused, `displayed_field_mismatch`; a FAIL ends with
  `verdict_code: <the first FAIL's code>`.
- Both, and `KeyRegistry`: a key file whose entry names an algorithm other than `ed25519` or `mldsa87` is not read
  (`key_algorithm_unknown`); a signature, key or co-signature in a non-canonical base64 spelling has no bytes and is
  refused with its field's code; the post-quantum expectation comes from the pinned key file and the flags alone.
  The key rule asks for a real date and time: a signed `occurred_at` or an end of the key's window of the form
  `YYYY-MM-DDTHH:MM:SSZ` that names none (31 November, 29 February 2027, hour 24, minute 60, a leap second) is
  refused, `signed_instant_unreadable` or `key_window_unreadable`; before, the rule checked the form alone and
  compared such a text as an instant.
- One public key, one standing; the key id bound. `KeyRegistry.check` (the gate), `bin/verify_chain.py` and the
  ML-DSA-87 check of `bin/verify_offline.py` apply the key rule to every entry of the key file that holds the
  record's public key, and answer the first refusal in the rule's order: one public key under two key ids takes the
  strictest standing of its entries. The key file is one trust root (default deny): once the record's own entry is
  held, a key file with another entry that fails its own form (not an object; no `key_id` that is text; no
  `public_key` that is canonical base64 of its algorithm's length; a fingerprint that is not the SHA-256 of those
  bytes; a `valid_from` that is not an instant, or a `valid_to` that is neither null nor one) is refused
  `key_file_malformed` (`KeyRegistry.check`, `bin/verify_chain.py`; `bin/verify_offline.py` answers bin/lab-verify's
  `lab_key_file_malformed`, exit 3): such an entry is never dropped from its key's standing. Where the signed metadata names a `key_id`, the envelope's key_id must be
  that text (`key_id_mismatch`); `KeyRegistry.check(..., cosignature=True)` and `verify(..., cosignature=True)` judge
  a co-signature, whose key is bound to the signed `cosign.key_id` by its caller. `bin/verify_chain.py` answers
  `key_id_mismatch` where it answered `signature_invalid`, and refuses a row whose signed bytes carry no metadata
  object (`signed_metadata_missing`).
- A co-signature that is not a four-field envelope of text members (null, `""`, `{}`, a list, a number) is no
  co-signature: a record whose signed `cosign.status` is `signed` and that carries such a value is
  `cosignature_stripped` (the gate, `bin/verify_offline.py`; the gate answered `cosignature_malformed` for every such
  value but null, `bin/verify_offline.py` for every such value), as one that carries none. Such a value beside a record that announces no co-signature is still
  `cosignature_malformed`.
- `bin/verify_offline.py`: a pass under a development key is a lab pass, exit 8, ending `verdict_code: lab_dev_key`,
  as bin/lab-verify's (exit 0 only for a KMS pass: the record's signed signer is `kms` and every entry of the key file
  that holds a key that signed says signer `kms`); a record with no `receipt_hash` as
  text is refused `receipt_hash_missing`, exit 1 (it was usage, exit 2). The demo flow takes the lab pass for a pass.
- API change (0.3.0, before 1.0): ONE DEFAULT ACCEPT SET. `KeyRegistry(...)`, `KeyRegistry.from_bytes` and
  `KeyRegistry.from_file` accept the signer `kms` alone unless given `accept_signers` (their default was every signer;
  `from_env` already read `kms`): a development key's record is refused `signer_not_accepted`. Pass
  `accept_signers=["dev"]` (or `None`, explicitly, for every signer) to accept more. `bin/verify_chain.py` and
  `bin/verify_offline.py` take the same default (`--accept-signer LABEL`, repeatable; `--accept-signer any`, given
  alone, for every signer; any beside a label is usage, exit 2). A pass is a KMS pass only when the record's signed
  signer is `kms` and every entry of the key file that holds its public key says signer `kms`; any other pass is a lab
  pass: `bin/verify_chain.py` exits 8 ending `verdict_code: lab_dev_key` (JSON: `"lab": true`), as
  `bin/verify_offline.py` already did; `KeyRegistry.judge(envelope)` answers `(reason, lab)`, `is_lab_record(envelope)`
  says it of a record and `is_lab_key(key_id)` of a key; the gate's `Decision.lab` and `Sanction.lab` are `True` for
  such a record. The demo flow accepts
  `dev` and `kms` by name.
- Releases: before it writes anything, the release workflow's publish job checks the tag's OpenPGP signer and the
  ML-DSA-87 key that signed `RELEASE-SHA256SUMS` against values held outside the repository (the variables
  `RELEASE_OPENPGP_FPRS` and `RELEASE_MLDSA87_KEY_SHA256` of its `release` environment), and requires
  `RELEASE-SIGNERS` and `RELEASE-KEYS.json` to list exactly those keys: `.github/release/verify-tag.sh
  --release-signers` and the sums check's `--release-key` (new options; the existing arguments are unchanged).
  `SECURITY.md`'s steps are run as written by `.github/release/test-release-scripts.sh`.
- `bin/verify_offline.py` runs bin/lab-verify with `--allow-classical-only` (this file judges the post-quantum
  expectation itself) and no caller flag (`--cosignature-checked-by-caller` is no argument of bin/lab-verify any more),
  handing it the co-signature beside the record; bin/lab-verify's own answer, shown behind "  | ", then names a carried
  co-signature as not checked by it. A record bin/lab-verify refuses `lab_cosignature_stripped` must be found stripped
  by this file's own co-signature check too (else exit 3).
- README: the `bin/verify_chain.py` row said a chain with records under a rotated key FAILs `signature_invalid`; it
  does not (a rotated key's records verify inside the key's window, and a refused key is a trust refusal under the
  key rule's code). The README now lists each checker's codes as `codes.json` has them, and `tests/test_readme_codes.py`
  checks it.
- Packaging: the source archive carries `CHECKPOINTS.md`; the one dependency is `cryptography>=46,<51` (an upper bound
  below the major version after the locked one).
- The gate (`requisition_aws.gate`): the same post-quantum expectation, and displayed members compared with the
  signed ones. `RecordInvalid.code` and `KeyError_.code` (new) name the table's codes; the key check answers
  `registry_missing_key` for a key id the file does not name (was `unknown_key`); a record whose signed bytes carry
  no metadata is `signed_metadata_missing` (was `signed_payload_unreadable`). The gate reads `not_after` and a signed
  `exec_not_after` by the key rule's instant: a text in digits other than ASCII is not read, and one that names no
  real date or time (31 November, hour 24) is refused with its code (`exec_not_after_absent`), not an exception.

## 0.2.1

Published to PyPI; its source is the package's sdist. Changes against 0.2.0, as its README and `pyproject.toml` state
them:

- The `strands` extra pins `strands-agents==1.64.0`: `requisition_aws/strands_hook.py` reads Strands' private
  middleware registry, and on any other version it cancels every registered tool call.
- No adoption through the act-hash lookup: `Gate(adopt_open_requests=False)` is the default; the interceptor, the
  target and the Strands hook refuse a gate with it on, and a gate built with it on says so at WARNING. A lost local
  store therefore files a new request.
- One approval, one effect, across instances: the three forms act on an allow only when their own store holds its
  first release, taken only from an execute answer that says `replayed: false`, keyed on (`release_id`, the decision's
  receipt hash). An allow whose answer has no boolean `replayed`, no `release_id`, or a `release_id` that is not a
  lower-case UUID is refused (`release_unstated`); one whose `release_id` is not the signed nonce claim is refused
  (`release_mismatch`); another instance's retry is refused (`allow_already_released`). The client reads at most
  1 MiB of an answer.
- The interceptor and the target refuse to start unless `REQUISITION_ALLOW_SINGLE_INSTANCE_STORE=1`;
  `REQUISITION_STORE_BACKEND` takes `file` only.
- `REQUISITION_CALLER_SOURCE` defaults to `sigv4` (it was `legacy_session`); `legacy_session` starts only with
  `REQUISITION_ALLOW_LEGACY_SESSION_CALLER=1` and logs `UNVERIFIED CALLER` at WARNING. New
  `REQUISITION_TARGET_CALLER_HEADER` (default `X-Requisition-Caller`): an allowed `tools/call` passed on carries the
  interceptor's caller key in it, overwriting any value the client sent. The target requires
  `REQUISITION_CALLER_HEADER` unless the legacy setting is given.
- The interceptor and the target refuse to start on a `REQUISITION_*` variable this package does not read.
  `REQUISITION_ACCEPT_SIGNERS` is exactly `any` or lower-case signer labels joined by commas (unset: `kms`);
  `REQUISITION_GATEWAY_ID` and `REQUISITION_TARGET_ID` are printable ASCII without spaces; `MCP_PORT` is 1 to 65535.
- The offline check's and the airgap check's child processes get only `PATH`, `HOME`, `LANG`, `LC_ALL`, `TZ`, `TMPDIR`
  and the names listed in `REQUISITION_CHILD_ENV`, never `REQUISITION_CRED`; a variable holding its value is refused,
  best-effort.

## 0.2.0

Published to PyPI. Against the repository's main branch of 2026-11-20 (version 0.1.0) its source differs only in the
version: `pyproject.toml`, `uv.lock` and the README's install line.
