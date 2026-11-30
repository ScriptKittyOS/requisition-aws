# Changelog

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
