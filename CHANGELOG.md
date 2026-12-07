# Changelog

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
  key verifies only the digest lists it signed, a standby key signs nothing); `RELEASE-SHA384SUMS` beside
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
