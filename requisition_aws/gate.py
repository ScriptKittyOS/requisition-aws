# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The flow both adapters share: propose (deduplicated), read the sanction, execute (idempotent),
and check every answer before anything runs. Every failure raises a ``RequisitionError``; the
adapters turn that into "do not run the tool" (fail closed).

What is checked, against Requisition's own record shapes:

* a statement (``GET /v1/sanction-requests/:id``):
  ``statement_id`` = ``receipt_hash`` = SHA-256 of ``signed_payload``; the signed
  ``request_id``, ``principal``, ``act_type``, ``act_hash``, ``act_hash_alg`` and ``display_digest``
  are what the adapter proposed;
* a decision (``POST /v1/execute``): ``receipt_hash``
  = SHA-256 of ``signed_payload``; ``receipt_type`` ``requisition.lab.decision.v0``; the signed
  ``verdict`` and ``code`` equal the response's; the signed ``principal``, ``act_type``, ``act_hash``,
  ``act_hash_alg``, ``statement_id``, ``nonce`` and ``not_after`` equal the body sent; the signed
  ``display_projection_digest`` is the digest of the arguments; an allow carries ``exec_not_after``
  and the tool may run only before it;
* the release of an allow (the release members of Requisition's execute API): an exact retry of an execute is
  answered with the SAME signed allow, so the signed bytes cannot say which answer is the first. The answer's
  unsigned members do: ``release_id`` (the nonce claim; it must equal the decision's signed ``subject_id``, of
  ``subject_type`` ``requisition.lab.nonce_claim``) and ``replayed``, which must be a JSON boolean. An allow whose
  answer lacks either, carries ``replayed`` as anything but ``true``/``false`` (``"false"``, ``0``, ``null``), or
  a ``release_id`` that is not a nonce claim id as Requisition issues them (a lower-case UUID), is refused
  ``release_unstated``; a ``release_id`` that is not the signed nonce claim, ``release_mismatch``.
  ``replayed: false`` is the first release: it is taken into the store (write-once), keyed on the pair
  (``release_id``, the decision's receipt hash). An allow may be acted on only when THE STORE holds its release
  under the receipt hash of the decision that was fully verified (``claim``): the instance that received
  ``replayed: false`` acts, also on its
  own later retry (answered ``replayed: true``), exactly once by the claim below; any other instance, whose store
  never held the release, refuses ``allow_already_released``.
  WHEN the release is taken: as soon as the answer is bound by the checks that read nothing (the envelope's hash
  is the SHA-256 of its payload, the record type, the verdict, the members equal to the body sent, the signed
  ``exec_not_after``, the release members above), and BEFORE the steps that can fail locally: reading the pinned
  key file for the signature, the co-signature, writing the position memory. So a local failure on the first
  answer does not use the approval up: the retry is answered ``replayed: true``, the store holds the release, and
  it acts once the decision verifies. The release recorded at that point is of an answer whose signature is not
  yet checked. What that costs and why it is safe: a release only says "this store was told ``replayed: false``
  for this payload"; it counts only for the exact receipt hash a later, fully verified decision carries, so a
  forged payload's release is never the genuine decision's; and because a release is keyed on the pair, a forged
  payload's release is a row of its own that never stands in the way of the genuine one (also in a store shared
  by several instances). Requisition sends ``replayed: false`` once per nonce claim and signs one payload per
  nonce claim, so honest traffic records at most one release per claim, and the claim below decides once. What it
  writes for an answer that does not verify is bounded: one row per answer read, its key a UUID and a SHA-256 (the
  client reads no answer over ``client.MAX_ANSWER_BYTES``). What it does not stop: ``replayed`` is unsigned at
  any point, so whoever can alter an answer can say ``false`` (before or after the signature check alike); an
  answer whose signed payload is the GENUINE one with ``replayed`` turned to ``false`` records the genuine release
  even when its signature is then garbled. That is the same act as turning ``replayed`` alone; TLS to Requisition
  is what stands against it.
  What still ends ``allow_already_released`` in the instance that asked first (it cannot tell these from another
  instance's release, and fails closed; a new call needs a new approval): the first answer never arrived (lost in
  transit, or the instance stopped before reading it); it arrived altered; it was refused by the checks above
  before its release was recorded, or the store could not write the release; or the store was lost since. Not a
  cause: an altered answer for the same release, sent to another instance, reaching a shared store first. It
  records its own payload's release (another key), or, carrying the genuine payload, the same release this
  instance then finds held;
* the signature of both (Ed25519, or ML-DSA-87 for the lab's post-quantum seat), when a pinned key
  file is given (``keys.KeyRegistry``);
* the ML-DSA-87 co-signature, when the answer carries
  ``cosignature``: a four-field envelope whose ``signed_payload`` and ``receipt_hash`` EQUAL the
  record's (the same bytes, never re-serialized), whose ``key_id`` equals the signed
  ``metadata.cosign.key_id``, with ``cosign.status`` ``signed``, and whose signature verifies under
  that key's mldsa87 entry. A record whose signed ``cosign.status`` is ``signed`` but which arrives
  without the co-signature was stripped: refused. With ``require_pq`` a record with no checked
  ML-DSA-87 signature (``cosign`` absent, ``seat_absent`` or ``signed_bytes_over_bound``) is refused.
  ONE RECORD, ONE ANSWER (``cosignature_of``, the one reading of a record's co-signature here, in
  ``read_record_file`` and in bin/verify_offline.py and bin/verify_chain.py): a member ``cosignature`` beside the
  four fields of the record's own envelope is the record's co-signature when it is a four-field envelope itself;
  otherwise the answer's member beside the record is. A value that is not a four-field envelope of text members
  (None, False, "", [], {}, a partial envelope) is no co-signature, wherever it sits. One inside the envelope and a
  DIFFERENT one beside it are two: which is meant is not read (refused ``cosignature_invalid``); the same one in
  both places is one.

THE CALLER: the proposal store is keyed on (the caller, ``act_hash``), never on ``act_hash``
alone (``proposal_key``). Every form passes the caller it verified (the interceptor its caller key, the target its
caller header, the Strands hook its agent and session), so a request from another caller never adopts this caller's
proposal, even with byte-identical arguments: it files its own. A row a 0.2.0 store holds (keyed on the bare
``act_hash``) is never that key, so no caller matches it after the upgrade: the approval is asked for again. The
claims (``ran``, ``approvals``, ``releases``) stay keyed on the statement and the approval alone: one approval is spent
once, whoever asks.

The newer routes, when the server has them (``client.py``'s feature check; otherwise today's behaviour):

* ``GET /v1/sanction-requests?act_hash=`` finds the principal's open requests for the same act hash. They are
  adopted ONLY with ``Gate(adopt_open_requests=True)`` (off by default; it warns): the lookup answers requests filed
  by any form, gateway or caller on this principal, so adopting would let one spend another's approval. No adapter
  form (interceptor, target, Strands hook) takes such a gate. Without it the lookup is asked only to learn whether
  the server has the route;
* propose carries ``idempotency_key`` = SHA-256 over (act_hash, the reservation's token), so a
  filer that crashed mid-propose and is taken over files the same request, not a second;
* ``report_outcome`` sends ``POST /v1/outcomes`` after the tool ran (succeeded or failed, with the
  SHA-256 of the result bytes). It never raises: the effect has happened; a report that cannot be
  made is returned as its status for the caller to show.

The position memory (fence.py): every signed record read here (the statement, the decision, the outcome
record), after its signature checks, enters the Store's position memory; a record at a held position
with a different hash raises ``authority_equivocated`` (both kept as evidence). ``claim`` is the one
claim every form makes before acting on an allow: the release held by this store (above), then, atomically, the
statement and the approval it names.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from . import canonical, fence
from .client import (
    Client,
    RequisitionError,
    RequisitionRefused,
    instant,
    loads_strict,
    parse_instant,
)
from .keys import KeyRegistry
from .store import Store

log = logging.getLogger(__name__)

DECISION_TYPE = "requisition.lab.decision.v0"  # the receipt_type Requisition signs into a decision
STATEMENT_TYPE = "requisition.lab.statement.v0"  # the receipt_type Requisition signs into a statement
OUTCOME_TYPE = "requisition.lab.outcome.v0"  # the outcome record (not in the Requisition version of 2026-10-26)
NONCE_CLAIM_TYPE = "requisition.lab.nonce_claim"  # a decision's signed subject_type; its subject_id is the release_id
RELEASE_UNSTATED = "release_unstated"
RELEASE_MISMATCH = "release_mismatch"
# a nonce claim id as Requisition issues them: a UUID, lower case (the only form in its answers)
RELEASE_ID_FORM = re.compile(r"\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
ENVELOPE = ("signature", "key_id", "signed_payload", "receipt_hash")
# signed denies after which the statement can never allow again: the proposal leaves dedupe
CLOSING_DENIES = {
    "statement_spent",
    "approval_revoked",
    "approval_expired_at_execution",
    "statement_unknown",
    "statement_key_unknown",
}


class RecordInvalid(RequisitionError):
    """An answer whose signed record does not bind what the adapter sent: never run on it. ``.code`` names the refusal
    in the verdict codes the offline verifiers print (``verdict_code:``), so the library answers as the CLIs do."""

    def __init__(self, message: str = "", code: str | None = None):
        super().__init__(message)
        self.code = code


class ReleaseInvalid(RecordInvalid):
    """An allow whose answer does not state its release (a boolean ``replayed`` and the ``release_id`` the signed
    decision names): never a pass, whatever else verifies."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code


class ToolMismatch(RequisitionError):
    """The tool called is not the tool the proposal (or the stored execute) was made for: never run."""

    code = "tool_mismatch"


class StaleExecute(RequisitionError):
    """A stored execute body whose ``not_after`` has passed: fail closed, never re-sign."""


@dataclass
class Sanction:
    request_id: str
    act_type: str
    act_hash: str
    status: str  # pending | sanctioned | refused
    approval_url: str
    statement_id: str | None = None
    statement: dict | None = None
    approval_id: str | None = None
    refused_code: str | None = None
    filed_now: bool = False
    cosignature: dict | None = None
    proposal_key: str | None = None  # the store's key: (the caller, act_hash) (``proposal_key``)
    tool_name: str | None = None  # the tool the proposal was filed for
    # a LAB PASS: the statement verified under a key (or with a co-signature under a key) whose entry's signer is not
    # kms, accepted beyond the key file's default set (``Gate._lab``)
    lab: bool = False


@dataclass
class Decision:
    verdict: str
    code: str | None
    statement_id: str
    exec_not_after: str | None
    decision: dict
    response: dict
    replayed: bool  # LOCAL: this store already held the execute body (a resend). NOT the server's ``replayed``.
    nonce: str
    signature_checked: bool
    metadata: dict = field(default_factory=dict)
    pq_checked: bool = False  # an ML-DSA-87 signature (primary or co-signature) checked here
    cosignature: dict | None = None  # the decision's one co-signature (ONE RECORD, ONE ANSWER: ``cosignature_of``)
    # the server's release of this answer (its release members). For an allow both were validated: release_id is
    # the signed subject_id, first_release is the answer's ``replayed`` being exactly ``false``. Neither is what
    # lets a form act: ``Gate.claim`` asks the STORE whether it holds the release (``Gate.release_held``).
    release_id: str | None = None
    first_release: bool = False
    # a LAB PASS: the decision verified under a key (or with a co-signature under a key) whose entry's signer is not
    # kms, accepted beyond the key file's default set (``Gate._lab``)
    lab: bool = False

    @property
    def allowed(self) -> bool:
        return self.verdict == "allow"


def arguments_object(agent: str, session: str, tool: str, tool_args: dict, tool_digest: str | None = None) -> dict:
    """The arguments object of the demo's argument rows (Requisition's demo seed file, the set aws_demo):
    ``{agent, session, tool, args}``. ``tool`` holds the act type name (the seed's enum). A v2 row
    adds ``tool_digest``: the digest of the tool definition the call is made under."""
    out = {"agent": agent, "session": session, "tool": tool, "args": tool_args}
    if tool_digest is not None:
        out["tool_digest"] = tool_digest
    return out


PROPOSAL_KEY_PREFIX = "caller-v1:"  # a 0.2.0 row is keyed on the bare act_hash: never this form


def proposal_key(caller: str | list | tuple, act_hash: str) -> str:
    """The proposal store's key for ``caller`` and ``act_hash``. ``caller``: a non-empty string or a
    non-empty list of strings (the form names its parts; encoded canonically, so no two callers share a key)."""
    parts = [caller] if isinstance(caller, str) else list(caller) if isinstance(caller, (list, tuple)) else None
    if not parts or not all(isinstance(p, str) and p for p in parts):
        raise ValueError("a proposal is keyed on its caller: a non-empty string or list of strings")
    return PROPOSAL_KEY_PREFIX + hashlib.sha256(canonical.encode(["requisition-aws/proposal", parts, act_hash])).hexdigest()


def idempotency_key_for(act_hash: str, token: str) -> str:
    """The propose idempotency key: 64 lower-case hex, stable across a takeover of the same
    reservation (store.reserve_proposal keeps the token), new for every genuinely new proposal."""
    return hashlib.sha256(canonical.encode(["requisition-aws/propose", act_hash, token])).hexdigest()


def result_bytes(result: Any) -> bytes:
    """The bytes an outcome's ``result_digest`` covers: bytes as given; a str as UTF-8; anything
    else as CanonicalPayload v3 (the same encoder as the act hash), or, if it holds a float (outside
    v3's domain), compact JSON with sorted keys."""
    if isinstance(result, (bytes, bytearray)):
        return bytes(result)
    if isinstance(result, str):
        return result.encode("utf-8")
    try:
        return canonical.encode(result)
    except (canonical.CanonicalRefusal, canonical.IntakeRefusal, ValueError, TypeError):
        return json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def result_digest(result: Any) -> str:
    return hashlib.sha256(result_bytes(result)).hexdigest()


def _is_signed_outcome(record: Any, decision: Decision) -> bool:
    """The outcome answer's record names this allow (signature checks are the offline check's)."""
    try:
        signed = _signed(record)
    except RecordInvalid:
        return False
    md = signed["metadata"]
    return (signed.get("receipt_type") == OUTCOME_TYPE and md.get("decision_receipt_hash") == decision.decision["receipt_hash"]
            and md.get("statement_id") == decision.statement_id)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# DISPLAY-EVERY-PATH: the members a record displays beside its envelope are compared with the signed members of the
# same name, by type and value, as every offline verifier compares them (verify_receipt.py's `tagged`); only public_key
# is ignored by name, and a displayed member the signed bytes do not carry is no claim about them.
DISPLAY_IGNORED = ("public_key",)


def _tagged(value: Any):
    """Type-tagged form, so equality never merges an int with a float or a bool with 1, and -0.0 is not 0.0."""
    if value is None:
        return ("null",)
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, int):
        return ("int", value)
    if isinstance(value, float):
        return ("float", value.hex())
    if isinstance(value, str):
        return ("str", value)
    if isinstance(value, list):
        return ("list", [_tagged(v) for v in value])
    if isinstance(value, dict):
        return ("object", sorted((k, _tagged(v)) for k, v in value.items()))
    return ("other", repr(value))


def _is_envelope(value: Any) -> bool:
    return isinstance(value, dict) and all(isinstance(value.get(k), str) for k in ENVELOPE)


def _is_hashless_envelope(value: Any) -> bool:
    """An envelope whose receipt_hash is absent or not text (bin/verify_offline.py reads it as the record and refuses
    it): a file of that shape is the record, never searched for one under another member."""
    return (isinstance(value, dict) and all(isinstance(value.get(k), str) for k in ("signature", "key_id", "signed_payload"))
            and not isinstance(value.get("receipt_hash"), str))


class CosignatureAmbiguous(ValueError):
    """Two different co-signatures for one record (ONE RECORD, ONE ANSWER, the module docstring): which one is meant
    is not read."""


def cosignature_of(record: Any, beside: Any = None) -> dict | None:
    """ONE RECORD, ONE ANSWER (the module docstring): the one co-signature of ``record`` (whatever it is) given
    ``beside``, the value that came beside it; None when there is none. Raises CosignatureAmbiguous for two
    different ones (the same one in both places, by type and value, is one)."""
    inside = record.get("cosignature") if isinstance(record, dict) and _is_envelope(record.get("cosignature")) else None
    other = beside if _is_envelope(beside) else None
    if inside is None:
        return other
    if other is None or _tagged(other) == _tagged(inside):
        return inside
    raise CosignatureAmbiguous("the record carries a co-signature inside its own four fields and two co-signatures in "
                               "all: which one is meant is not read")


# The members a record file carries its record under, as bin/verify_offline.py reads them (one file, one answer):
# "decision" (POST /v1/execute), "statement" (GET /v1/sanction-requests/:id), "record" (POST /v1/outcome, and the record
# files demo_flow writes), and "receipt" (an ML-DSA-87 record's AgentReceipt form, which bin/verify_offline.py reads and
# this library does not). Each of the four names counts as a record when it holds a four-field envelope or an
# AgentReceipt form (bin/verify_offline.py's RECORD_FORMS), and the first three when they hold a record of version 1
# (a member signatures), so a file holding two records is never read as one of them.
RECORD_MEMBERS = ("decision", "statement", "record")
RECORD_NAMES = RECORD_MEMBERS + ("receipt",)
# the eleven agent_receipt.v1 members of an AgentReceipt form (bin/verify_offline.py's ELEVEN)
AGENT_RECEIPT_FIELDS = ("chain_scope", "sequence", "receipt_type", "subject_type", "subject_id", "status",
                        "payload_hash", "previous_hash", "occurred_at", "metadata", "schema_version")


def _is_record_form(value: Any) -> bool:
    """bin/verify_offline.py's AgentReceipt form: the eleven agent_receipt.v1 members with a text signature and key_id."""
    return (isinstance(value, dict) and all(k in value for k in AGENT_RECEIPT_FIELDS)
            and isinstance(value.get("signature"), str) and isinstance(value.get("key_id"), str))


class RecordFormAmbiguous(ValueError):
    """A record file that holds more than one record (a record that holds another under one of ``RECORD_NAMES``, or two
    records under them): nothing was read."""

    code = "record_form_ambiguous"


def _is_any_record(value: Any) -> bool:
    """A record form a record file can hold: a four-field envelope, an AgentReceipt form, a record of version 1."""
    return (_is_envelope(value) or _is_record_form(value)
            or (isinstance(value, dict) and "signatures" in value))


def read_record_file(data: bytes) -> tuple[Any, dict | None]:
    """A record file's bytes, read by the reading rule (``client.loads_strict``), as bin/verify_offline.py reads them:
    a file that is a four-field envelope (or one whose receipt_hash is not text) is the record, whatever members that
    hold no record ride beside its fields; otherwise the record is the four-field envelope under one of ``RECORD_MEMBERS``, beside which a
    member ``cosignature`` is the answer's. Two records in one file are not read (ValueError), never one of them judged
    in silence: each of ``RECORD_NAMES`` that holds an envelope or an AgentReceipt form counts, as
    bin/verify_offline.py counts its RECORD_FORMS (and each of ``RECORD_MEMBERS`` that holds a record of version 1, as
    its v1_record_of counts them); the one that counts is the record (an AgentReceipt form, which this library does not
    read, is refused later as no envelope). A file that is itself an AgentReceipt form is the record. A file that holds
    no record under those names is read as the record it is (``file["decision"]`` when it has that member), which the
    check refuses (``record_malformed``). ONE RECORD FILE, ONE RECORD: a file that is itself a record (an envelope, a
    hashless one, an AgentReceipt form, a record of version 1) and also holds a record form under one of
    ``RECORD_NAMES`` is two records, as bin/verify_offline.py's record_in_file reads it (RecordFormAmbiguous). Returns
    (the record, its one co-signature by ``cosignature_of``). Raises ValueError (the reading rule), RecordFormAmbiguous
    and CosignatureAmbiguous (each a ValueError)."""
    file = loads_strict(data)
    if not isinstance(file, dict):
        return file, cosignature_of(file)
    held = [name for name in RECORD_NAMES if _is_any_record(file.get(name))]
    if _is_any_record(file) or _is_hashless_envelope(file):
        if held:
            raise RecordFormAmbiguous("the record file is a record and holds another under %s: which one is meant is "
                                      "not read" % ", ".join(held))
        return file, cosignature_of(file)
    if len(held) > 1:
        raise RecordFormAmbiguous("the record file holds more than one record (%s): which one is meant is not read"
                                  % ", ".join(held))
    # an envelope under "receipt" counts as a record, but is not read as one (bin/verify_offline.py reads a form there)
    readable = [name for name in held if name != "receipt" or _is_record_form(file[name])]
    wrapped = readable[0] if readable else ("decision" if "decision" in file else None)
    if wrapped is None:
        return file, cosignature_of(file)
    record = file[wrapped]
    return record, cosignature_of(record, file.get("cosignature"))


def _answer_cosignature(answer: dict, envelope: Any) -> dict | None:
    """``cosignature_of`` for a /v1 answer and the record it wraps; two different ones are refused (RecordInvalid,
    ``cosignature_invalid``)."""
    try:
        return cosignature_of(envelope, answer.get("cosignature"))
    except CosignatureAmbiguous:
        raise RecordInvalid("the answer carries two co-signatures for one record (one inside its four fields, another "
                            "beside it): which one is meant is not read", "cosignature_invalid") from None


def _signed(envelope: Any) -> dict:
    if not isinstance(envelope, dict) or not all(isinstance(envelope.get(k), str) for k in ENVELOPE):
        raise RecordInvalid("record is not a four-field envelope", "record_malformed")
    if _sha256(envelope["signed_payload"]) != envelope["receipt_hash"]:
        raise RecordInvalid("receipt_hash is not the SHA-256 of signed_payload", "receipt_hash_mismatch")
    try:
        signed = loads_strict(envelope["signed_payload"])
    except ValueError:
        raise RecordInvalid("signed_payload is not read by the reading rule as a JSON object", "signed_payload_unreadable") from None
    if not isinstance(signed, dict) or not isinstance(signed.get("metadata"), dict):
        raise RecordInvalid("signed_payload carries no metadata", "signed_metadata_missing")
    for name, shown in envelope.items():
        if name in ENVELOPE or name in DISPLAY_IGNORED or name not in signed:
            continue
        if _tagged(shown) != _tagged(signed[name]):
            raise RecordInvalid(f"the record displays {name[:128]!r} with another value than its signed bytes carry",
                                "displayed_field_mismatch")
    return signed


class Gate:
    def __init__(
        self,
        client: Client,
        store: Store,
        *,
        approval_base_url: str,
        keys: KeyRegistry | None = None,
        clock: Callable[[], float] = time.time,
        not_after_seconds: int = 120,
        configured_secrets: tuple[str, ...] = (),
        require_pq: bool = False,
        allow_classical_only: bool = False,
        adopt_open_requests: bool = False,
    ):
        """``adopt_open_requests``: adopt an open request the server's act-hash lookup finds (off by default; no form
        takes a gate with it on). The lookup answers EVERY open request of the principal with that act hash: one filed
        by another gateway, another form or another caller would be adopted (``_lookup_open``)."""
        if not 0 < not_after_seconds <= 300:  # Requisition's bound on not_after
            raise ValueError("not_after_seconds must be in (0, 300]")
        if adopt_open_requests is not True and adopt_open_requests is not False:  # the bool objects: 1 is not True
            raise ValueError("adopt_open_requests is True or False")
        self.adopt_open_requests = adopt_open_requests
        if adopt_open_requests:
            log.warning("requisition-aws: ADOPTING OPEN REQUESTS (adopt_open_requests=True): an open request the "
                        "server's act-hash lookup finds is adopted, and the lookup answers open requests filed by any "
                        "form on this principal, other callers' included. No adapter form takes such a gate.")
        self.client = client
        self.store = store
        self.approval_base_url = approval_base_url.rstrip("/")
        self.keys = keys
        self.clock = clock
        self.not_after_seconds = not_after_seconds
        self.configured_secrets = configured_secrets
        self.outcome_records: list[dict] = []  # the signed outcome records, for the offline check
        self.require_pq = require_pq
        # whether a record needs an ML-DSA-87 signature is the pinned key file's statement (it holds an
        # ML-DSA-87 key of the record's signer), not the record's own ``cosign`` claim. ``require_pq`` tightens it
        # to every record; only ``allow_classical_only`` lifts the policy, and it is explicit.
        self.allow_classical_only = allow_classical_only
        if require_pq and keys is None:
            raise ValueError("require_pq needs a pinned key file: an unchecked signature proves nothing")

    def now(self) -> dt.datetime:
        return dt.datetime.fromtimestamp(self.clock(), dt.timezone.utc)

    def approval_url(self, approval_id: str | None) -> str:
        # GET /v1/sanction-requests/:id does not answer the approval request id while pending:
        # until the statement exists, the link is the console's list.
        return f"{self.approval_base_url}/approvals" + (f"/{approval_id}" if approval_id else "")

    # --- propose (deduplicated on (caller, act_hash)) -------------------------------------

    def file_or_find(self, act_type: str, args: dict, *, caller: str | list | tuple,
                     schema: canonical.ArgsSchema | None = None, tool_name: str | None = None) -> Sanction:
        """The open request THIS caller filed for these arguments, or a new one. ``caller``: the identity the form
        verified (``proposal_key``); another caller's proposal is never adopted from the store. ``tool_name``: the tool
        called; a proposal filed for another tool raises ``ToolMismatch``, the proposal row keeps it."""
        canonical.check_arguments(args, self.configured_secrets)
        if schema is not None:
            schema.validate(args, self.configured_secrets)
        act_hash = canonical.act_hash(act_type, args)
        key = proposal_key(caller, act_hash)

        for _attempt in range(2):
            existing = self.store.open_proposal(key)
            if existing is None or existing.get("state") == "filing":
                reserved, record = self.store.reserve_proposal(key, act_type, tool_name=tool_name)
                if not reserved:
                    if record.get("state") == "filing":
                        raise RequisitionError("another invocation is filing this proposal; retry")
                    existing = record
                else:
                    try:
                        found = self._lookup_open(act_hash)
                        if found is None:
                            idem = idempotency_key_for(act_hash, record["token"])
                            request_id = self.client.propose(act_type, args, idempotency_key=idem)["request_id"]
                        else:
                            request_id = found
                    except BaseException:
                        self.store.release_reservation(key, record)
                        raise
                    existing = self.store.record_filed(key, record, request_id)
                    sanction = self._read(existing["request_id"], act_type, act_hash, args, key)
                    sanction.filed_now = found is None
                    sanction.tool_name = tool_name
                    return sanction
            if existing.get("tool_name") != tool_name:
                raise ToolMismatch(f"tool_mismatch: this proposal was filed for tool {existing.get('tool_name')!r}, "
                                   f"not {tool_name!r}; refused")
            try:
                sanction = self._read(existing["request_id"], act_type, act_hash, args, key)
                sanction.tool_name = tool_name
                return sanction
            except RequisitionRefused as refusal:
                if refusal.code != "sanction_request_unknown":
                    raise
                # a stored request this caller cannot see (a rebuilt database): leave dedupe, file anew
                self.store.close_proposal(key, existing["request_id"], "sanction_request_unknown")
        raise RequisitionError("could not file or find a sanction request")

    def _lookup_open(self, act_hash: str) -> str | None:
        """A request already filed for this act_hash that can still allow, or None (also when the server has no lookup).
        Without ``adopt_open_requests`` (the default) nothing is ever adopted: the lookup is asked only while the client
        does not yet know whether the server has the route (its answer enables the propose idempotency key, which keeps a
        taken-over reservation to one request), and its rows are ignored. A refused request, or a sanctioned one whose ``spent`` is not
        stated false, is never adopted: a new call files anew. (The lookup's default already
        leaves spent ones out; this does not rely on it.)"""
        if not self.adopt_open_requests:
            if self.client.features.get("lookup") is None:
                self.client.find_by_act_hash(act_hash)  # learns whether the server has the route; nothing adopted
            return None
        rows = self.client.find_by_act_hash(act_hash)
        if not rows:
            return None
        for wanted in ("sanctioned", "pending"):
            for row in rows:
                if row["status"] != wanted:
                    continue
                if wanted == "sanctioned" and row.get("spent") is not False:
                    continue
                return row["request_id"]
        return None

    def read(self, sanction: Sanction, args: dict) -> Sanction:
        fresh = self._read(sanction.request_id, sanction.act_type, sanction.act_hash, args, sanction.proposal_key)
        fresh.tool_name = sanction.tool_name
        return fresh

    def _read(self, request_id: str, act_type: str, act_hash: str, args: dict, key: str | None) -> Sanction:
        answer = self.client.get_request(request_id)
        status = answer["status"]
        sanction = Sanction(request_id, act_type, act_hash, status, self.approval_url(None), proposal_key=key)
        if status == "refused":
            sanction.refused_code = answer.get("refused_code")
            if key is not None:
                self.store.close_proposal(key, request_id, f"refused:{sanction.refused_code}")
        elif status == "sanctioned":
            envelope = answer.get("statement")
            signed = _signed(envelope)
            md = signed["metadata"]
            if signed.get("receipt_type") != STATEMENT_TYPE:
                raise RecordInvalid("statement record has another receipt_type", "receipt_type_unexpected")
            if answer.get("statement_id") != envelope["receipt_hash"]:
                raise RecordInvalid("statement_id is not the statement's receipt_hash", "statement_id_mismatch")
            expected = {
                "request_id": request_id,
                "principal": self.client.principal,
                "act_type": act_type,
                "act_hash": act_hash,
                "act_hash_alg": canonical.ACT_HASH_ALG,
                "display_digest": canonical.display_digest(args),
            }
            wrong = [k for k, v in expected.items() if md.get(k) != v]
            if wrong:
                raise RecordInvalid(f"statement does not bind what was proposed: {wrong}", "act_hash_mismatch")
            reason = self.keys.check(envelope) if self.keys is not None else None
            if reason is not None:
                raise RecordInvalid(f"statement signature does not verify under the pinned lab key ({reason})", reason)
            pq_checked = self._cosigned(answer, envelope, md)
            self._remember(envelope)
            sanction.lab = self._lab(answer, envelope, pq_checked)
            sanction.cosignature = _answer_cosignature(answer, envelope)
            sanction.statement_id = envelope["receipt_hash"]
            sanction.statement = envelope
            sanction.approval_id = md.get("approval_request_id")
            sanction.approval_url = self.approval_url(sanction.approval_id)
            if key is not None:
                self.store.update_proposal(key, request_id, statement_id=sanction.statement_id)
        return sanction

    # --- execute (idempotent by the stored body) -----------------------------------------

    def execute(self, sanction: Sanction, args: dict, key: str) -> Decision:
        if sanction.status != "sanctioned" or not sanction.statement_id:
            raise RequisitionError("not sanctioned")
        stored = self.store.get("executes", key)
        created = False
        if stored is None:
            not_after = instant(self.now() + dt.timedelta(seconds=self.not_after_seconds))
            body = self.client.execute_body(sanction.act_type, args, sanction.statement_id, key, not_after)
            created, stored = self.store.claim_execute(key, sanction.request_id, body, not_after,
                                                       proposal_key=sanction.proposal_key, tool_name=sanction.tool_name)
        if stored.get("tool_name") != sanction.tool_name:
            raise ToolMismatch("tool_mismatch: the execute stored under this call key was made for another tool")
        return self._send(key, stored, args, replayed=not created)

    def replay_stored(self, key: str, args: dict, *, tool_name: str | None = None) -> Decision | None:
        """If an execute body is stored under ``key`` (a retry of a call already executed or
        attempted), replay it verbatim and return the decision; else None. Checked BEFORE propose:
        the proposal of an allowed call is closed, so dedupe alone would file a new request for a
        mere retry. A stored body whose ``not_after`` has passed raises StaleExecute. A stored execute made for
        another tool than ``tool_name`` (a 0.2.0 record names none) raises ``ToolMismatch``."""
        stored = self.store.get("executes", key)
        if stored is None:
            return None
        if stored.get("tool_name") != tool_name:
            raise ToolMismatch("tool_mismatch: the execute stored under this call key was made for another tool")
        return self._send(key, stored, args, replayed=True)

    def execute_fresh(self, sanction: Sanction, args: dict, nonce: str) -> Decision:
        """A second execute of the same statement under a NEW nonce (the demo's replay attempt).
        Requisition answers a signed deny ``statement_spent``."""
        return self.execute(sanction, args, nonce)

    def _send(self, key: str, stored: dict, args: dict, *, replayed: bool) -> Decision:
        not_after = parse_instant(stored["not_after"])
        if not_after is None or not_after <= self.now():
            raise StaleExecute("the stored execute body's not_after has passed; refusing to re-sign a new one")
        body = Store.body_of(stored)
        sent = loads_strict(body)
        response = self.client.execute(body)
        decision = self._check_decision(response, sent, args, replayed)
        self.store.record_response(key, response)
        # an execute record from 0.2.0 names no proposal key: its proposal (keyed on act_hash alone) is matched by no
        # caller any more, so there is nothing to close
        if (decision.allowed or decision.code in CLOSING_DENIES) and isinstance(stored.get("proposal_key"), str):
            self.store.close_proposal(
                stored["proposal_key"], stored["request_id"], "spent" if decision.allowed else decision.code
            )
        return decision

    def _check_decision(self, response: dict, sent: dict, args: dict, replayed: bool) -> Decision:
        envelope = response.get("decision")
        signed = _signed(envelope)
        md = signed["metadata"]
        if response.get("receipt_hash") != envelope["receipt_hash"]:
            raise RecordInvalid("response receipt_hash is not the decision's", "receipt_hash_mismatch")
        if signed.get("receipt_type") != DECISION_TYPE:
            raise RecordInvalid("decision record has another receipt_type", "receipt_type_unexpected")
        if md.get("verdict") != response.get("verdict") or md.get("code") != response.get("code"):
            raise RecordInvalid("the response's verdict or code is not the signed one", "displayed_field_mismatch")
        bound = ("principal", "act_type", "act_hash", "act_hash_alg", "statement_id", "nonce", "not_after")
        wrong = [k for k in bound if md.get(k) != sent.get(k)]
        if md.get("display_projection_digest") != canonical.display_digest(args):
            wrong.append("display_projection_digest")
        if wrong:
            raise RecordInvalid(f"decision does not bind what was sent: {wrong}", "act_hash_mismatch")
        if md["verdict"] == "allow":
            if md.get("exec_not_after") != response.get("exec_not_after") or parse_instant(md.get("exec_not_after")) is None:
                raise RecordInvalid("an allow without a signed exec_not_after", "exec_not_after_absent")
        # Every check above reads only the answer and what was sent. The release is taken HERE, before the steps
        # that can fail locally (the key file read, the co-signature, the position memory write): a failure there
        # must not use the approval up. Nothing is acted on from it: ``claim`` needs the Decision returned below,
        # fully verified, with the same receipt hash (module docstring).
        release_id, first_release = self._release(response, signed, envelope, md)
        checked = False
        if self.keys is not None:
            reason = self.keys.check(envelope)
            if reason is not None:
                raise RecordInvalid(f"decision signature does not verify under the pinned lab key ({reason})", reason)
            checked = True
        pq_checked = self._cosigned(response, envelope, md)
        self._remember(envelope)
        return Decision(
            verdict=md["verdict"],
            code=md.get("code"),
            statement_id=md["statement_id"],
            exec_not_after=md.get("exec_not_after"),
            decision=envelope,
            response=response,
            replayed=replayed,
            nonce=md["nonce"],
            signature_checked=checked,
            metadata=md,
            pq_checked=pq_checked,
            cosignature=_answer_cosignature(response, envelope),
            release_id=release_id,
            first_release=first_release,
            lab=checked and self._lab(response, envelope, pq_checked),
        )

    def _release(self, response: dict, signed: dict, envelope: dict, md: dict) -> tuple[str | None, bool]:
        """``(release_id, first release?)`` of an execute answer that binds what was sent; its signature is NOT
        checked yet (see ``_check_decision``). For an allow the two unsigned members are REQUIRED and typed:
        ``replayed`` a JSON boolean (``"false"``, ``0`` and ``null`` are not ``false``), ``release_id`` the nonce
        claim the payload names, in the form Requisition issues (a lower-case UUID; nothing else is written). A
        first release (``replayed`` exactly ``false``) is taken into the store here, write-once, keyed on
        (``release_id``, the envelope's receipt hash: the SHA-256 of the payload, checked by ``_signed``). It
        counts only for a verified decision of that same hash (``release_held``); another payload's release for
        the same ``release_id`` is another row and refuses nothing. A deny runs nothing: its members are read as
        given and never refused."""
        release_id, replayed = response.get("release_id"), response.get("replayed")
        if md["verdict"] != "allow":
            return (release_id if isinstance(release_id, str) and release_id else None), replayed is False
        if not isinstance(replayed, bool) or not isinstance(release_id, str) or not release_id:
            raise ReleaseInvalid(RELEASE_UNSTATED, "the allow's answer does not say whether it is the first release "
                                 "of its nonce claim (it needs a boolean `replayed` and a `release_id`): a server "
                                 "that predates the release members, or an altered answer; never a pass")
        if not RELEASE_ID_FORM.match(release_id):
            raise ReleaseInvalid(RELEASE_UNSTATED, "the answer's release_id is not a nonce claim id as Requisition "
                                 "issues them (a lower-case UUID): an altered answer; never a pass")
        if signed.get("subject_type") != NONCE_CLAIM_TYPE or signed.get("subject_id") != release_id:
            raise ReleaseInvalid(RELEASE_MISMATCH, "the answer's release_id is not the nonce claim the signed "
                                 "decision names (its signed subject_id)")
        if replayed is False:
            self.store.take_release(release_id, envelope["receipt_hash"],
                                    {"statement_id": md["statement_id"], "nonce": md["nonce"]})
        return release_id, replayed is False

    def release_held(self, decision: Decision) -> bool:
        """Does THIS STORE hold the first release of this allow? Read from the store, never from the answer: the
        store holds it only because an answer for this ``release_id`` said ``replayed: false`` here (``_release``).
        ``decision`` is a fully verified Decision, and the release must be recorded under ITS receipt hash (the
        store's key is the pair): a release recorded from an answer that then failed its signature check is of
        another payload (another key, never read here), or of this very payload (in which case it is this
        decision's release). True for the instance that received the first
        release, also when it asks again (its own retry is answered ``replayed: true``); False for every other
        instance, and for a deny."""
        if not decision.allowed or not isinstance(decision.release_id, str) or not decision.release_id:
            return False
        receipt_hash = decision.decision["receipt_hash"]
        held = self.store.release_of(decision.release_id, receipt_hash)
        return isinstance(held, dict) and held.get("receipt_hash") == receipt_hash

    def report_outcome(self, decision: Decision, succeeded: bool, result: Any,
                       detail_code: str | None = None) -> str:
        """The outcome record for an allow that was acted on. Returns ``recorded``,
        ``recorded (replayed)``, ``unsupported`` (the server predates the route) or
        ``not recorded: <reason>``. Never raises: the effect has already happened."""
        if not decision.allowed:
            return "not recorded: not an allow"
        digest = result_digest(result)
        try:
            answer = self.client.report_outcome(decision.statement_id, decision.decision["receipt_hash"],
                                                "succeeded" if succeeded else "failed", digest, detail_code)
        except RequisitionRefused as refusal:
            return f"not recorded: {refusal.code} (HTTP {refusal.status})"
        except (RequisitionError, ValueError) as error:
            return f"not recorded: {type(error).__name__}"
        if answer is None:
            return "unsupported"
        record = answer.get("record")
        if not _is_signed_outcome(record, decision):
            return "not recorded: the answer carries no outcome record bound to this allow"
        if self.keys is None:  # position memory: an unverified record is never remembered
            return "not recorded: no pinned key file"
        reason = self.keys.check(record)
        if reason is not None:
            return f"not recorded: the outcome record's signature does not verify under the pinned lab key ({reason})"
        try:
            admission = self.store.admit(record)
        except ValueError:
            return "not recorded: the outcome record carries no chain position"
        if not admission.admitted:
            return f"not recorded: {admission.code} (evidence kept)"
        try:
            cosignature = cosignature_of(record, answer.get("cosignature"))
        except CosignatureAmbiguous:
            return "not recorded: the answer carries two co-signatures for the outcome record"
        self.outcome_records.append({"record": record, "cosignature": cosignature,
                                     "statement_id": decision.statement_id})
        return "recorded"

    def _cosigned(self, answer: dict, envelope: dict, md: dict) -> bool:
        """True when an ML-DSA-87 signature over this record's bytes was checked here (the record's
        own, or its co-signature). Raises RecordInvalid on any co-signature defect, a stripped
        co-signature, or (``require_pq``) no ML-DSA-87 signature at all."""
        primary_pq = self.keys is not None and self.keys.algorithm(envelope["key_id"]) == "mldsa87"
        # ONE RECORD, ONE ANSWER (cosignature_of): a value that is not a four-field envelope of text members (null,
        # empty, another type) is none, so the record that says it is co-signed and carries such a value was stripped
        cos = _answer_cosignature(answer, envelope)
        cosign = md.get("cosign")
        status = cosign.get("status") if isinstance(cosign, dict) else None
        if cos is None:
            if status == "signed":
                raise RecordInvalid("the record says it is co-signed (cosign.status signed) but no co-signature came: "
                                    "stripped", "cosignature_stripped")
            if not primary_pq and (self.require_pq or self._pq_by_policy(envelope)):
                raise RecordInvalid(f"no ML-DSA-87 signature: cosign.status is {status or 'absent'} (post-quantum required"
                                    + ("" if self.require_pq else " by the pinned key file: it holds an ML-DSA-87 key of this signer") + ")",
                                    "pq_missing")
            return primary_pq
        if cos["signed_payload"] != envelope["signed_payload"] or cos["receipt_hash"] != envelope["receipt_hash"]:
            raise RecordInvalid("the co-signature does not cover the record's own bytes", "cosignature_invalid")
        if status != "signed" or cos["key_id"] != cosign.get("key_id"):
            raise RecordInvalid("the co-signature's key_id is not the signed cosign.key_id, or cosign.status is not signed",
                                "cosignature_invalid")
        if self.keys is None:
            return False
        if self.keys.algorithm(cos["key_id"]) != "mldsa87" or not self.keys.verify(cos, cosignature=True):
            reason = self.keys.check(cos, cosignature=True)
            raise RecordInvalid("the ML-DSA-87 co-signature does not verify under the pinned key file"
                                f" ({reason or 'not an ML-DSA-87 key'})",
                                "cosignature_malformed" if reason == "signature_malformed" else "cosignature_invalid")
        return True

    def _lab(self, answer: dict, envelope: dict, pq_checked: bool) -> bool:
        """ONE DEFAULT ACCEPT SET: True unless A KMS PASS: the record's signed signer is kms and every key file entry
        that holds a key that signed what was checked here (the record's, and a co-signature's ``_cosigned`` verified)
        says signer kms. A lab pass is never a trust root."""
        if self.keys is None:
            return False
        cos = _answer_cosignature(answer, envelope)
        cosigned = pq_checked and cos is not None and self.keys.algorithm(envelope["key_id"]) != "mldsa87"
        return self.keys.is_lab_record(envelope) or (cosigned and self.keys.is_lab_key(cos["key_id"]))

    def _pq_by_policy(self, envelope: dict) -> bool:
        return (self.keys is not None and not self.allow_classical_only and self.keys.pq_expected(envelope))

    # --- the position memory and the claim (fence.py) -------------------------------------------

    def _remember(self, envelope: dict) -> fence.Admission:
        """Every signed record read, after its signature checks: remembered by its signed position; a
        different record at a held position is refused (both kept as evidence). Without a pinned key
        file nothing was verified, so nothing is remembered: refused (fail closed)."""
        if self.keys is None:
            raise RecordInvalid("no pinned key file: an unverified record is never remembered; refused", "key_file_absent")
        try:
            admission = self.store.admit(envelope)
        except ValueError:
            raise RecordInvalid("the signed record carries no chain position", "chain_position_absent") from None
        if not admission.admitted:
            raise fence.refuse(admission.code)
        return admission

    def claim(self, decision: Decision, info: dict) -> fence.Admission:
        """The one claim before acting on an allow, persisted before the effect. First the release: this store
        must hold the allow's first release (``release_held``), else ``allow_already_released`` and nothing is
        written. Then, in one transaction, the statement and the approval its statement named (as read here).
        ``.code`` None: act; otherwise never act."""
        if not self.release_held(decision):
            return fence.Admission(fence.ALLOW_ALREADY_RELEASED)
        return self.store.admit(decision.decision, spend={"statement_id": decision.statement_id,
                                                          "approval_request_id": None, **info})

    def runnable(self, decision: Decision) -> bool:
        """An allow may be acted on only before its signed exec_not_after."""
        until = parse_instant(decision.exec_not_after)
        return decision.allowed and until is not None and self.now() < until
