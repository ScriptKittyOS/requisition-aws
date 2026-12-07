# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""Ed25519 checks of lab records inside the adapter (optional; ``bin/lab-verify`` is the offline check).

A lab record is the four-field envelope ``{signature, key_id, signed_payload, receipt_hash}``;
the signature is Ed25519 over the UTF-8 bytes of
``signed_payload`` and ``receipt_hash`` is their SHA-256 (the public receipt verifier,
``verify_receipt.py``, checks both). The key file is what ``GET /v1/keys``
serves: ``{"entries": [{key_id, algorithm, public_key (base64),
public_key_fingerprint (sha256 hex of the raw key), status, ...}]}``.

THE KEY RULE (the issuing server's key rule is its text,
tests/vectors/key_rule_vectors.v1.json its vectors, run against every verifier). For a record whose signed
``occurred_at`` is T and a key entry E, in this order: status ``compromised``/``revoked`` -> ``key_revoked``;
status not ``active``/``retired`` (or ``retired`` with no valid_to) -> ``key_status_unusable``; valid_from/valid_to
unreadable -> ``key_window_unreadable``; T unreadable -> ``signed_instant_unreadable``; not
valid_from <= T < valid_to (valid_to null: open) -> ``key_not_valid_at_signing``; an accepted-signers set is
given and E.signer is not in it -> ``signer_not_accepted``. ONE PUBLIC KEY, ONE STANDING: the rule is applied to every
held entry whose public key is the record's entry's (``key_standing_of_entries``), and the first refusal in the rule's
order is the answer, so one public key under two ids takes the strictest standing of its entries (a revoked, compromised
or retired entry beats an active one; the narrower window holds). THE KEY FILE IS ONE TRUST ROOT (default deny): once
the record's own entry is held, every other entry of the key file must pass its own form (an object; a key_id that is
text; a public_key that is canonical base64 of its algorithm's length; a public_key_fingerprint that is the SHA-256 of
those bytes; a valid_from that is an instant and a valid_to that is null or an instant), else the record is refused
``key_file_malformed``: no entry is dropped in silence, so a compromised entry in a form this file does not read never
leaves its key's standing. THE KEY ID IS BOUND: where the signed metadata names
a ``key_id``, the envelope's key_id must be that text (``key_id_mismatch``); a co-signature is bound by the caller to the
signed ``cosign.key_id`` instead (``check(..., cosignature=True)``). Otherwise the signature is checked. ``check``
returns the reason (or ``signature_invalid`` / ``registry_missing_key`` / ``key_file_unreadable``); ``verify`` is
``check is None``.

An entry with ``"algorithm": "mldsa87"`` (the lab's ML-DSA-87 seat: key id
``requisition_lab_dev_mldsa87_v0``, a 2,592-byte public key) is checked as pure ML-DSA-87 with the
empty context over the same bytes, by the vendored verifier
(``requisition_aws.pq``), under the same key rule as an Ed25519 key (a retired ML-DSA-87 key still verifies
its own window).

An Ed25519 key is held only when it is a canonical point encoding of a point of the PRIME-ORDER subgroup other than the
identity (``ed25519_key_acceptable``: [L]P is the identity; small-order and mixed-order keys are
refused, on which verifiers that reduce h mod L and verifiers that do not answer differently for one signature), and a
signature is checked only when its R is canonical and S < L (``ed25519_signature_canonical``). ``from_bytes`` skips any
other entry, as requisition-ts's ``KeyRegistry.fromBytes`` does (@noble/curves 2.4.0 ``Point.fromBytes(bytes, false)``,
strict, then ``isTorsionFree()``), and the constructor refuses one. Without it, the identity key verifies R = identity,
S = 0 for every message. The key file is read with ``client.loads_strict``.

ONE DEFAULT ACCEPT SET. ``KeyRegistry(...)``, ``from_bytes`` and ``from_file`` accept the signer ``kms`` alone unless
given ``accept_signers`` (since 0.3.0; before, their default was every signer): a development key's record is refused
``signer_not_accepted``. ``accept_signers=None`` accepts every signer, explicitly; ``from_env`` reads the same default
from ``REQUISITION_ACCEPT_SIGNERS``. A pass is a KMS pass only when the record's signed ``metadata.signer`` is ``kms``
and every entry of the key file that holds the record's public key says signer ``kms``; any other pass is a LAB PASS:
``judge`` answers it with ``lab`` true, ``is_lab_record`` says so of a record, and ``is_lab_key`` of a key id (true
unless every entry that holds that key's public key says ``kms``). ``check`` and ``verify`` are unchanged in form.

LIMIT: a key fetched from the lab itself is the lab key, served by the lab, not a trust root.
Pin the file once (``from_bytes``) and the adapter at least notices a key change.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import threading
import time

from . import pq
from .client import loads_strict
from .settings import seconds, signer_labels

ED25519 = "ed25519"
MLDSA87 = "mldsa87"


class KeyError_(Exception):
    """A key file or key configuration that is not read. ``.code`` is its code in the conformance corpus's one code
    table (the TypeScript KeyFileError's): key_file_unreadable, key_algorithm_unknown, registry_duplicate_key,
    key_config_invalid, key_not_prime_order, verifier_unavailable."""

    def __init__(self, message: str = "", code: str = "key_file_unreadable"):
        super().__init__(message)
        self.code = code


# --- THE KEY RULE (one function, copied into bin/verify_chain.py and bin/verify_offline.py, which run under -I
# and cannot import this package; tests/test_key_rule.py pins the three sources equal and runs the vectors) ------

_INSTANT_SHAPE = "dddd-dd-ddTdd:dd:ddZ"


def _is_instant(value):
    """Exactly ``YYYY-MM-DDTHH:MM:SSZ`` (ASCII digits only), the one spelling every verifier accepts, naming a real date
    and time (the record format specification, section 1.3): month 01 to 12, a day that month has in that year of the
    proleptic Gregorian calendar, hour 00 to 23, minute and second 00 to 59. A text of that form that names no real date
    or time (30 February, 24:00:00, a leap second) is not an instant, and is never compared as text."""
    if not (isinstance(value, str) and len(value) == 20
            and all((c in "0123456789") if m == "d" else c == m for c, m in zip(value, _INSTANT_SHAPE))):
        return False
    year, month, day = int(value[0:4]), int(value[5:7]), int(value[8:10])
    if not 1 <= month <= 12 or int(value[11:13]) > 23 or int(value[14:16]) > 59 or int(value[17:19]) > 59:
        return False
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    return 1 <= day <= (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[month - 1]


def key_standing(entry, occurred_at, accept_signers=None):
    """None when ``entry`` may be used for a record signed at ``occurred_at``, else the reason. See the module doc."""
    if accept_signers is not None and not accept_signers:
        raise ValueError("an empty accepted-signers set is a configuration error, never 'any'")
    status = entry.get("status")
    if status in ("compromised", "revoked"):
        return "key_revoked"
    if status not in ("active", "retired"):
        return "key_status_unusable"
    valid_from, valid_to = entry.get("valid_from"), entry.get("valid_to")
    if status == "retired" and valid_to is None:
        return "key_status_unusable"  # retired with no end is no standing at all
    if not _is_instant(valid_from) or (valid_to is not None and not _is_instant(valid_to)):
        return "key_window_unreadable"
    if not _is_instant(occurred_at):
        return "signed_instant_unreadable"
    if occurred_at < valid_from or (valid_to is not None and occurred_at >= valid_to):
        return "key_not_valid_at_signing"
    signer = entry.get("signer")  # a list or an object is no label: it is not accepted, and no set is asked for it
    if accept_signers is not None and (isinstance(signer, (list, dict)) or signer not in accept_signers):
        return "signer_not_accepted"
    return None


_KEY_RULE_ORDER = ("key_revoked", "key_status_unusable", "key_window_unreadable", "signed_instant_unreadable",
                   "key_not_valid_at_signing", "signer_not_accepted")


def key_standing_of_entries(entries, occurred_at, accept_signers=None):
    """THE KEY RULE over every well-formed entry that holds one public key, the record's own entry among them: None when
    each of them lets the key sign at ``occurred_at``, else the first reason in the rule's order. One public key under
    two ids takes the strictest standing of its entries: a revoked, compromised or retired entry beats an active one,
    and the narrower window holds."""
    reasons = [key_standing(entry, occurred_at, accept_signers) for entry in entries]
    refused = [reason for reason in reasons if reason is not None]
    return min(refused, key=_KEY_RULE_ORDER.index) if refused else None



# --- ED25519 KEY MATERIAL : one text in keys.py, verify_chain.py, bin/lab-verify and Requisition's log checker ---
# edwards25519 (RFC 8032 section 5.1): p, the prime group order L, d, and sqrt(-1) = 2^((p-1)/4)
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, -1, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)
_IDENTITY = (0, 1)


def _decode_canonical_point(raw: bytes) -> tuple[int, int] | None:
    """RFC 8032 section 5.1.3, strictly: None for y >= p (step 1), no square root (step 3), or x = 0 with
    the sign bit set (step 4)."""
    if len(raw) != 32:
        return None
    n = int.from_bytes(raw, "little")
    sign, y = n >> 255, n & ((1 << 255) - 1)
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, -1, _P) % _P  # d is not a square, so d*y^2 + 1 is never 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P:
        return None
    if x == 0 and sign:  # x = 0 only for y = 1 or p-1, both small order: kept for RFC 8032 conformance
        return None
    if x & 1 != sign:
        x = _P - x
    return x, y


def _add(a: tuple[int, int], b: tuple[int, int]) -> tuple[int, int]:
    """a + b by the complete twisted Edwards addition law (a = -1; RFC 8032 section 5.1.4, affine); also the doubling."""
    (x1, y1), (x2, y2) = a, b
    t = _D * x1 * x2 * y1 * y2 % _P
    return (x1 * y2 + x2 * y1) * pow(1 + t, -1, _P) % _P, (y1 * y2 + x1 * x2) * pow(1 - t, -1, _P) % _P


def _multiply(point: tuple[int, int], n: int) -> tuple[int, int]:
    result = _IDENTITY
    while n:
        if n & 1:
            result = _add(result, point)
        point = _add(point, point)
        n >>= 1
    return result


def ed25519_key_acceptable(raw: bytes) -> bool:
    """A canonical encoding (RFC 8032 5.1.3, strict) of a point of the PRIME-ORDER subgroup other than the identity:
    [L]P is the identity. That refuses the eight small-order points, every non-canonical encoding AND every mixed-order
    point (a prime-order point plus a torsion point), on which verifiers that reduce h mod L (OpenSSL) and verifiers that
    do not (verify_receipt.py) answer differently for the same signature. An honest key a*B is always prime order."""
    point = _decode_canonical_point(raw) if isinstance(raw, (bytes, bytearray)) else None
    return point is not None and point != _IDENTITY and _multiply(point, _L) == _IDENTITY


def ed25519_signature_canonical(signature: bytes) -> bool:
    """64 bytes, R a canonical point encoding (the same strict decode as a key) and S < L. Every verifier in this
    repository refuses a signature that fails this rule. The Python verifier of the published receipt-verification
    release r4 (verify_receipt.py) predates the rule (2026-11-13) and accepts a non-canonical R."""
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
        return False
    return _decode_canonical_point(bytes(signature[:32])) is not None and int.from_bytes(signature[32:], "little") < _L


def b64_canonical(text):
    """Canonical base64 only (the rule every offline verifier reads base64 by): the padded standard
    alphabet, and the text must be what encoding its bytes gives back, so the unused low bits of the last character are
    zero. Any other text (and anything that is not text) has no bytes: None."""
    if not isinstance(text, str):
        return None
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw if base64.b64encode(raw).decode("ascii") == text else None


def _signed(envelope):
    """The strictly parsed signed_payload of a record when it is an object, else None."""
    try:
        signed = loads_strict(envelope["signed_payload"])
    except (ValueError, KeyError, TypeError):
        return None
    return signed if isinstance(signed, dict) else None


def _occurred_at(envelope):
    """The signed instant of a record: ``occurred_at`` of its strictly parsed signed_payload, else None."""
    signed = _signed(envelope)
    return signed.get("occurred_at") if signed is not None else None


def signed_key_id_differs(envelope):
    """True when the record's signed metadata names a ``key_id`` (whatever its value) that is not the envelope's
    key_id: the key_id is outside the signed bytes, and the signed one is the record's own (key_id_mismatch)."""
    signed = _signed(envelope)
    metadata = signed.get("metadata") if signed is not None else None
    return isinstance(metadata, dict) and "key_id" in metadata and metadata["key_id"] != envelope.get("key_id")


def _parse(data: bytes):
    """(Ed25519 keys, ML-DSA-87 keys, meta) of a key file. EVERY status is held (with its window and signer): what a
    key may sign is the rule's, decided at ``check``, so a retired or revoked key answers with its reason."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa: F401
    except ImportError as error:  # fail closed: a configured check that cannot run is refused
        raise KeyError_("the 'cryptography' package is needed for in-process signature checks",
                        "verifier_unavailable") from error
    try:
        parsed = loads_strict(data)
    except ValueError as error:
        raise KeyError_(f"key file is not strict JSON: {error}") from error
    entries = parsed.get("entries") if isinstance(parsed, dict) else None
    if not isinstance(entries, list):
        raise KeyError_("key file has no entries list")
    keys: dict[str, bytes] = {}
    ml: dict[str, bytes] = {}
    meta: dict[str, dict] = {}
    refused: dict[str, str] = {}
    # THE KEY FILE IS ONE TRUST ROOT: the key id of every entry that fails its own form (an object() for an entry with
    # no key id that is text, so it is never the record's); check() refuses a record whose key file holds another one
    malformed: list = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            malformed.append(object())
            continue
        if entry.get("algorithm") not in (ED25519, MLDSA87):
            # KEY FILE FORM (PQ-EXPECT step 1): a misspelt algorithm would switch the post-quantum expectation off
            raise KeyError_(f"key file entry {index} ({str(entry.get('key_id'))[:128]!r}) names algorithm "
                            f"{str(entry.get('algorithm'))[:64]!r}: ed25519 or mldsa87 only (key_algorithm_unknown)",
                            "key_algorithm_unknown")
        pq_entry = entry["algorithm"] == MLDSA87
        key_id = entry.get("key_id")
        if not isinstance(key_id, str):
            malformed.append(object())
            continue
        if key_id in keys or key_id in ml or key_id in refused:
            raise KeyError_(f"key file names {key_id!r} twice", "registry_duplicate_key")
        # KEY ENTRY FORM: the fingerprint is present and is the SHA-256 of the canonical bytes of public_key; an entry
        # that fails it is held as refused (key_fingerprint_mismatch), never as no entry, so its records are told why
        raw = b64_canonical(entry.get("public_key"))
        if raw is None or hashlib.sha256(raw).hexdigest() != entry.get("public_key_fingerprint"):
            refused[key_id] = "key_fingerprint_mismatch"
            malformed.append(key_id)
            continue
        size = pq.MLDSA87_PUBLIC_BYTES if pq_entry else 32
        if len(raw) != size:
            refused[key_id] = "key_public_key_malformed"
            malformed.append(key_id)
            continue
        # the window's form: a record of this key id is told key_window_unreadable by the key rule; any other record of
        # this key file is refused key_file_malformed
        valid_to = entry.get("valid_to")
        if not _is_instant(entry.get("valid_from")) or (valid_to is not None and not _is_instant(valid_to)):
            malformed.append(key_id)
        if not pq_entry and not ed25519_key_acceptable(raw):  # skipped, as requisition-ts keys.ts:86
            continue
        (ml if pq_entry else keys)[key_id] = raw
        meta[key_id] = {name: entry.get(name) for name in ("status", "valid_from", "valid_to", "signer")}
    meta[_REFUSED] = refused
    meta[_MALFORMED] = malformed
    meta[_PQ_PINNED] = any(isinstance(e, dict) and e.get("algorithm") == MLDSA87 for e in entries)
    return keys, ml, meta


# ONE DEFAULT ACCEPT SET: the signers the constructors accept when they are given none
DEFAULT_ACCEPT_SIGNERS = frozenset({"kms"})
KMS_SIGNER = "kms"


class KeyVerdict(tuple):
    """``judge``'s answer: ``reason`` (None when the record verifies, else the reason ``check`` gives) and ``lab`` (True
    when it verifies under a key whose entry's signer is not ``kms``: a lab pass, never a trust root)."""

    __slots__ = ()

    def __new__(cls, reason, lab):
        return super().__new__(cls, (reason, lab))

    reason = property(lambda self: self[0])
    lab = property(lambda self: self[1])
    ok = property(lambda self: self[0] is None)


def _signers(accept_signers):
    if accept_signers is None:
        return None
    if isinstance(accept_signers, str):
        raise KeyError_("accept_signers is a set of signer labels, not a string", "key_config_invalid")
    signers = frozenset(accept_signers)
    if not signers:
        raise KeyError_("accept_signers is empty: an empty accepted-signers set is a configuration error, never 'any'",
                        "key_config_invalid")
    return signers


class _Source:
    def __init__(self, path, max_age, clock):
        self.path, self.max_age, self.clock = path, max_age, clock
        self.stamp = None
        self.loaded_at = 0.0
        self.failed = None


# the meta member under which _parse hands over the entries the KEY ENTRY FORM refused (key id -> reason)
_REFUSED = object()
# the meta member saying the file holds an mldsa87 entry (PQ-EXPECT step 2)
_PQ_PINNED = object()
# the meta member under which _parse hands over the key ids of the entries that fail their own form (THE KEY FILE IS ONE
# TRUST ROOT)
_MALFORMED = object()


class KeyRegistry:
    def __init__(self, entries: dict[str, bytes], mldsa87: dict[str, bytes] | None = None, *,
                 meta: dict[str, dict] | None = None, accept_signers=DEFAULT_ACCEPT_SIGNERS):
        for key_id, raw in entries.items():
            if not ed25519_key_acceptable(raw):  # never held, however the registry is built
                raise KeyError_(f"Ed25519 key {key_id!r} is small-order or not a canonical encoding", "key_not_prime_order")
        self._keys = entries
        self._mldsa87 = mldsa87 or {}
        self._meta = meta or {}  # a key with no meta has no standing: refused (default deny)
        self.accept_signers = _signers(accept_signers)
        self._source = None
        self._lock = threading.RLock()

    # --- construction ------------------------------------------------------------------------------

    @classmethod
    def from_bytes(cls, data: bytes, *, accept_signers=DEFAULT_ACCEPT_SIGNERS) -> "KeyRegistry":
        keys, ml, meta = _parse(data)
        return cls(keys, ml, meta=meta, accept_signers=accept_signers)

    @classmethod
    def from_file(cls, path: str, *, accept_signers=DEFAULT_ACCEPT_SIGNERS, max_age_seconds: float = 300.0,
                  clock=time.time) -> "KeyRegistry":
        """The key file read from ``path`` and re-read when it changes (its mtime, size or inode) or at the latest
        every ``max_age_seconds``, so a retirement or revocation reaches a running gate. A file that cannot be
        read or parsed on a re-read fails CLOSED (every check answers ``key_file_unreadable``) until a good read."""
        if not max_age_seconds > 0:
            raise KeyError_("max_age_seconds must be positive", "key_config_invalid")
        with open(path, "rb") as handle:
            data = handle.read()
        registry = cls.from_bytes(data, accept_signers=accept_signers)
        registry._source = _Source(path, max_age_seconds, clock)
        registry._source.stamp = cls._stamp(path)
        registry._source.loaded_at = clock()
        return registry

    @classmethod
    def from_env(cls, env: dict) -> "KeyRegistry":
        """The entry points' key file: ``REQUISITION_KEYS_FILE`` (required), ``REQUISITION_ACCEPT_SIGNERS`` (comma
        separated signer labels; default ``kms``: KMS custody bounds what verifies; ``any`` lifts it; empty is
        refused) and ``REQUISITION_KEYS_MAX_AGE_SECONDS`` (default 300, the bound on a stale key file: a finite decimal
        above zero, anything else refuses to start, settings.py)."""
        # one closed set (settings.signer_labels): no trimming, no case folding; " any " is refused, never "any"
        accept = signer_labels(env, "REQUISITION_ACCEPT_SIGNERS", "kms")
        return cls.from_file(env["REQUISITION_KEYS_FILE"], accept_signers=accept,
                             max_age_seconds=seconds(env, "REQUISITION_KEYS_MAX_AGE_SECONDS", 300))

    @staticmethod
    def _stamp(path):
        try:
            st = os.stat(path)
        except OSError:
            return None
        return (st.st_mtime_ns, st.st_size, st.st_ino)

    def _refresh(self):
        source = self._source
        if source is None:
            return
        with self._lock:
            stamp = self._stamp(source.path)
            if stamp == source.stamp and source.clock() - source.loaded_at < source.max_age:
                return
            try:
                with open(source.path, "rb") as handle:
                    keys, ml, meta = _parse(handle.read())
            except (OSError, KeyError_) as error:
                source.failed = str(error)
                self._keys, self._mldsa87, self._meta = {}, {}, {}
            else:
                source.failed = None
                self._keys, self._mldsa87, self._meta = keys, ml, meta
            source.stamp, source.loaded_at = stamp, source.clock()

    # --- queries -----------------------------------------------------------------------------------

    def algorithm(self, key_id: str) -> str | None:
        self._refresh()
        if key_id in self._keys:
            return ED25519
        if key_id in self._mldsa87:
            return MLDSA87
        return None

    def status_of(self, key_id: str) -> str | None:
        self._refresh()
        return (self._meta.get(key_id) or {}).get("status")

    def pq_expected(self, envelope: dict) -> bool:
        """True when the pinned file holds an entry whose algorithm is mldsa87 (PQ-EXPECT): the expectation is the key
        file's and the flags' alone, never the record's (its signer, its signed instant, its own ``cosign`` claim) nor
        the entry's standing. ``envelope`` is kept as the argument for the callers. Holding an ML-DSA-87 key is enough
        on every construction path: a registry built with the constructor carries no flag from a file, and its keys
        decide (no construction path leaves the expectation off)."""
        self._refresh()
        return bool(self._mldsa87) or bool(self._meta.get(_PQ_PINNED))

    def check(self, envelope: dict, *, cosignature: bool = False) -> str | None:
        """None when the record's signature verifies under a key the rule lets sign at its signed instant, else the
        reason (the rule's, ``key_id_mismatch``, or ``registry_missing_key``, ``key_file_malformed``,
        ``signature_invalid``, ``key_file_unreadable``). ``cosignature``: the envelope is a co-signature over a record's bytes, whose key the
        caller binds to the signed cosign.key_id; the record's own metadata.key_id is then not its key's."""
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        self._refresh()
        if self._source is not None and self._source.failed is not None:
            return "key_file_unreadable"
        if not isinstance(envelope, dict):
            return "signature_invalid"
        key_id = envelope.get("key_id")
        ml_raw = self._mldsa87.get(key_id)
        raw = self._keys.get(key_id)
        if ml_raw is None and raw is None:
            refused = self._meta.get(_REFUSED) or {}
            return refused.get(key_id, "registry_missing_key") if isinstance(key_id, str) else "registry_missing_key"
        # THE KEY FILE IS ONE TRUST ROOT: another entry of the key file that fails its own form refuses the record
        if any(other != key_id for other in self._meta.get(_MALFORMED) or ()):
            return "key_file_malformed"
        # ONE PUBLIC KEY, ONE STANDING: every held entry of the same algorithm whose key is this entry's is judged
        held, selected = (self._mldsa87, ml_raw) if ml_raw is not None else (self._keys, raw)
        group = [self._meta.get(other) or {} for other, other_raw in held.items() if other_raw == selected]
        reason = key_standing_of_entries(group, _occurred_at(envelope), self.accept_signers)
        if reason is not None:
            return reason
        if not cosignature and signed_key_id_differs(envelope):
            return "key_id_mismatch"
        # a signature that has no canonical bytes, or not the algorithm's length, is malformed (canonical base64)
        signature = b64_canonical(envelope.get("signature"))
        if signature is None or len(signature) != (pq.MLDSA87_SIGNATURE_BYTES if ml_raw is not None else 64):
            return "signature_malformed"
        try:
            message = envelope["signed_payload"].encode("utf-8")
            if ml_raw is not None:
                return None if pq.verify_mldsa87(ml_raw, signature, message) else "signature_invalid"
            if not ed25519_signature_canonical(signature):
                return "signature_invalid"
            Ed25519PublicKey.from_public_bytes(raw).verify(signature, message)
            return None
        except (InvalidSignature, binascii.Error, ValueError, TypeError, KeyError, AttributeError):
            return "signature_invalid"

    def verify(self, envelope: dict, *, cosignature: bool = False) -> bool:
        return self.check(envelope, cosignature=cosignature) is None

    def is_lab_key(self, key_id) -> bool:
        """True unless ``key_id`` is held and every held entry of the key file that holds its public key (the same
        algorithm, the same bytes: ONE PUBLIC KEY, ONE STANDING) says signer ``kms``: a pass under it is a lab pass."""
        self._refresh()
        if not isinstance(key_id, str):
            return True
        held = self._mldsa87 if key_id in self._mldsa87 else self._keys
        raw = held.get(key_id)
        if raw is None:
            return True
        return any((self._meta.get(other) or {}).get("signer") != KMS_SIGNER
                   for other, other_raw in held.items() if other_raw == raw)

    def is_lab_record(self, envelope) -> bool:
        """True unless the record is A KMS PASS's: its signed ``metadata.signer`` is ``kms`` and its key is not a lab key
        (``is_lab_key``)."""
        if not isinstance(envelope, dict):
            return True
        signed = _signed(envelope)
        metadata = signed.get("metadata") if signed is not None else None
        signer = metadata.get("signer") if isinstance(metadata, dict) else None
        return signer != KMS_SIGNER or self.is_lab_key(envelope.get("key_id"))

    def judge(self, envelope: dict, *, cosignature: bool = False) -> KeyVerdict:
        """``check``'s reason, and whether a pass is a lab pass (ONE DEFAULT ACCEPT SET, the module doc)."""
        reason = self.check(envelope, cosignature=cosignature)
        return KeyVerdict(reason, reason is None and self.is_lab_record(envelope))
