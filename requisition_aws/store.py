# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The adapter's idempotency store.

Why it exists: Requisition's propose has no idempotency key and no lookup by ``act_hash``
(its propose body has no nonce member, and it has no such route), and an exact
execute retry must resend the same body, ``not_after`` included.
So the adapter remembers, before each call:

* ``proposals``: keyed on (the caller, ``act_hash``) (``gate.proposal_key``; 0.2.0 keyed on ``act_hash`` alone, and
  such a row is matched by no caller now). Holds the ``request_id`` filed. A record whose statement is spent (or
  otherwise closed) is moved to ``closed`` and never matched again, so a genuinely new call files anew.
* ``executes``: keyed on the call's idempotency key (``sha256(gateway | mcp_session_id |
  jsonrpc_id | act_hash)`` for the interceptor; the tool-use id for the Strands hook). Holds the
  request id and the EXACT execute body bytes; a retry replays them verbatim; a stored ``not_after``
  in the past fails closed.
* ``ran``: the "tool ran" claim per statement, written before the effect (all three forms).
* ``releases``: the first release of an allow, keyed on (the server's ``release_id``, the decision's receipt
  hash): the nonce claim, a lower-case UUID checked against the payload's ``subject_id``, and the SHA-256 of that
  payload. Written ONLY from an answer that says ``replayed: false``, never overwritten or removed. It is written
  before the decision's signature is checked (so a local failure there does not use the approval up) and counts
  only for a verified decision of the same receipt hash: an allow is acted on only when this store holds its
  release (gate.py, fence.py). Keyed on the pair, a release recorded from an altered payload is a row of its own
  and never stands in the way of the genuine payload's.
* F1 (fence.py): ``positions`` (every signed record read, by its signed (chain_scope,
  sequence)), ``approvals`` (the approval-keyed spend), ``statement_approvals`` (statement id -> the
  approval it names, as read) and ``evidence`` (equivocation pairs). ``admit`` checks and writes them,
  and the claim, in ONE transaction.

The form: one local JSON file. Every mutation runs under an exclusive ``flock`` on a sidecar lock
file, re-reads the file, applies a conditional change (create-if-absent / compare-and-set), writes a
temp file, fsyncs it and ``os.replace``s it over the store (atomic on POSIX), then fsyncs the
directory. It is durable on one host only; a Lambda's /tmp is per execution environment, so the
interceptor needs a durable conditional-write store when deployed (not built here).

ONE INSTANCE, SAID OUT LOUD (``from_env``): this file is seen by one instance. The entry points (the interceptor's
and the target's ``from_env``) get their store here and nowhere else, and they refuse to start on a store that is
not shared unless ``REQUISITION_ALLOW_SINGLE_INSTANCE_STORE`` is exactly ``1``. The seam for a shared store:
``BACKENDS`` maps a ``REQUISITION_STORE_BACKEND`` name to a factory; a shared backend is a class with ``Store``'s
public methods whose every conditional write (``create_if_absent``, ``compare_and_set``, ``reserve_proposal``,
``claim_execute``, ``take_release``, ``admit`` and the rest) is atomic across instances, and it sets ``shared =
True`` on the store AND on its factory (the factory's word is read before anything is built, so a refused start
builds no store; the store's own is read after, and both must agree). NO shared backend is built or tested in
this package: ``file`` is the only name.

What the opt-in does and does not give up. With per-instance stores the release rule above still holds (only the
instance that received ``replayed: false`` acts), so one approval never runs twice. What is lost is availability
and memory: a retry that lands on another instance is refused there and needs a new approval, and F1's position
memory and approval-keyed spend (fence.py) are per instance.
"""

from __future__ import annotations

import base64
import contextlib
import copy
import fcntl
import hashlib
import json
import logging
import os
import tempfile
import time
from typing import Any, Callable, Mapping

from . import canonical, fence, settings

log = logging.getLogger(__name__)

FILING_STALE_SECONDS = 60
SINGLE_INSTANCE_OPT_IN = "REQUISITION_ALLOW_SINGLE_INSTANCE_STORE"
BACKEND_SETTING = "REQUISITION_STORE_BACKEND"


def idempotency_key(*parts: Any) -> str:
    """SHA-256 hex over the canonical bytes of ``parts`` (a list, so ``1`` and ``"1"`` differ).
    64 lower-case hex characters: also a valid execute nonce (``[A-Za-z0-9_-]{1,128}``)."""
    return hashlib.sha256(canonical.encode(list(parts))).hexdigest()


class StoreError(Exception):
    pass


class Store:
    NAMESPACES = ("proposals", "closed", "executes", "ran", "target_results",
                  "positions", "approvals", "statement_approvals", "evidence", "catalog_marks",
                  "catalog_marks_cleared", "releases")
    #: False: one local file, seen by ONE instance. A shared conditional-write backend sets True (module docstring).
    shared = False

    def __init__(self, path: str, clock: Callable[[], float] = time.time):
        self.path = os.path.abspath(path)
        self.clock = clock
        os.makedirs(os.path.dirname(self.path), exist_ok=True)

    # --- the primitive: read-modify-write under an exclusive lock ---------------------------------

    def _read(self) -> dict:
        try:
            with open(self.path, "rb") as handle:
                data = json.loads(handle.read() or b"{}")
        except FileNotFoundError:
            data = {}
        except ValueError as error:
            raise StoreError(f"store file is not JSON: {error}") from None
        for ns in self.NAMESPACES:
            data.setdefault(ns, {})
        return data

    def _write(self, data: dict) -> None:
        directory = os.path.dirname(self.path)
        fd, tmp = tempfile.mkstemp(prefix=".store-", dir=directory)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(json.dumps(data, sort_keys=True, indent=1).encode())
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
            dir_fd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except BaseException:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)
            raise

    @contextlib.contextmanager
    def _transaction(self):
        with open(self.path + ".lock", "a+") as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            try:
                data = self._read()
                before = copy.deepcopy(data)
                yield data
                if data != before:
                    self._write(data)
            finally:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)

    def get(self, ns: str, key: str) -> Any:
        with self._transaction() as data:
            return copy.deepcopy(data[ns].get(key))

    def create_if_absent(self, ns: str, key: str, value: Any) -> tuple[bool, Any]:
        """Conditional write: store ``value`` only if ``key`` is absent. ``(created, current)``."""
        with self._transaction() as data:
            if key in data[ns]:
                return False, copy.deepcopy(data[ns][key])
            data[ns][key] = copy.deepcopy(value)
            return True, copy.deepcopy(value)

    def compare_and_set(self, ns: str, key: str, expected: Any, value: Any) -> bool:
        """Replace ``key``'s value only if it is still ``expected`` (None: absent)."""
        with self._transaction() as data:
            if data[ns].get(key) != expected:
                return False
            if value is None:
                data[ns].pop(key, None)
            else:
                data[ns][key] = copy.deepcopy(value)
            return True

    # --- catalog marks: the operator's clear ---------------------------------------------

    def clear_catalog_marks(self, gateway_id: str, tool: str) -> int:
        """In ONE transaction: every mark of ``gateway_id`` and ``tool`` (any pin; a pending re-check is not
        a mark) is APPENDED to ``catalog_marks_cleared`` as ``<mark key>:<n>`` with ``cleared_at`` (never
        overwriting an earlier clear; as requisition-ts Store.moveAppend does) and becomes
        ``catalog_recheck_pending``: nothing is approved, the next listing decides. Returns the count."""
        from .catalog import RECHECK_PENDING

        with self._transaction() as data:
            marks, cleared, now, count = data["catalog_marks"], data["catalog_marks_cleared"], self.clock(), 0
            for key in sorted(marks):
                mark = marks[key]
                if not isinstance(mark, dict) or mark.get("gateway_id") != gateway_id or mark.get("tool") != tool \
                        or mark.get("code") == RECHECK_PENDING:
                    continue
                prefix = key + ":"
                n = sum(1 for k in cleared if k.startswith(prefix)) + 1
                cleared[f"{prefix}{n:08d}"] = {**copy.deepcopy(mark), "cleared_at": now}
                marks[key] = {"gateway_id": gateway_id, "tool": tool, "pin": mark.get("pin"),
                              "code": RECHECK_PENDING, "marked_at": now}
                count += 1
            return count

    # --- proposals (dedupe on the key gate.proposal_key gives: the caller and the act_hash) ---------------

    def open_proposal(self, key: str) -> dict | None:
        """The open proposal under ``key``, or None. A closed (spent) one is never returned."""
        return self.get("proposals", key)

    def reserve_proposal(self, key: str, act_type: str, *, tool_name: str | None = None) -> tuple[bool, dict]:
        """Reserve the right to file under ``key`` (before the POST, so two invocations never both
        file). ``(True, reservation)`` to the one that must file; ``(False, existing)`` otherwise.
        A reservation left ``filing`` for longer than FILING_STALE_SECONDS (a crash mid-file) may be
        taken over: at worst the approvers then see two requests, never a spend without approval."""
        now = self.clock()
        reservation = {"state": "filing", "act_type": act_type, "tool_name": tool_name, "reserved_at": now,
                       "token": os.urandom(8).hex()}
        with self._transaction() as data:
            existing = data["proposals"].get(key)
            stale = (
                existing is not None
                and existing.get("state") == "filing"
                and now - existing.get("reserved_at", 0) > FILING_STALE_SECONDS
            )
            if existing is None or stale:
                if stale and existing.get("token"):
                    # the same token again: with the propose idempotency_key the server answers the
                    # request the crashed filer may already have made, instead of a second one
                    reservation["token"] = existing["token"]
                data["proposals"][key] = reservation
                return True, copy.deepcopy(reservation)
            return False, copy.deepcopy(existing)

    def record_filed(self, key: str, reservation: dict, request_id: str) -> dict:
        record = {
            "state": "filed",
            "act_type": reservation["act_type"],
            "tool_name": reservation.get("tool_name"),
            "request_id": request_id,
            "filed_at": self.clock(),
        }
        if not self.compare_and_set("proposals", key, reservation, record):
            raise StoreError("the proposal reservation changed while filing")
        return record

    def release_reservation(self, key: str, reservation: dict) -> None:
        self.compare_and_set("proposals", key, reservation, None)

    def update_proposal(self, key: str, request_id: str, **fields: Any) -> None:
        with self._transaction() as data:
            record = data["proposals"].get(key)
            if record and record.get("request_id") == request_id:
                record.update(fields)

    def close_proposal(self, key: str, request_id: str, reason: str) -> None:
        """Move the proposal out of dedupe for good (its statement is spent, refused or expired)."""
        with self._transaction() as data:
            record = data["proposals"].get(key)
            if record and record.get("request_id") == request_id:
                del data["proposals"][key]
                record.update(state="closed", closed_reason=reason, closed_at=self.clock())
                data["closed"][request_id] = record

    # --- executes (the exact body, replayed verbatim) ---------------------------------------------

    def claim_execute(self, key: str, request_id: str, body: bytes, not_after: str, *,
                      proposal_key: str | None = None, tool_name: str | None = None) -> tuple[bool, dict]:
        """Store the execute body under ``key`` BEFORE sending it. ``(created, record)``: if another
        invocation stored one first, its record (and bytes) win. ``proposal_key``: the proposal it closes;
        ``tool_name``: the tool it was made for."""
        record = {
            "request_id": request_id,
            "proposal_key": proposal_key,
            "tool_name": tool_name,
            "body_b64": base64.b64encode(body).decode(),
            "not_after": not_after,
            "stored_at": self.clock(),
            "response": None,
        }
        return self.create_if_absent("executes", key, record)

    @staticmethod
    def body_of(record: dict) -> bytes:
        return base64.b64decode(record["body_b64"])

    def record_response(self, key: str, response: dict) -> None:
        with self._transaction() as data:
            record = data["executes"].get(key)
            if record is not None:
                record["response"] = response

    # --- releases: the first answer of a nonce claim (replayed: false), write-once --------------------

    @staticmethod
    def release_key(release_id: str, receipt_hash: str) -> str:
        """The key of a release: the nonce claim AND the payload it was released with."""
        return f"{release_id}:{receipt_hash}"

    def take_release(self, release_id: str, receipt_hash: str, info: dict) -> dict:
        """Called ONLY for an allow whose answer said ``replayed: false``: remember that this store received the
        first release of ``release_id`` with the payload of ``receipt_hash``. Write-once (a conditional write;
        never overwritten, never removed). Returns the record held: this one, or the same one already there."""
        _, held = self.create_if_absent("releases", self.release_key(release_id, receipt_hash),
                                        {**info, "release_id": release_id, "receipt_hash": receipt_hash,
                                         "released_at": self.clock()})
        return held

    def release_of(self, release_id: str, receipt_hash: str) -> dict | None:
        """The release this store holds for ``release_id`` with the payload of ``receipt_hash``, or None (it never
        received that first answer)."""
        return self.get("releases", self.release_key(release_id, receipt_hash))

    # --- the Strands hook's "tool ran" mark -------------------------------------------------------

    def mark_ran(self, statement_id: str, info: dict) -> bool:
        created, _ = self.create_if_absent("ran", statement_id, {**info, "ran_at": self.clock()})
        return created

    def has_run(self, statement_id: str) -> bool:
        return self.get("ran", statement_id) is not None

    # --- F1: position memory, approval-keyed spend, evidence (fence.py) -----------------------------

    def admit(self, record: dict, *, spend: dict | None = None) -> "fence.Admission":
        """ONE transaction (fence.py's two rules). ``record``: a four-field envelope whose signature the
        caller has checked. The position memory first: an unknown position is remembered; the same hash
        is known; a different hash is ``authority_equivocated``, both records saved as evidence and
        nothing else written. Then, only with ``spend`` (``{"statement_id", "approval_request_id"
        (None: the approval the statement named when it was read), **info}``, the claim before acting on
        an allow): the approval spent -> ``approval_already_used``; the statement run ->
        ``statement_already_used``; otherwise both are written with ``info``. Persisted (fsync,
        replace) before it returns."""
        scope, sequence, signed = fence.position_of(record)
        key = fence.position_key(scope, sequence)
        now = self.clock()
        with self._transaction() as data:
            held = data["positions"].get(key)
            if held is not None and held["receipt_hash"] != record["receipt_hash"]:
                entry = {"code": fence.AUTHORITY_EQUIVOCATED, "chain_scope": scope, "sequence": sequence,
                         "held": copy.deepcopy(held["record"]), "presented": copy.deepcopy(record), "at": now}
                data["evidence"].setdefault(key, [])
                if not any(e["presented"]["receipt_hash"] == record["receipt_hash"] for e in data["evidence"][key]):
                    data["evidence"][key].append(entry)
                return fence.Admission(fence.AUTHORITY_EQUIVOCATED, False, [copy.deepcopy(entry)])
            known = held is not None
            if not known:
                data["positions"][key] = {"receipt_hash": record["receipt_hash"], "record": copy.deepcopy(record),
                                          "read_at": now}
            md = signed.get("metadata") if isinstance(signed.get("metadata"), dict) else {}
            if signed.get("receipt_type") == fence.STATEMENT_TYPE and isinstance(md.get("approval_request_id"), str):
                data["statement_approvals"].setdefault(record["receipt_hash"], md["approval_request_id"])
            if spend is None:
                return fence.Admission(None, known)
            info = {k: v for k, v in spend.items() if k not in ("statement_id", "approval_request_id")}
            statement_id = spend["statement_id"]
            approval = spend.get("approval_request_id") or data["statement_approvals"].get(statement_id)
            if not approval:
                return fence.Admission(fence.APPROVAL_UNKNOWN, known)
            if approval in data["approvals"]:
                return fence.Admission(fence.APPROVAL_ALREADY_USED, known)
            if statement_id in data["ran"]:
                return fence.Admission(fence.STATEMENT_ALREADY_USED, known)
            data["approvals"][approval] = {"statement_id": statement_id, "receipt_hash": record["receipt_hash"],
                                           **info, "spent_at": now}
            data["ran"][statement_id] = {**info, "approval_request_id": approval, "ran_at": now}
            return fence.Admission(None, known)

    def position(self, chain_scope: str, sequence: int) -> str | None:
        held = self.get("positions", fence.position_key(chain_scope, sequence))
        return held["receipt_hash"] if held else None

    def evidence(self) -> list[dict]:
        with self._transaction() as data:
            return [copy.deepcopy(e) for entries in data["evidence"].values() for e in entries]

    def held_records(self) -> list[dict]:
        """Every signed record in the position memory (what a stranger's check takes as held records)."""
        with self._transaction() as data:
            return [copy.deepcopy(h["record"]) for h in data["positions"].values()]

    def approval_spent(self, approval_request_id: str) -> bool:
        return self.get("approvals", approval_request_id) is not None

    def approval_of(self, statement_id: str) -> str | None:
        return self.get("statement_approvals", statement_id)


# --- the entry points' store: shared, or one instance said out loud ---------------------------------------------


def _file_backend(env: Mapping[str, str], default_path: str) -> Store:
    return Store(env.get("REQUISITION_STORE", default_path))


_file_backend.shared = False  # one local file, seen by one instance

#: ``REQUISITION_STORE_BACKEND`` name -> factory ``(env, default_path) -> store``, with a ``shared`` attribute that is
#: True only when every store it builds is shared between instances. Only the local file exists.
BACKENDS: dict[str, Callable[[Mapping[str, str], str], Store]] = {"file": _file_backend}

SINGLE_INSTANCE_NOTICE = ("An allow is acted on only by the instance that received its first release (replayed: "
                          "false); a retry that reaches another instance is refused and needs a new approval; the "
                          "rollback memory (F1) is per instance. Not for a deployment with more than one instance.")


def from_env(env: Mapping[str, str], default_path: str) -> Store:
    """The store of an entry point built from its environment (the interceptor's and the target's ``from_env``).

    REQUISITION_STORE_BACKEND   one of ``BACKENDS`` (default and, today, only: ``file``); any other value refuses
                                to start
    REQUISITION_STORE           the file backend's path (default ``default_path``)
    REQUISITION_ALLOW_SINGLE_INSTANCE_STORE   exactly "1": start on a store that is NOT shared between instances

    A backend that is not shared (its factory's ``shared`` is not True) starts only with the opt-in, and then says
    so at WARNING on every start. Raises ``settings.SettingError`` otherwise, BEFORE any store is built (no file,
    no directory): a deployed form never runs on a per-instance store silently. A backend that says it is shared
    is then held to it: the store it built must say ``shared`` is True itself, or the start is refused."""
    name = settings.choice(env, BACKEND_SETTING, tuple(sorted(BACKENDS)), "file")
    single_instance = settings.switch(env, SINGLE_INSTANCE_OPT_IN, False)
    backend = BACKENDS[name]
    if getattr(backend, "shared", False) is True:
        store = backend(env, default_path)
        if getattr(store, "shared", False) is not True:
            raise settings.SettingError(f"{BACKEND_SETTING} must name a backend whose store is what it says: {name} "
                                        "says it is shared between instances and built a store that is not; "
                                        "refusing to start")
        return store
    if not single_instance:
        raise settings.SettingError(
            f'{SINGLE_INSTANCE_OPT_IN} must be "1" to start on the {name} store: it is seen by ONE instance, and '
            f"this package has no shared conditional-write store ({BACKEND_SETTING}: {', '.join(sorted(BACKENDS))}). "
            "Set it only where exactly one instance of this deployment runs (a local run, a demo). With several "
            "instances an approved call whose retry reaches another instance is refused there and needs a new "
            "approval, and the rollback memory (F1) is per instance; refusing to start")
    log.warning("requisition-aws: SINGLE-INSTANCE STORE (%s=1). The %s store is seen by this instance only. %s",
                SINGLE_INSTANCE_OPT_IN, name, SINGLE_INSTANCE_NOTICE)
    return backend(env, default_path)
