# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""A Strands Agents hook that lets a tool run only on Requisition's signed allow for its exact arguments.

Strands (strands-agents 1.64.0, read from the installed source):
* ``BeforeToolCallEvent`` (``strands/hooks/events.py:221-258``): ``tool_use`` ({toolUseId, name, input}),
  ``cancel_tool`` (a message turns the call into an error tool result), ``interrupt(name, reason=...)``
  (``strands/types/interrupt.py``: raises ``InterruptException`` the first time, so the agent stops
  with ``stop_reason == "interrupt"``; the app resumes with
  ``[{"interruptResponse": {"interruptId": ..., "response": ...}}]`` and the callback runs again from
  the top, where the same ``interrupt(name)`` call now RETURNS the response). The interrupt id is
  ``v1:before_tool_call:<toolUseId>:<uuid5(name)>``, so one fixed name per callback is enough.
* ``AfterToolCallEvent`` (``events.py:261-311``): fired after the tool ran (or was cancelled:
  ``cancel_message`` set, ``duration`` None).
* ``BeforeToolCallEvent.tool_use`` and ``selected_tool`` are WRITABLE by every hook, and the executor runs the tool
  with what the LAST hook left there (Strands' ``ToolExecutor._stream``), through the
  ``ExecuteToolStage`` middleware chain (Input handlers outermost, then Output, then Wrap handlers in
  registration order, the last-registered Wrap innermost: ``strands/middleware/_registry.py``). So a hook registered
  after this one could change the call this hook approved.

THE BINDING: the before-hook only STAGES an allow. The admission is made in an ``ExecuteToolStage`` Wrap
handler this hook installs on the agent at its first callback (``agent.add_middleware``; so it is the innermost
handler then, the latest point Strands 1.64 gives before the tool). THE CHAIN: before proposing or staging, the
before-hook confirms this handler is present and still the innermost Wrap of the agent's CURRENT ExecuteToolStage
chain, and the handler confirms it again immediately before the tool; otherwise the call is cancelled (a Wrap added
after it, or a rebuilt registry). Strands 1.64 has no public way to read the chain: this reads its private registry
(``agent._middleware_registry._handlers``) and is trusted on ``SUPPORTED_STRANDS`` (1.64.0) only; any other Strands
version cancels every registered call before anything is proposed. One unused staging per tool use id: a second one
for the same id that differs (another statement, tool name, tool object, or input) is refused (``staging_refused``),
so two concurrent uses of one id never consume each other's approval; an IDENTICAL one (the resume of a call a later
hook interrupted after this one staged it) replaces it, and the claim keeps the run to one. There, immediately before the tool:
  the tool name and the selected tool must be the ones staged, else ``tool_mismatch``; the input must be the approved
  input (compared as JSON, types kept), else ``input_mismatch``: either is recorded (an event), the approval is
  claimed (used up), the outcome is reported ``failed`` and the tool does NOT run;
  ``exec_not_after`` is checked again (after every slower hook);
  the claim is taken (the conditional write);
  the tool is handed a copy of the approved input.
A tool use this hook did not stage never runs through it (deny by default).
After the tool ran, the input the hook passed, and the ``AfterToolCallEvent``'s, are compared with the approved input
again: a change there (a layer inside this one, or the tool, changed it) cannot be undone, but it is recorded
(``input_mismatch``), the outcome is reported ``failed`` and the tool result is turned into an error saying so.

Flow:
  unregistered tool -> cancel (deny by default)
  local intake refusal -> cancel (refused, never truncated)
  propose (deduplicated on (this agent and session, act_hash)) -> pending -> interrupt {request_id, approval_url}
  resume -> re-read the request (the interrupt's response is never trusted: only the GET is)
  sanctioned -> execute (idempotent per tool use) -> verify the signed record
  allow, before exec_not_after, its first release held by this hook's store (the answer said
    ``replayed: false`` here; gate.py) -> staged; in the ExecuteToolStage handler (THE BINDING) the call that
    reaches the tool is the staged one, exec_not_after again, and the statement's single-use claim taken (a
    conditional write in the store BEFORE the tool runs) -> the tool runs; a second tool use on that statement is
    refused
  an allow answered ``replayed: true`` whose release this store does not hold (another agent host received
    it; the first answer never arrived, arrived altered or was refused before its release could be recorded; or
    the store was lost since) -> cancel ``allow_already_released``: a new approval is needed
  AfterToolCallEvent -> the tool_ran event,
    then, when the server has POST /v1/outcomes, the outcome (succeeded | failed, the
    SHA-256 of the ToolResult's content by gate.result_bytes); otherwise nothing more is sent
  anything else, or Requisition unreachable -> cancel_tool with the reason (fail closed)

LIMIT: this hook runs in the agent's own process; a compromised agent can
skip it. The Gateway interceptor and the target form are the out-of-process forms. What still cannot be PREVENTED
in-process: the tool's own code; a change to Strands' private registry that keeps this handler last while running
something else; and any code in the process that replaces this hook, its store or Strands itself. A tool run that
A result that reaches the hook without having passed its admission (its handler was not in the chain, or an outer
Wrap answered without calling the tool) is recorded (``unadmitted_result``), reported as a failure and turned into an
error saying that whether the tool ran is not known: never silent, never a claim the hook cannot know.

The position memory (fence.py): every signed record read enters the store's position memory (a different
record at a held position: ``authority_equivocated``, both kept as evidence), and the admission claim
covers the statement and the approval it names (``approval_already_used`` for a re-minted statement).
It holds while this hook's store survives (the agent host's own file).

ONE RUN PER APPROVAL, ACROSS HOSTS: the hook is built by the application with its own Gate and Store (it
has no ``from_env``), so nothing here can refuse a store that is not shared; the hook logs a WARNING
("SINGLE-INSTANCE STORE") when it is built on one. Two agent hosts that carry the same agent name,
session and tool-use id each have their own store; the release rule in gate.py is what keeps one approval to one
run between them: only the host whose answer said ``replayed: false`` runs the tool.

The tool digest (catalog.py): for a v2 act type (one whose schema pins ``tool_digest``) the
digest is RECOMPUTED at every callback, the resume included, from ``event.selected_tool.tool_spec``:
the definition the agent's model was given (the hook does not list an MCP server again). A digest the
registration does not pin is ``catalog_drift``; a definition the encoder cannot encode is
``catalog_unencodable``; either cancels before anything is proposed or executed. The digest is in the
arguments, so the signed act hash covers it.
"""

from __future__ import annotations

import copy
import dataclasses
import importlib.metadata
import json
import logging
import types
import weakref
from dataclasses import dataclass, field
from typing import Any, Callable

from strands.hooks import AfterToolCallEvent, BeforeToolCallEvent, HookProvider, HookRegistry
from strands.interrupt import InterruptException
from strands.middleware import ExecuteToolStage, ToolResultEvent

from . import canonical, catalog, fence
from .client import RequisitionError
from .gate import Decision, Gate, arguments_object
from .registry import ToolRegistry
from .store import SINGLE_INSTANCE_NOTICE, idempotency_key

log = logging.getLogger(__name__)

INTERRUPT_NAME = "requisition_approval"
# The chain check reads Strands' PRIVATE middleware registry (``agent._middleware_registry._handlers``): Strands 1.64
# has no public way to list an agent's ExecuteToolStage handlers. It is trusted on this version only; any other
# version fails closed (every registered tool call is cancelled before anything is proposed).
SUPPORTED_STRANDS = "1.64.0"
INPUT_MISMATCH = "input_mismatch"
UNADMITTED = "unadmitted_result"
TOOL_MISMATCH = "tool_mismatch"
NOT_STAGED = "not_admitted"


def _same(a: Any, b: Any) -> bool:
    """The same JSON value, types kept (``1``, ``1.0`` and ``true`` differ); anything not JSON is never the same."""
    try:
        dump = lambda v: json.dumps(v, sort_keys=True, separators=(",", ":"), allow_nan=False)  # noqa: E731
        return dump(a) == dump(b)
    except (TypeError, ValueError):
        return False


def _strands_version() -> str | None:
    try:
        return importlib.metadata.version("strands-agents")
    except importlib.metadata.PackageNotFoundError:
        return None


def _error_result(tool_use_id: str, text: str) -> ToolResultEvent:
    return ToolResultEvent({"toolUseId": tool_use_id, "status": "error", "content": [{"text": "Requisition: " + text}]})


@dataclass
class Event:
    """One line of the hook's own log (for the demo transcript): never a credential."""

    kind: str
    tool_use_id: str
    detail: dict = field(default_factory=dict)


class RequisitionHook(HookProvider):
    def __init__(
        self,
        gate: Gate,
        registry: ToolRegistry,
        *,
        agent_name: str,
        session_id: str,
        on_event: Callable[[Event], None] | None = None,
    ):
        if getattr(gate, "adopt_open_requests", False) is not False:
            raise ValueError("this form refuses a gate with adopt_open_requests on: the server's act-hash lookup answers "
                             "open requests filed by any form or caller on the principal")
        self.gate = gate
        self.registry = registry
        self.agent_name = agent_name
        self.session_id = session_id
        self.on_event = on_event or (lambda e: None)
        self.records: list[dict] = []  # every statement and decision seen, for the offline check
        self._allowed: dict[str, tuple[str, Decision]] = {}  # toolUseId -> (statement_id, the allow)
        self._args_of: dict[str, dict] = {}  # toolUseId -> the arguments object, for the outcome's offline check
        self._digest_of: dict[str, str] = {}  # toolUseId -> the tool digest recomputed at this call
        self._staged: dict[str, dict] = {}  # toolUseId -> an allow staged by the before-hook, bound in the middleware
        self._passed: dict[str, tuple[Any, Any]] = {}  # toolUseId -> (the input handed to the tool, the approved one)
        self._installed: "weakref.WeakSet[Any]" = weakref.WeakSet()  # the agents this hook's middleware is on
        self._refused: set[str] = set()  # toolUseIds the binding handler refused (no run: not an unadmitted run)
        if getattr(getattr(gate, "store", None), "shared", False) is not True:
            # the hook has no entry point that could refuse; it says so every time it is built
            log.warning("requisition-aws: SINGLE-INSTANCE STORE (the Strands hook). Its store is seen by this agent "
                        "host only. %s", SINGLE_INSTANCE_NOTICE)

    def register_hooks(self, registry: HookRegistry, **kwargs: Any) -> None:
        registry.add_callback(BeforeToolCallEvent, self.before_tool_call)
        registry.add_callback(AfterToolCallEvent, self.after_tool_call)

    # --- before ------------------------------------------------------------------------------------

    def _emit(self, kind: str, tool_use_id: str, **detail: Any) -> None:
        self.on_event(Event(kind, tool_use_id, detail))

    def _cancel(self, event: BeforeToolCallEvent, message: str) -> None:
        event.cancel_tool = "Requisition: " + message
        self._emit("cancelled", event.tool_use.get("toolUseId", ""), reason=message)

    def before_tool_call(self, event: BeforeToolCallEvent) -> None:
        try:
            self._before(event)
        except InterruptException:
            raise  # Strands' own control flow: the agent stops and returns the interrupt
        except canonical.IntakeRefusal as refusal:
            self._cancel(event, f"arguments refused before sending ({refusal.code} at {refusal.path or 'top'}); nothing was proposed")
        except canonical.CanonicalRefusal as refusal:
            self._cancel(event, f"arguments cannot be canonicalised ({refusal.code}); nothing was proposed")
        except RequisitionError as error:
            self._cancel(event, f"{error}; the tool did not run (fail closed)")
        except Exception as error:  # noqa: BLE001 - anything unexpected fails closed
            log.error("requisition hook failed closed: %s", type(error).__name__)  # the type only: a message may carry a secret
            self._cancel(event, f"internal error ({type(error).__name__}); the tool did not run (fail closed)")

    def _install(self, agent: Any) -> None:
        """Put this hook's ExecuteToolStage Wrap handler on ``agent`` once. Without it no staged allow is ever
        admitted, so a failure here refuses the call (``RequisitionError``), never runs the tool unbound."""
        try:
            if agent in self._installed:
                return
            add = getattr(agent, "add_middleware", None)
            if add is None:
                raise RequisitionError("this Strands agent has no ExecuteToolStage middleware (Strands 1.64 or later "
                                       "is needed to bind the approval to the call that runs)")
            add(ExecuteToolStage, self.execute_stage)
            self._installed.add(agent)
        except TypeError:
            raise RequisitionError("cannot track this agent for the binding middleware") from None

    def _is_mine(self, handler: Any) -> bool:
        """``handler`` IS this hook's bound ``execute_stage``: a real bound method (``types.MethodType``; an object
        merely carrying ``__self__``/``__func__`` attributes is not one) whose ``__self__`` is this hook and whose
        ``__func__`` is ``RequisitionHook.execute_stage``, all by identity, never by ``==`` (an object's ``__eq__`` can
        say anything)."""
        return (type(handler) is types.MethodType and handler.__self__ is self
                and handler.__func__ is RequisitionHook.execute_stage)

    def _chain_problem(self, agent: Any) -> str | None:
        """Why the agent's CURRENT ExecuteToolStage chain cannot carry this hook's binding, or None: this hook's handler
        must be in it and be the innermost Wrap (the last Wrap registered: ``strands/middleware/_registry.py``), so no
        layer sits between it and the tool. Read from Strands' private registry, trusted on SUPPORTED_STRANDS only."""
        version = _strands_version()
        if version != SUPPORTED_STRANDS:
            return (f"the binding needs strands-agents {SUPPORTED_STRANDS} (installed: {version}); the tool did not run "
                    "(fail closed)")
        handlers = getattr(getattr(agent, "_middleware_registry", None), "_handlers", None)
        if not isinstance(handlers, dict):
            return "the agent's middleware chain cannot be read; the tool did not run (fail closed)"
        wraps = [t for t in handlers.get(ExecuteToolStage) or [] if getattr(t, "phase", None) == "wrap"]
        if not wraps or not self._is_mine(getattr(wraps[-1], "handler", None)):
            return ("this hook's ExecuteToolStage handler is not the innermost Wrap of the agent's middleware chain "
                    "(missing, or another Wrap was added after it); the tool did not run (fail closed)")
        return None

    def _before(self, event: BeforeToolCallEvent) -> None:
        if self.gate.adopt_open_requests is not False:  # re-checked at every call: the gate may have changed
            self._cancel(event, "this form's gate has adopt_open_requests on (the server's act-hash lookup answers open requests filed by any form or caller on the principal); nothing was proposed (fail closed)")
            return
        if _strands_version() != SUPPORTED_STRANDS:
            self._cancel(event, f"the binding needs strands-agents {SUPPORTED_STRANDS} (installed: "
                                f"{_strands_version()}); nothing was proposed (fail closed)")
            return
        self._install(event.agent)
        problem = self._chain_problem(event.agent)
        if problem is not None:  # before proposing or staging anything
            self._cancel(event, problem)
            return
        tool_use = event.tool_use
        tool_use_id = tool_use.get("toolUseId", "")
        binding = self.registry.get(tool_use.get("name"))
        if binding is None:
            self._cancel(event, f"tool {tool_use.get('name')!r} has no registered act type; denied by default")
            return
        tool_args = tool_use.get("input")
        if not isinstance(tool_args, dict):
            self._cancel(event, "tool input is not an object; denied")
            return
        digest = None
        if binding.pinned_digests:  # tool digest: recomputed from the tool as the model sees it NOW
            selected = getattr(event, "selected_tool", None)
            if selected is None:
                self._cancel(event, "catalog_unreadable: no selected tool to digest; the tool did not run (fail closed)")
                return
            try:
                digest = catalog.tool_digest(catalog.from_strands_spec(selected.tool_spec))
            except catalog.CatalogRefusal as refusal:
                self._cancel(event, f"{refusal.code}: the tool definition has no digest; the tool did not run (fail closed)")
                return
            if digest not in binding.pinned_digests:
                self._cancel(event, "catalog_drift: the tool definition is not the registered one; nothing was "
                                    "proposed and the tool did not run")
                return
        self._digest_of[tool_use_id] = digest
        args = arguments_object(self.agent_name, self.session_id, binding.act_type, tool_args, tool_digest=digest)
        canonical.check_arguments(args, self.gate.configured_secrets)
        act_hash = canonical.act_hash(binding.act_type, args)
        key = idempotency_key("strands", self.agent_name, self.session_id, tool_use_id, act_hash)

        # this tool use already executed (a re-entry): replay its stored body, never propose again
        replayed = self.gate.replay_stored(key, args, tool_name=binding.tool_name)
        if replayed is not None:
            self._record_decision(args, binding.act_type, replayed)
            self._emit("decision", tool_use_id, verdict=replayed.verdict, code=replayed.code,
                       replayed=True, signature_checked=replayed.signature_checked)
            if replayed.allowed and self.gate.store.has_run(replayed.statement_id):
                self._cancel(event, f"statement {replayed.statement_id[:16]}... was already used; a new call needs a new approval")
                return
            self._admit(event, replayed.statement_id, replayed)
            return

        sanction = self.gate.file_or_find(binding.act_type, args, caller=["strands", self.agent_name, self.session_id],
                                          schema=binding.schema, tool_name=binding.tool_name)
        self._emit("proposed" if sanction.filed_now else "found", tool_use_id,
                   request_id=sanction.request_id, act_hash=sanction.act_hash, status=sanction.status)

        if sanction.status == "pending":
            response = event.interrupt(
                INTERRUPT_NAME,
                reason={
                    "request_id": sanction.request_id,
                    "approval_url": sanction.approval_url,
                    "act_type": binding.act_type,
                    "act_hash": sanction.act_hash,
                    "arguments": args,
                },
            )
            # resumed: the response says only "look again"; the GET decides
            self._emit("resumed", tool_use_id, response=response if isinstance(response, (str, dict)) else str(response))
            sanction = self.gate.read(sanction, args)

        if sanction.status == "refused":
            self._cancel(event, f"sanction request {sanction.request_id} was refused ({sanction.refused_code})")
            return
        if sanction.status != "sanctioned":
            self._cancel(event, f"sanction request {sanction.request_id} is still {sanction.status}; awaiting approval at {sanction.approval_url}")
            return
        self.records.append({"kind": "statement", "arguments": args, "act_type": binding.act_type,
                             "record": sanction.statement, "request_id": sanction.request_id,
                             "cosignature": sanction.cosignature})
        self._emit("sanctioned", tool_use_id, request_id=sanction.request_id, statement_id=sanction.statement_id)

        if self.gate.store.has_run(sanction.statement_id):
            self._cancel(event, f"statement {sanction.statement_id[:16]}... was already used; a new call needs a new approval")
            return

        decision = self.gate.execute(sanction, args, key)
        self._record_decision(args, binding.act_type, decision)
        self._emit("decision", tool_use_id, verdict=decision.verdict, code=decision.code,
                   replayed=decision.replayed, signature_checked=decision.signature_checked)
        self._admit(event, sanction.statement_id, decision)

    def _record_decision(self, args: dict, act_type: str, decision: Decision) -> None:
        self.records.append({"kind": "decision", "arguments": args, "act_type": act_type,
                             "record": decision.decision, "verdict": decision.verdict, "code": decision.code,
                             "cosignature": decision.cosignature})

    def _admit(self, event: BeforeToolCallEvent, statement_id: str, decision: Decision) -> None:
        if not decision.allowed:
            self._cancel(event, f"signed deny {decision.code} (statement {statement_id[:16]}...)")
            return
        if not self.gate.runnable(decision):
            self._cancel(event, f"the allow's exec_not_after ({decision.exec_not_after}) has passed")
            return
        # STAGED, not yet admitted: the admission (the deadline again, then the claim) is made in
        # ``execute_stage``, immediately before the tool, against the call that actually reaches it.
        tool_use_id = event.tool_use.get("toolUseId", "")
        previous = self._staged.get(tool_use_id)
        if previous is not None and not (
                previous["statement_id"] == statement_id and previous["name"] == event.tool_use.get("name")
                and previous["tool"] is getattr(event, "selected_tool", None)
                and _same(previous["input"], event.tool_use.get("input"))):
            # never two DIFFERENT stagings for one id: the second would be consumed by, or consume, the first's handler.
            # An identical one (the resume of a call another hook interrupted after this one staged it) replaces it.
            self._emit("staging_refused", tool_use_id, statement_id=statement_id)
            self._cancel(event, f"an unused staging for tool use {tool_use_id!r} exists; this one is refused and the "
                                "tool did not run (fail closed)")
            return
        self._staged[tool_use_id] = {
            "statement_id": statement_id, "decision": decision, "name": event.tool_use.get("name"),
            "tool": getattr(event, "selected_tool", None), "input": copy.deepcopy(event.tool_use.get("input")),
            "arguments": arguments_object(self.agent_name, self.session_id, decision.metadata.get("act_type"),
                                          copy.deepcopy(event.tool_use.get("input")),
                                          tool_digest=self._digest_of.get(tool_use_id))}
        self._emit("allowed", tool_use_id, statement_id=statement_id, exec_not_after=decision.exec_not_after)

    # --- the binding: an ExecuteToolStage Wrap handler -----------------------------------------------------

    async def execute_stage(self, context: Any, next_fn: Any):
        """Admit the staged allow against the call that reaches the tool, then run the tool with the approved input
        (module docstring, THE BINDING)."""
        tool_use = context.tool_use
        tool_use_id = tool_use.get("toolUseId", "") if isinstance(tool_use, dict) else ""
        staged = self._staged.pop(tool_use_id, None)
        self._refused.add(tool_use_id)  # until the tool is handed the call below
        problem = self._chain_problem(getattr(context, "agent", None))
        if problem is not None:  # again, immediately before the tool: a Wrap added after the before-hook's check
            self._emit("cancelled", tool_use_id, reason="middleware_chain")
            yield _error_result(tool_use_id, problem)
            return
        if staged is None:
            self._emit("cancelled", tool_use_id, reason=NOT_STAGED)
            yield _error_result(tool_use_id, f"this tool use was not admitted by Requisition ({NOT_STAGED}); "
                                             "the tool did not run (deny by default)")
            return
        decision, statement_id = staged["decision"], staged["statement_id"]
        code = None
        if tool_use.get("name") != staged["name"] or context.tool is not staged["tool"]:
            code = TOOL_MISMATCH
        elif not _same(tool_use.get("input"), staged["input"]):
            code = INPUT_MISMATCH
        if code is not None:
            # recorded, the approval used up, reported failed; the tool does not run
            self._emit(code, tool_use_id, statement_id=statement_id, approved_tool=staged["name"],
                       tool=tool_use.get("name"))
            self.gate.claim(decision, {"tool_use_id": tool_use_id, "tool": staged["name"], "state": code,
                                       "form": "strands"})
            report = self.gate.report_outcome(decision, False, None, code)
            self._emit("outcome", tool_use_id, statement_id=statement_id, outcome="failed", report=report)
            what = "tool" if code == TOOL_MISMATCH else "input"
            yield _error_result(tool_use_id, f"the {what} that reached the tool is not the approved {what} ({code}); "
                                             "the tool did not run and this approval is used up")
            return
        if not self.gate.runnable(decision):  # again, after every slower hook
            self._emit("cancelled", tool_use_id, reason="exec_not_after")
            yield _error_result(tool_use_id, f"the allow's exec_not_after ({decision.exec_not_after}) has passed; "
                                             "the tool did not run")
            return
        # at most one tool use per statement, always: the claim is a conditional write BEFORE the tool runs, so two
        # tool uses that resolve to one statement cannot both run. The position memory: it covers the statement AND the approval it
        # names, in one transaction (fence.py)
        admission = self.gate.claim(decision, {"tool_use_id": tool_use_id, "tool": staged["name"], "state": "admitted",
                                               "form": "strands"})
        if admission.code == fence.ALLOW_ALREADY_RELEASED:  # replayed: true, a release this store never held
            self._emit("cancelled", tool_use_id, reason=admission.code)
            yield _error_result(tool_use_id, f"{fence.MESSAGES[admission.code]} ({admission.code}); the tool did not run")
            return
        if not admission.admitted:
            self._emit("cancelled", tool_use_id, reason=admission.code)
            yield _error_result(tool_use_id, f"this approval was already used ({admission.code}); a new call needs a "
                                             "new approval")
            return
        self._refused.discard(tool_use_id)
        self._allowed[tool_use_id] = (statement_id, decision)
        self._args_of[tool_use_id] = staged["arguments"]
        handed = copy.deepcopy(staged["input"])
        self._passed[tool_use_id] = (handed, staged["input"])
        bound = dataclasses.replace(context, tool_use={**tool_use, "input": handed})
        async for item in next_fn(bound):
            yield item

    # --- after -------------------------------------------------------------------------------------

    def _unadmitted_run(self, event: Any, tool_use_id: str) -> None:
        """A result arrived without passing this hook's admission (its handler was not in the chain, or an outer Wrap
        answered without calling the tool): whether the tool ran is not known. Recorded, reported as a failure when a
        staged allow names the statement, and the result turned into an error. Never silent."""
        staged = self._staged.pop(tool_use_id, None)
        statement_id = staged["statement_id"] if staged else None
        self._emit(UNADMITTED, tool_use_id, statement_id=statement_id, tool=event.tool_use.get("name"))
        result = event.result if isinstance(event.result, dict) else {}
        report = None
        if staged is not None:
            report = self.gate.report_outcome(staged["decision"], False, result.get("content"), UNADMITTED)
            self._emit("outcome", tool_use_id, statement_id=statement_id, outcome="failed", report=report)
        event.result = {**result, "status": "error", "content": list(result.get("content") or []) + [
            {"text": f"Requisition: a result was returned without passing Requisition's admission ({UNADMITTED}); "
                     "whether the tool ran is not known; "
                     "reported as a failure"}]}

    def after_tool_call(self, event: AfterToolCallEvent) -> None:
        tool_use_id = event.tool_use.get("toolUseId", "")
        allowed = self._allowed.pop(tool_use_id, None)
        handed, approved = self._passed.pop(tool_use_id, (None, None))
        refused = tool_use_id in self._refused
        self._refused.discard(tool_use_id)
        if allowed is None:
            if event.cancel_message is None and not refused:
                self._unadmitted_run(event, tool_use_id)
            return
        if event.cancel_message is not None:
            return
        statement_id, decision = allowed  # the "ran" claim was written at admission
        self._emit("tool_ran", tool_use_id, statement_id=statement_id)
        result = event.result if isinstance(event.result, dict) else {}
        if not (_same(handed, approved) and _same(event.tool_use.get("input"), approved)):
            # the tool RAN, with input that is not the approved input: it cannot be undone; it is never silent
            self._emit(INPUT_MISMATCH, tool_use_id, statement_id=statement_id, after_run=True)
            status = self.gate.report_outcome(decision, False, result.get("content"), INPUT_MISMATCH)
            event.result = {**result, "status": "error", "content": list(result.get("content") or []) + [
                {"text": f"Requisition: the tool ran with input that is not the approved input ({INPUT_MISMATCH}) "
                         f"under statement {statement_id}; reported as a failure"}]}
            self._emit("outcome", tool_use_id, statement_id=statement_id, outcome="failed", report=status)
            return
        succeeded = event.exception is None and result.get("status") == "success"
        before = len(self.gate.outcome_records)
        status = self.gate.report_outcome(decision, succeeded, result.get("content"),
                                          None if succeeded else "tool_error")
        for rec in self.gate.outcome_records[before:]:
            self.records.append({"kind": "outcome", "arguments": self._args_of.get(tool_use_id),
                                 "act_type": decision.metadata.get("act_type"), "record": rec["record"],
                                 "cosignature": rec["cosignature"]})
        self._emit("outcome", tool_use_id, statement_id=statement_id,
                   outcome="succeeded" if succeeded else "failed", report=status)
