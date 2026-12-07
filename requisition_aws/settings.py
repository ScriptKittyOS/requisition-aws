# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The one reader of the entry points' environment settings that switch or loosen a control.

Each setting accepts a closed set of spellings. Any other value refuses to start with a :class:`SettingError` that
names the variable and the accepted values; it never falls back to a weaker setting. An unset variable keeps its
default, which is the safe one. The value itself is never repeated in the message.

- :func:`switch`: exactly ``1`` or ``0``.
- :func:`seconds`: decimal digits, optionally a dot and more digits (``5``, ``0.5``), whose value is above zero and at
  most one day (86400).
- :func:`header_name`: unset, or an HTTP field name (an RFC 9110 token); set and empty is refused.
- :func:`choice`: one of the listed words, exactly.
- :func:`principal_id`: a Requisition principal id, ``rqp_`` and 32 lower-case hex digits.
- :func:`json_map`: a JSON object read by the strict reader (a member named twice, NaN or Infinity is refused).
- :func:`host`: a host name (RFC 1123) or an IP literal; set and empty is refused.
- :func:`signer_labels`: exactly ``any``, or signer labels (lower-case letters, digits, ``._-``) joined by commas, no
  spaces, ``any`` not among them (a padded `` any `` must never read as "every signer").
- :func:`identifier`: an id (a gateway's, a target's): printable ASCII with no space, 1 to 256 characters.
- :func:`port`: a TCP port, decimal digits only, 1 to 65535.
- :func:`check_names`: at start, an entry point refuses any ``REQUISITION_*`` variable outside ``KNOWN_SETTINGS``
  (the names this PACKAGE reads or documents: every form, the Lambda entry, the demos, the Dockerfile; package-wide, so
  one environment shared by the interceptor, the target and the demos does not break), naming it; and warns when
  ``REQUISITION_TARGET_CALLER_HEADER`` (the interceptor's) and ``REQUISITION_CALLER_HEADER`` (the target's) are both set
  and name different headers.
- :func:`child_environment`: the environment a child process gets: ``PATH``,
  ``HOME``, ``LANG``, ``LC_ALL``, ``TZ``, ``TMPDIR``, plus the names ``REQUISITION_CHILD_ENV`` lists (variable names
  joined by commas, no spaces). The allow-list is the control: ``REQUISITION_CRED`` (the caller credential) is never
  passed on, and listing it refuses. Refusing a variable whose value holds the credential's value
  (``refuse_credential_values``) is a best-effort extra, as in the TypeScript proxy: a substring check, so an encoded
  (base64, percent) or split copy passes it.

:func:`log_reason` is what a log line may say about a refusal: a SettingError's message (it names the variable and the
accepted values, never the value), any other error's type only.
"""

from __future__ import annotations

import ipaddress
import logging
import math
import re
from typing import Any, Mapping

from .client import loads_strict

log = logging.getLogger(__name__)

SWITCH = {"1": True, "0": False}
SECONDS_FORM = re.compile(r"[0-9]+(?:\.[0-9]+)?\Z", re.ASCII)
TOKEN_FORM = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z", re.ASCII)
PRINCIPAL_FORM = re.compile(r"rqp_[0-9a-f]{32}\Z", re.ASCII)
HOST_NAME = re.compile(r"(?=.{1,253}\Z)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                       r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\Z", re.ASCII)
MAX_SECONDS = 86400.0  # one day
SIGNER_LABEL = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z", re.ASCII)
ID_FORM = re.compile(r"[!-~]{1,256}\Z", re.ASCII)
PORT_FORM = re.compile(r"[0-9]{1,5}\Z", re.ASCII)
ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}\Z", re.ASCII)
CHILD_ENV_BASE = ("PATH", "HOME", "LANG", "LC_ALL", "TZ", "TMPDIR")
CHILD_ENV_SETTING = "REQUISITION_CHILD_ENV"
NEVER_TO_A_CHILD = frozenset({"REQUISITION_CRED"})


class SettingError(ValueError):
    """A setting holds a value outside its accepted spellings: the entry point refuses to start."""


def _refuse(name: str, accepted: str) -> SettingError:
    return SettingError(f"{name} must be {accepted}; refusing to start")


def switch(env: Mapping[str, str], name: str, default: bool) -> bool:
    value = env.get(name)
    if value is None:
        return default
    if value not in SWITCH:
        raise _refuse(name, 'exactly "1" or "0" (unset: "%d")' % default)
    return SWITCH[value]


def seconds(env: Mapping[str, str], name: str, default: float) -> float:
    value = env.get(name)
    if value is None:
        return float(default)
    number = float(value) if SECONDS_FORM.match(value) else math.nan
    if not (math.isfinite(number) and 0 < number <= MAX_SECONDS):
        raise _refuse(name, "a number of seconds above zero and at most 86400 (one day), in decimal digits (such as 5 or 0.5)")
    return number


def header_name(env: Mapping[str, str], name: str) -> str | None:
    value = env.get(name)
    if value is None:
        return None
    if not TOKEN_FORM.match(value):
        raise _refuse(name, "an HTTP header name (letters, digits and !#$%&'*+.^_`|~-), or unset")
    return value


def choice(env: Mapping[str, str], name: str, words: tuple[str, ...], default: str) -> str:
    value = env.get(name, default)
    if value not in words:
        raise _refuse(name, "one of " + ", ".join(words))
    return value


def principal_id(env: Mapping[str, str], name: str) -> str:
    value = env.get(name)
    if value is None or not PRINCIPAL_FORM.match(value):
        raise _refuse(name, "a principal id: rqp_ and 32 lower-case hex digits (required)")
    return value


def json_map(env: Mapping[str, str], name: str, default: str | None = None) -> dict[str, Any]:
    value = env.get(name, default)
    if value is None:
        raise _refuse(name, "set to a JSON object")
    try:
        parsed = loads_strict(value)
    except ValueError:
        parsed = None
    if not isinstance(parsed, dict):
        raise _refuse(name, "a JSON object (strict: no member named twice, no NaN or Infinity)")
    return parsed


def host(env: Mapping[str, str], name: str, default: str) -> str:
    value = env.get(name)
    if value is None:
        return default
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        pass
    if not HOST_NAME.match(value):
        raise _refuse(name, f"a host name or an IP literal (unset: {default})")
    return value


def signer_labels(env: Mapping[str, str], name: str, default: str) -> list[str] | None:
    """The accepted signer labels: None for exactly ``any`` (every signer), else the list."""
    value = env.get(name, default)
    if value == "any":
        return None
    labels = value.split(",")
    if "any" in labels or not all(SIGNER_LABEL.match(label) for label in labels):
        raise _refuse(name, f'exactly "any", or signer labels (lower-case letters, digits and ._-) joined by commas '
                            f'with no spaces (unset: "{default}")')
    return labels


def identifier(env: Mapping[str, str], name: str, default: str | None = None) -> str:
    value = env.get(name, default)
    if value is None or not ID_FORM.match(value):
        raise _refuse(name, "an id: printable ASCII with no space, 1 to 256 characters"
                            + (f" (unset: {default})" if default is not None else " (required)"))
    return value


def port(env: Mapping[str, str], name: str, default: int) -> int:
    value = env.get(name)
    if value is None:
        return default
    if not (PORT_FORM.match(value) and 1 <= int(value) <= 65535):
        raise _refuse(name, f"a TCP port in decimal digits, 1 to 65535 (unset: {default})")
    return int(value)


def refuse_credential_values(out: Mapping[str, str], env: Mapping[str, str]) -> None:
    """Refuse (naming REQUISITION_CHILD_ENV) a child environment ``out`` in which a value holds ``env``'s
    REQUISITION_CRED value. Best-effort: a substring check; an encoded or split copy passes. The allow-list is the
    control."""
    credential = env.get("REQUISITION_CRED")
    if credential and any(credential in value for value in out.values()):
        raise _refuse(CHILD_ENV_SETTING, "names whose values do not hold the caller credential (a variable holding "
                                         "REQUISITION_CRED's value is never passed to a child)")


def child_environment(env: Mapping[str, str]) -> dict[str, str]:
    """The environment for a child process: the allow-list and the names the operator lists, as ``env`` holds them.
    The allow-list is the control; the credential-value check after it is best-effort (``refuse_credential_values``)."""
    names = list(CHILD_ENV_BASE)
    listed = env.get(CHILD_ENV_SETTING)
    if listed is not None:
        extra = listed.split(",")
        if not all(ENV_NAME.match(n) for n in extra) or NEVER_TO_A_CHILD & set(extra):
            raise _refuse(CHILD_ENV_SETTING, "environment variable names joined by commas with no spaces, never "
                                             "REQUISITION_CRED (the caller credential is never passed to a child)")
        names += extra
    out = {n: env[n] for n in names if n in env and n not in NEVER_TO_A_CHILD}
    refuse_credential_values(out, env)  # best-effort, as the TypeScript proxy's
    return out


#: every REQUISITION_* name this package reads or documents (tests/test_unknown_settings.py sweeps the tree).
#: REQUISITION_LAB_SOCKET is the Requisition server's own switch, documented next to REQUISITION_SOCKET: accepted.
KNOWN_SETTINGS = frozenset({
    "REQUISITION_ACCEPT_SIGNERS",
    "REQUISITION_AGENT",
    "REQUISITION_ALLOW_CLASSICAL_ONLY",
    "REQUISITION_ALLOW_LEGACY_SESSION_CALLER",
    "REQUISITION_ALLOW_PLAINTEXT_PRIVATE",
    "REQUISITION_ALLOW_SINGLE_INSTANCE_STORE",
    "REQUISITION_APPROVAL_BASE",
    "REQUISITION_CALLER_HEADER",
    "REQUISITION_CA_FILE",
    "REQUISITION_CALLER_SOURCE",
    "REQUISITION_CHILD_ENV",
    "REQUISITION_CRED",
    "REQUISITION_CRED_REREAD_SECONDS",
    "REQUISITION_DEMO_DIR",
    "REQUISITION_GATEWAY_ID",
    "REQUISITION_JWT_AUDIENCE",
    "REQUISITION_JWT_CLIENTS",
    "REQUISITION_JWT_ISSUER",
    "REQUISITION_JWT_JWKS_FILE",
    "REQUISITION_KEYS_FILE",
    "REQUISITION_KEYS_MAX_AGE_SECONDS",
    "REQUISITION_KEYS_SHA256",
    "REQUISITION_LAB_KEY_FILE",
    "REQUISITION_LAB_SOCKET",
    "REQUISITION_LEDGER",
    "REQUISITION_LOAD_WRAPPER",
    "REQUISITION_PRINCIPAL",
    "REQUISITION_PRINCIPAL_EXPECTED",
    "REQUISITION_REQUIRE_PQ",
    "REQUISITION_SECRET_ARN",
    "REQUISITION_SEED",
    "REQUISITION_SESSION",
    "REQUISITION_SESSION_HEADER",
    "REQUISITION_SOCKET",
    "REQUISITION_STORE",
    "REQUISITION_STORE_BACKEND",
    "REQUISITION_TARGET_CALLER_HEADER",
    "REQUISITION_TARGET_ID",
    "REQUISITION_TIMEOUT",
    "REQUISITION_TOOLS",
    "REQUISITION_URL",
})


def check_names(env: Mapping[str, str]) -> None:
    """Refuse an unknown ``REQUISITION_*`` variable (naming it; never its value); warn when the two caller-header names
    differ (header names compare without case)."""
    unknown = sorted(n for n in env if n.startswith("REQUISITION_") and n not in KNOWN_SETTINGS)
    if unknown:
        raise SettingError(f"{unknown[0]} is not a setting this package reads (a misspelling?)"
                           + (f"; also {', '.join(unknown[1:])}" if unknown[1:] else "") + "; refusing to start")
    sent, read = env.get("REQUISITION_TARGET_CALLER_HEADER"), env.get("REQUISITION_CALLER_HEADER")
    if sent is not None and read is not None and sent.lower() != read.lower():
        log.warning("requisition-aws: REQUISITION_TARGET_CALLER_HEADER (the header the interceptor sets) and "
                    "REQUISITION_CALLER_HEADER (the header the target reads) name different headers: behind the "
                    "Gateway the target would refuse every call")


def log_reason(error: BaseException) -> str:
    return str(error) if isinstance(error, SettingError) else type(error).__name__
