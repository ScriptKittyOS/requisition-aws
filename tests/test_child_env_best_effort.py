# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The credential-value check is best-effort, said so, and the rollback demo runs it on what the child gets.

The round-2 review: the check is a substring check (as in TypeScript): an encoded (base64, percent) or split copy of
the credential passes; TypeScript calls it best-effort, Python said such a variable "refuses" without that caveat.
And ``demo/run_rollback_local.child_env`` added the PG* names and per-call extras AFTER the check, so a PG* variable
holding the credential value reached the child. Now the check runs on the final environment, and the docs say the
allow-list is the control and the value check a best-effort extra."""

import pathlib

import pytest

from requisition_aws import settings

from .test_rollback_demo import demo

ROOT = pathlib.Path(__file__).resolve().parent.parent
SECRET = "rqc_live_secret_value"


def test_a_pg_variable_holding_the_credential_value_does_not_reach_the_rollback_child(monkeypatch):
    monkeypatch.setenv("REQUISITION_CRED", SECRET)
    monkeypatch.delenv("REQUISITION_CHILD_ENV", raising=False)
    monkeypatch.setenv("PGPASSWORD", SECRET)
    with pytest.raises(settings.SettingError):
        demo.child_env()
    monkeypatch.setenv("PGPASSWORD", "other")
    with pytest.raises(settings.SettingError):
        demo.child_env(PGOPTIONS="-c x=" + SECRET)  # an extra holding it
    assert demo.child_env()["PGPASSWORD"] == "other"  # the positive control


def test_the_value_check_is_called_best_effort_and_the_allow_list_the_control():
    for text in (settings.__doc__, settings.child_environment.__doc__, (ROOT / "README.md").read_text()):
        flat = " ".join(text.split())
        assert "best-effort" in flat and "allow-list is the control" in flat, flat[:200]
