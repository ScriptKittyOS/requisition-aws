# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The caller credential never reaches a child process, under any name.

The review found ``settings.child_environment`` refused ``REQUISITION_CRED`` by NAME only: a listed variable that
holds the same value (``REQUISITION_CHILD_ENV=DEMO_CRED_COPY``) was passed on; the TypeScript proxy refuses any value
that holds the credential. And ``demo/run_rollback_local.py`` still started its children (pg_dump, pg_restore, psql,
bin/export_chain.sh, the scratch server) with ``{**os.environ}``, the credential included.

Now ``child_environment`` refuses to build an environment in which any value holds the credential's value (naming
``REQUISITION_CHILD_ENV``), and the rollback demo's children get the allow-list (``PATH``, ``HOME``, ``LANG``,
``LC_ALL``, ``TZ``, ``TMPDIR``, the names ``REQUISITION_CHILD_ENV`` lists) plus the ``PG*`` names the database tools
read, and ``SCRATCH_DB`` for the server; never ``REQUISITION_CRED``."""

import json
import subprocess

import pytest

from requisition_aws import settings
from requisition_aws.demo_flow import Transcript

from .test_rollback_demo import demo
from .test_rollback_guards import _free_port, scratch_env  # noqa: F401 - the fixture

SECRET = "rqc_live_secret_value"


def test_a_listed_variable_holding_the_credential_value_is_refused():
    env = {"PATH": "/bin", "REQUISITION_CRED": SECRET, "DEMO_CRED_COPY": SECRET, "OTHER": "x-" + SECRET + "-y",
           "REQUISITION_CHILD_ENV": "DEMO_CRED_COPY"}
    with pytest.raises(settings.SettingError) as error:
        settings.child_environment(env)
    assert str(error.value).startswith("REQUISITION_CHILD_ENV ")
    with pytest.raises(settings.SettingError):
        settings.child_environment({**env, "REQUISITION_CHILD_ENV": "OTHER"})  # holding it inside a longer value


def test_listed_variables_without_the_credential_pass_and_aws_keys_stay_listable():
    # the positive control
    env = {"PATH": "/bin", "REQUISITION_CRED": SECRET, "AWS_SECRET_ACCESS_KEY": "aws-secret", "DOCKER_HOST": "unix:///x",
           "REQUISITION_CHILD_ENV": "AWS_SECRET_ACCESS_KEY,DOCKER_HOST"}
    assert settings.child_environment(env) == {"PATH": "/bin", "AWS_SECRET_ACCESS_KEY": "aws-secret",
                                               "DOCKER_HOST": "unix:///x"}


def lab(tmp_path):
    return demo.ScratchLab(source_db="demo_source", port=_free_port(), server_cmd="true", out_dir=tmp_path,
                           t=Transcript())


def test_the_rollback_demos_database_children_get_an_allow_listed_environment(scratch_env, tmp_path, monkeypatch):
    calls = []

    def run(args, **kw):
        calls.append(kw.get("env"))
        if kw.get("stdout") is not None:
            return subprocess.CompletedProcess(args, 0, None, b"")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(demo.subprocess, "run", run)
    for name, value in {"REQUISITION_CRED": SECRET, "PATH": "/usr/bin", "PGHOST": "127.0.0.1", "PGPORT": "56600",
                        "OTHER_THING": "x"}.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("REQUISITION_CHILD_ENV", raising=False)
    the_lab = lab(tmp_path)
    the_lab.copy_baseline()
    the_lab.summary()
    the_lab.export("scope", tmp_path / "export")
    assert len(calls) >= 4
    for env in calls:
        assert env is not None, "a child inherited the whole environment"
        assert SECRET not in json.dumps(env) and "OTHER_THING" not in env
        assert env["PATH"] == "/usr/bin" and env["PGHOST"] == "127.0.0.1" and env["PGPORT"] == "56600"


def test_the_rollback_demos_server_child_gets_an_allow_listed_environment(scratch_env, tmp_path, monkeypatch):
    seen = []

    class Proc:
        returncode = 1
        pid = 0

        def poll(self):
            return 1

    def popen(cmd, **kw):
        seen.append(kw.get("env"))
        return Proc()

    monkeypatch.setattr(demo.subprocess, "Popen", popen)
    monkeypatch.setenv("REQUISITION_CRED", SECRET)
    monkeypatch.delenv("REQUISITION_CHILD_ENV", raising=False)
    with pytest.raises(RuntimeError):
        lab(tmp_path).start()
    [env] = seen
    assert env is not None and SECRET not in json.dumps(env)
    assert env["SCRATCH_DB"] == "scratch_20261110120000_1_2" and env["PGDATABASE"] == env["SCRATCH_DB"]
