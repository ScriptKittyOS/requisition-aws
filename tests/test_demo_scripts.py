# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The demo scripts that run against the live lab are compiled and their pure parts tested here. The interceptor demo,
and steps 1 to 3 of demo/rehearse.sh as a dry run (REHEARSE_DRY=1), run to the end against the tests' fake, never
against the live lab; step 4 needs docker (tests/test_airgap.py)."""

import ast
import importlib.util
import json
import os
import pathlib
import py_compile
import re
import shlex
import subprocess
import sys

import pytest

from requisition_aws import canonical, mcp_target

from .fake_requisition import FakeRequisition
from .test_canonical import REQ_TREE, SEED_SCHEMA

ROOT = pathlib.Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("name", ["run_target_local.py", "run_airgap.py", "present.py", "run_demo.py"])
def test_demo_scripts_compile(name):
    py_compile.compile(str(ROOT / "demo" / name), doraise=True)


def test_rehearse_sh_parses():
    assert subprocess.run(["bash", "-n", str(ROOT / "demo" / "rehearse.sh")]).returncode == 0


def test_present_elides_credentials_and_drops_raw_lab_verify(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("present", ROOT / "demo" / "present.py")
    present = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(present)
    lines = ["[12:00:00] principal rqp_1 credential rqc_abcDEF_123", "      | verify_receipt.py raw",
             "    == 2. the record: bin/lab-verify, unchanged", "Authorization: Bearer abc.def",
             "key AKIAABCDEFGHIJKLMNOP here", "the secret s3cr3t-value", "act_hash " + "a" * 96,
             "    verdict: PASS -- fine"]
    out = present.present(lines, ["s3cr3t-value"])
    text = "\n".join(out)
    assert "rqc_" not in text and "abc.def" not in text and "AKIA" not in text and "s3cr3t" not in text
    assert "raw" not in text and "== 2." not in text and "[12:00:00]" not in text
    assert "act_hash aaaaaaaaaaaaaaaa..." in text and "    verdict: PASS -- fine" in text


def test_dockerfile_copies_what_exists():
    text = (ROOT / "deploy" / "target" / "Dockerfile").read_text()
    for src in ("requisition_aws/", "bin/vendor/"):
        assert f"COPY {src}" in text and (ROOT / src).is_dir()
    assert "--platform=linux/arm64" in text and "MCP_HOST=0.0.0.0 MCP_PORT=8000 MCP_PATH=/mcp" in text
    assert 'CMD ["python", "-m", "requisition_aws.mcp_target"]' in text


def test_the_target_never_imports_strands():
    text = (ROOT / "requisition_aws" / "mcp_target.py").read_text() + (ROOT / "requisition_aws" / "gate.py").read_text()
    assert "strands" not in text


def test_from_env_requires_the_key_file_and_builds(fake, tmp_path):
    seed = tmp_path / "seed.json"
    seed.write_text(json.dumps({"act_types": [{"registration": {"name": "payments.refund_send",
                                                                "act_hash_derivation": "args_sha384",
                                                                "display_schema": SEED_SCHEMA}}]}))
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps(fake.registry))
    env = {"REQUISITION_URL": fake.base_url, "REQUISITION_CRED": fake.credential, "REQUISITION_PRINCIPAL": fake.principal,
           "REQUISITION_SEED": str(seed), "REQUISITION_STORE": str(tmp_path / "s.json"),
           "REQUISITION_LEDGER": str(tmp_path / "l.jsonl"), "MCP_PORT": "8123",
           "REQUISITION_CALLER_HEADER": "X-Requisition-Caller",  # required to start
           "REQUISITION_ALLOW_SINGLE_INSTANCE_STORE": "1"}  # a local file store, one instance (required to start: test_single_release.py)
    with pytest.raises(KeyError):
        mcp_target.from_env(env)
    target, opts = mcp_target.from_env({**env, "REQUISITION_KEYS_FILE": str(keys), "REQUISITION_REQUIRE_PQ": "1"})
    assert opts == {"host": "127.0.0.1", "port": 8123, "mcp_path": "/mcp"} and target.gate.require_pq


def _rehearse_with_a_recording_uv(tmp_path, **extra_env):
    """Runs the REAL demo/rehearse.sh with a stub `uv` first on PATH. The stub runs nothing: it appends one line per
    call, `<REQUISITION_DEMO_DIR as the demo process would see it, or UNSET>|<the arguments>`. Returns the calls
    and the finished process."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "uv-calls.txt"
    stub = bindir / "uv"
    stub.write_text('#!/usr/bin/env bash\nprintf "%s|%s\\n" "${REQUISITION_DEMO_DIR-UNSET}" "$*" >> "' + str(log) + '"\n')
    stub.chmod(0o755)
    out = tmp_path / "out"
    (out / "1-strands-records").mkdir(parents=True)
    (out / "1-strands-records" / "manifest.json").write_text("{}")  # so step 4 reaches its demo call
    env = {k: v for k, v in os.environ.items() if k not in ("REQUISITION_DEMO_DIR", "REQUISITION_LOAD_WRAPPER", "REHEARSE_DRY")}
    env.update(PATH=f"{bindir}:{env['PATH']}", OUT=str(out), STEPS="1 2 3 4", STRANDS_MODE="scripted",
               REQUISITION_URL="http://127.0.0.1:9", REQUISITION_CRED="x", REQUISITION_PRINCIPAL="y",
               REQUISITION_LAB_KEY_FILE=str(tmp_path / "keys.json"), REQUISITION_SEED=str(tmp_path / "seed.json"))
    env.update(extra_env)
    proc = subprocess.run(["bash", str(ROOT / "demo" / "rehearse.sh")], capture_output=True, text=True, env=env, timeout=120)
    calls = [line.split("|", 1) for line in log.read_text().splitlines()] if log.exists() else []
    return calls, proc


REHEARSED = ["run_demo.py", "run_interceptor_local.py", "run_target_local.py", "run_airgap.py"]


def test_rehearse_sh_without_a_scratch_folder_stops_before_any_demo(tmp_path):
    # no default folder: the script stops, names the variable, and runs no demo
    calls, proc = _rehearse_with_a_recording_uv(tmp_path)
    assert proc.returncode != 0 and calls == [], (proc.returncode, calls)
    assert "REQUISITION_DEMO_DIR" in proc.stderr, proc.stderr[-300:]


def test_rehearse_sh_gives_every_demo_the_scratch_folder_the_caller_set(tmp_path):
    mine = str(tmp_path / "mine")
    calls, _ = _rehearse_with_a_recording_uv(tmp_path, REQUISITION_DEMO_DIR=mine)
    assert [name for name in REHEARSED for _, args in calls if f"demo/{name}" in args] == REHEARSED, calls
    assert len(calls) == 4 and {folder for folder, _ in calls} == {mine}, calls


def test_the_dry_run_fake_needs_a_seed(tmp_path):
    # no place inside a Requisition checkout is built in: with the demo folder set and no seed named, it stops
    env = {k: v for k, v in os.environ.items() if k != "REQUISITION_SEED"}
    env["REQUISITION_DEMO_DIR"] = str(tmp_path)
    proc = subprocess.run([sys.executable, "-m", "tests.fake_server_main", "--env-out", str(tmp_path / "env.sh"),
                           "--keys-out", str(tmp_path / "keys.json")], capture_output=True, text=True, env=env,
                          cwd=ROOT, timeout=120)
    assert proc.returncode == 2 and "REQUISITION_SEED" in proc.stderr, (proc.returncode, proc.stderr[-300:])
    assert not (tmp_path / "env.sh").exists()


def test_a_demo_is_told_its_seed_file(monkeypatch, capsys):
    from requisition_aws import demo_flow
    monkeypatch.setenv("REQUISITION_SEED", "from-the-environment.json")
    assert demo_flow.demo_seed("given.json") == "given.json"
    assert demo_flow.demo_seed(None) == "from-the-environment.json"
    monkeypatch.delenv("REQUISITION_SEED")
    with pytest.raises(SystemExit) as stopped:
        demo_flow.demo_seed(None)
    assert stopped.value.code == 2 and "REQUISITION_SEED" in capsys.readouterr().err


def test_no_demo_holds_a_place_inside_a_requisition_checkout_for_its_seed():
    for name in ["demo/run_demo.py", "demo/run_interceptor_local.py", "demo/run_target_local.py",
                 "demo/run_rollback_local.py", "tests/fake_server_main.py"]:
        text = (ROOT / name).read_text()
        assert '"seed" /' not in text and '"seed", "' not in text, name


def test_rehearse_sh_without_a_seed_stops_before_any_demo(tmp_path):
    calls, proc = _rehearse_with_a_recording_uv(tmp_path, REQUISITION_DEMO_DIR=str(tmp_path / "mine"), REQUISITION_SEED="")
    assert proc.returncode != 0 and calls == [], (proc.returncode, calls)
    assert "REQUISITION_SEED" in proc.stderr, proc.stderr[-300:]


def test_a_dry_rehearsal_reads_this_repositorys_copy_of_the_seed(tmp_path):
    # REHEARSE_DRY=1 with no seed named: the fake and the demos get tests/fixtures/seed/aws_demo.v1.json
    bindir, log, out = tmp_path / "bin", tmp_path / "uv-calls.txt", tmp_path / "out"
    bindir.mkdir()
    stub = bindir / "uv"
    stub.write_text('#!/usr/bin/env bash\nprintf "%s|%s\\n" "${REQUISITION_SEED-UNSET}" "$*" >> "' + str(log) + '"\n'
                    'while [ $# -gt 1 ]; do [ "$1" = --env-out ] && echo true > "$2"; shift; done\n')
    stub.chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k not in ("REQUISITION_SEED", "REQUISITION_LOAD_WRAPPER")}
    env.update(PATH=f"{bindir}:{env['PATH']}", OUT=str(out), STEPS="1", REHEARSE_DRY="1", REQUISITION_DEMO_DIR=str(tmp_path),
               REQUISITION_URL="http://127.0.0.1:9", REQUISITION_CRED="x", REQUISITION_PRINCIPAL="y",
               REQUISITION_LAB_KEY_FILE=str(tmp_path / "keys.json"))
    subprocess.run(["bash", str(ROOT / "demo" / "rehearse.sh")], capture_output=True, text=True, env=env, timeout=120)
    seeds = {line.split("|", 1)[0] for line in log.read_text().splitlines()}
    assert seeds == {str(ROOT / "tests" / "fixtures" / "seed" / "aws_demo.v1.json")}, seeds


@pytest.mark.parametrize("name", REHEARSED + ["run_rollback_local.py"])
def test_a_demo_prints_its_help_without_the_scratch_folder(name):
    env = {k: v for k, v in os.environ.items() if k != "REQUISITION_DEMO_DIR"}
    proc = subprocess.run([sys.executable, str(ROOT / "demo" / name), "--help"], capture_output=True, text=True,
                          env=env, cwd=ROOT, timeout=120)
    assert proc.returncode == 0 and "usage" in proc.stdout.lower(), (proc.returncode, proc.stderr[-300:])


def test_the_interceptor_demo_prints_the_approval_link_the_interceptor_uses():
    # the interceptor's own links use REQUISITION_APPROVAL_BASE when it is set (requisition_aws.interceptor.from_env)
    spec = importlib.util.spec_from_file_location("run_interceptor_local", ROOT / "demo" / "run_interceptor_local.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    url = {"REQUISITION_URL": "http://127.0.0.1:4000/"}
    assert mod.approvals_link(url) == "http://127.0.0.1:4000/approvals"
    assert mod.approvals_link({**url, "REQUISITION_APPROVAL_BASE": "https://console.example/"}) == "https://console.example/approvals"


def test_run_airgap_keeps_an_empty_wrapper_and_defaults_an_absent_one(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("run_airgap", ROOT / "demo" / "run_airgap.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    seen = []
    monkeypatch.setattr(mod, "airgap_check", lambda *args, **kwargs: seen.append(kwargs) or True)
    monkeypatch.setattr(mod, "records_from_manifest", lambda path: [])
    monkeypatch.setenv("REQUISITION_DEMO_DIR", str(tmp_path))
    monkeypatch.delenv("REQUISITION_LOAD_WRAPPER", raising=False)
    base = ["--records", str(tmp_path), "--transcript", str(tmp_path / "t.txt")]
    mod.main(base + ["--wrapper", ""])      # '' means no wrapper, and must stay none
    mod.main(base)                          # absent, REQUISITION_LOAD_WRAPPER unset: none
    monkeypatch.setenv("REQUISITION_LOAD_WRAPPER", str(tmp_path / "limit.sh"))
    mod.main(base)                          # absent: REQUISITION_LOAD_WRAPPER
    assert seen[0]["wrapper"] == () and seen[0]["req_tree"] == str(tmp_path / "req")
    assert seen[1]["wrapper"] == ()
    assert seen[2]["wrapper"] == (str(tmp_path / "limit.sh"),)


# --- the demos run, end to end, against the tests' fake and its development key --------------------------------------
# (a compile check and a stub `uv` do not show that a demo works: both ran green while step 2 refused every record)


def _demo_env(tmp_path, **over):
    """The environment an operator sets, with Requisition's two checkers at their places (tests/fixtures/requisition)."""
    folder = tmp_path / "demo"
    folder.mkdir()
    (folder / "req").symlink_to(REQ_TREE, target_is_directory=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith("REQUISITION_") and k not in ("REHEARSE_DRY", "REQUIRE_PQ")}
    env.update(REQUISITION_DEMO_DIR=str(folder), REQUISITION_SEED=str(ROOT / "tests" / "fixtures" / "seed" / "aws_demo.v1.json"))
    env.update(over)
    return env


def _run_interceptor_demo(tmp_path, force_deny=None, **over):
    seed = json.loads((ROOT / "tests" / "fixtures" / "seed" / "aws_demo.v1.json").read_text())["act_types"]
    server = FakeRequisition(act_types={r["registration"]["name"]: canonical.ArgsSchema(r["registration"]["display_schema"])
                                        for r in seed}, newer_routes=True, cosign="signed")
    server.auto_approve_after, server.force_deny = 2, force_deny
    url = server.start()
    try:
        keys, transcript = tmp_path / "lab-keys.json", tmp_path / "interceptor.txt"
        keys.write_text(json.dumps(server.registry))
        env = _demo_env(tmp_path, REQUISITION_URL=url, REQUISITION_CRED=server.credential, REQUISITION_PRINCIPAL=server.principal,
                        REQUISITION_LAB_KEY_FILE=str(keys), **over)
        proc = subprocess.run([sys.executable, str(ROOT / "demo" / "run_interceptor_local.py"), "--transcript", str(transcript),
                               "--poll", "0.1", "--timeout", "30"], capture_output=True, text=True, env=env, cwd=ROOT, timeout=120)
        return proc, transcript.read_text() if transcript.exists() else ""
    finally:
        server.stop()


def test_the_interceptor_demo_runs_to_the_end_with_a_development_key(tmp_path):
    proc, text = _run_interceptor_demo(tmp_path)
    assert proc.returncode == 0, (text + proc.stderr)[-3000:]
    assert "PASSED ON to the target, built from the approved record" in text
    assert "OFFLINE CHECK: every record passed" in text and "signer_not_accepted" not in text
    assert "accepts a development key" in text  # the demo says that it does
    assert "INTERCEPTOR FORM: the approved call was passed on to the target once" in text


def test_the_interceptor_demo_keeps_the_operators_accepted_signers(tmp_path):
    # the operator's REQUISITION_ACCEPT_SIGNERS wins over the demo's: with kms alone the development key is refused
    proc, text = _run_interceptor_demo(tmp_path, REQUISITION_ACCEPT_SIGNERS="kms")
    assert proc.returncode == 1 and "signer_not_accepted" in text, (text + proc.stderr)[-3000:]
    assert "PASSED ON to the target" not in text and "accepts a development key" not in text


def test_the_interceptor_demo_fails_when_the_approved_call_was_not_passed_on(tmp_path):
    # two approvals, then a signed deny (a freeze): every record is good, and still the approved call did not go through
    proc, text = _run_interceptor_demo(tmp_path, force_deny="authority_freeze")
    assert "OFFLINE CHECK: every record passed" in text and "PASSED ON to the target" not in text, (text + proc.stderr)[-3000:]
    assert proc.returncode == 1
    assert "INTERCEPTOR FORM: FAILED: the approved call was not passed on to the target" in text


def test_the_interceptor_demo_names_a_call_passed_on_without_an_approval():
    spec = importlib.util.spec_from_file_location("run_interceptor_local", ROOT / "demo" / "run_interceptor_local.py")
    demo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(demo)
    yes, no = demo.PASSED_ON + ", built from the approved record", "GATEWAY ANSWERS THE AGENT (tool not called): isError"
    assert demo.form_fault(yes, no, no) is None
    assert demo.form_fault(no, no, no) == "the approved call was not passed on to the target"
    for retried, repeated in ((yes, no), (no, yes), (yes, yes)):
        assert demo.form_fault(yes, retried, repeated) == "a call was passed on to the target without an approval of its own"


def test_a_dry_rehearsal_of_the_three_local_forms_passes(tmp_path):
    # the real demo/rehearse.sh and the real demos, no docker and no network: `uv run python` is this interpreter
    bindir, out = tmp_path / "bin", tmp_path / "out"
    bindir.mkdir()
    (bindir / "uv").write_text(f'#!/usr/bin/env bash\n[ "$1 $2" = "run python" ] || exit 97\nshift 2\nexec {shlex.quote(sys.executable)} "$@"\n')
    (bindir / "uv").chmod(0o755)
    env = _demo_env(tmp_path, OUT=str(out), STEPS="1 2 3", REHEARSE_DRY="1")
    env["PATH"] = f"{bindir}:{env['PATH']}"
    proc = subprocess.run(["bash", str(ROOT / "demo" / "rehearse.sh")], capture_output=True, text=True, env=env, timeout=300)
    assert proc.returncode == 0, (proc.stdout + proc.stderr)[-3000:]
    assert [line.strip() for line in proc.stdout.splitlines() if line.startswith("  step ")] == [f"step {n}: PASS" for n in (1, 2, 3)]


@pytest.mark.parametrize("name", ["run_demo.py", "run_interceptor_local.py", "run_target_local.py"])
def test_the_text_that_shows_a_demos_command_sets_every_variable_it_needs(name):
    needed = {"REQUISITION_DEMO_DIR", "REQUISITION_URL", "REQUISITION_CRED", "REQUISITION_PRINCIPAL", "REQUISITION_LAB_KEY_FILE",
              "REQUISITION_SEED"}
    texts = {f"demo/{name}": ast.get_docstring(ast.parse((ROOT / "demo" / name).read_text()))}
    blocks = [b.split("```", 1)[0] for b in (ROOT / "README.md").read_text().split("```sh\n")[1:]]
    texts.update({f"README.md block {i}": b for i, b in enumerate(blocks) if f"demo/{name}" in b})
    assert name != "run_demo.py" or len(texts) == 2, sorted(texts)
    for place, text in texts.items():
        exported = {m for line in text.splitlines() if line.strip().startswith("export ")
                    for m in re.findall(r"\b(REQUISITION_[A-Z_]+)=", line.split("#")[0])}
        assert needed <= exported, (place, sorted(needed - exported))
