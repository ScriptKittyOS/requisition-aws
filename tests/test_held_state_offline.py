# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""bin/verify_offline.py and the held-state file (CHECKPOINTS.md, "The held-state file"), concurrency included.

Only the outermost tool of a run writes the file, and only after its final verdict is a PASS: bin/verify_offline.py
never hands --write-held-state to bin/lab-verify. Under an exclusive lock file <file>.lock it reads the file again and
replaces it (a temporary file renamed over it) only when it is still what the run read at its start. Its writer is
one text with bin/lab-verify's (the committed copy), compared here. Each case runs the conformance corpus's
c10-offline-pass-writes record (a decision with a log checkpoint and no held file) in a folder of its own; the
concurrency cases give bin/verify_offline.py its test hook, HELD_STATE_HOOK, through runpy's init_globals, called
between this run's read and its write."""

import json
import pathlib
import subprocess
import sys

import pytest
from .lab_pass import lab_pass

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "bin" / "verify_offline.py"
# the offline verifier kit's own lab-verify (its pass names the log key that signed: the held-state file carries it)
LAB_VERIFY = ROOT / "tests" / "fixtures" / "kit-verifier" / "lab-verify"
CORPUS = ROOT / "tests" / "vectors" / "conformance" / "cases"
CASE = CORPUS / "c10-offline-pass-writes"
NOTE = (CASE / "note.txt").read_text(encoding="utf-8").split("\n")


def _log_key_digest():
    """The SHA-384 (hex) of the log key the case's policy names: what a pass writes as log_keys."""
    import base64
    import hashlib
    line = next(l for l in (CASE / "policy.txt").read_text(encoding="utf-8").splitlines() if l.startswith("log "))
    return hashlib.sha384(base64.b64decode(line.rsplit("+", 1)[1])[1:]).hexdigest()


STATE = {"log_keys": [_log_key_digest()], "origin": NOTE[0], "root": NOTE[2], "size": int(NOTE[1])}
LARGER = dict(STATE, size=STATE["size"] + 2)

INJECT = ("import json, os, runpy, sys\n"
          "mode, larger = sys.argv[1], json.loads(sys.argv[2])\n"
          "def hook(path):\n"
          "    if mode == 'larger':\n"
          "        with open(path, 'w') as handle:\n"
          "            json.dump(larger, handle)\n"
          "    elif mode == 'fsync':\n"
          "        def fail(fd):\n"
          "            raise OSError(5, 'injected fsync failure')\n"
          "        os.fsync = fail\n"
          "    elif mode == 'link':\n"
          "        folder, base = os.path.dirname(os.path.abspath(path)), os.path.basename(path)\n"
          "        os.urandom = lambda n: bytes(n)\n"
          "        for name in ('.%s.%d.tmp' % (base, os.getpid()), '.%s.%s.tmp' % (base, '00' * 8)):\n"
          "            os.symlink(os.path.join(folder, 'victim.txt'), os.path.join(folder, name))\n"
          "sys.argv = sys.argv[3:]\n"
          "runpy.run_path(sys.argv[0], init_globals={'HELD_STATE_HOOK': hook}, run_name='__main__')\n")


def run(folder, mode="none", arguments="args.json", extra=()):
    held = folder / "held.json"
    command = [sys.executable, "-I", "-c", INJECT, mode, json.dumps(LARGER), str(SCRIPT),
               "--arguments", str(CORPUS / arguments), "--act-type", "payments.refund_send",
               "--record", str(CASE / "record.json"), "--registry", str(CASE / "keys.json"),
               "--lab-verify", str(LAB_VERIFY), "--checkpoint", str(CASE / "note.txt"),
               "--inclusion-proof", str(CASE / "inclusion.json"), "--witness-policy", str(CASE / "policy.txt"),
               "--held-state", str(held), "--write-held-state", "--allow-classical-only", "--accept-signer", "any", *extra]
    proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
    state = json.loads(held.read_text()) if held.exists() else None
    left = sorted(p.name for p in folder.iterdir() if p.name != "held.json")
    return proc, state, left


def test_a_pass_with_no_held_file_writes_the_checkpoints_state_and_leaves_nothing_else(tmp_path):
    proc, state, left = run(tmp_path)
    assert lab_pass(proc), proc.stdout + proc.stderr
    assert state == STATE and left == []
    assert (tmp_path / "held.json").stat().st_mode & 0o777 == 0o600
    assert "  log checkpoint: the held-state file now holds size %d" % STATE["size"] in proc.stdout.splitlines()


def test_a_refusal_writes_nothing(tmp_path):
    proc, state, left = run(tmp_path, arguments="args-other.json")
    assert proc.returncode == 1 and "verdict_code: act_hash_mismatch" in proc.stdout, proc.stdout
    assert state is None and left == []


def test_bin_lab_verify_is_never_told_to_write_so_a_refusal_after_its_pass_writes_nothing(tmp_path):
    # --require-pq refuses this Ed25519-only record (pq_missing, exit 4) after bin/lab-verify passed it: had
    # bin/lab-verify been handed --write-held-state, it would have written the file on its own pass
    proc, state, left = run(tmp_path, extra=("--require-pq",))
    assert proc.returncode == 4 and "verdict_code: pq_missing" in proc.stdout and "lab-verify exit 8" in proc.stdout
    assert state is None and left == []


def test_a_larger_state_written_by_another_run_meanwhile_is_kept(tmp_path):
    proc, state, left = run(tmp_path, "larger")
    assert lab_pass(proc), proc.stdout + proc.stderr
    assert state == LARGER and left == []
    assert "  log checkpoint: the held-state file changed during this run; not written" in proc.stdout.splitlines()


def test_a_lock_file_that_exists_is_usage_and_is_left_as_found(tmp_path):
    (tmp_path / "held.json.lock").write_text("")
    proc, state, left = run(tmp_path)
    assert proc.returncode == 2 and ".lock exists" in proc.stdout and "verdict: PASS" not in proc.stdout, proc.stdout
    assert state is None and left == ["held.json.lock"]


def test_a_write_that_fails_after_the_temporary_file_is_usage_and_leaves_no_file(tmp_path):
    proc, state, left = run(tmp_path, "fsync")
    assert proc.returncode == 2 and "cannot write the held-state file" in proc.stdout, proc.stdout + proc.stderr
    assert state is None and left == [] and "Traceback" not in proc.stdout + proc.stderr


def _block(path):
    text = path.read_text(encoding="utf-8")
    return text.split("# --- HELD-STATE: one text in", 1)[1].split("# --- end of HELD-STATE ---", 1)[0]


def test_the_held_state_writer_is_bin_lab_verifys_text():
    assert _block(SCRIPT) == _block(LAB_VERIFY)


@pytest.mark.parametrize("flag", ["--write-held-state"])
def test_write_held_state_without_held_state_is_usage(tmp_path, flag):
    proc = subprocess.run([sys.executable, "-I", str(SCRIPT), "--arguments", str(CORPUS / "args.json"), "--act-type",
                           "payments.refund_send", "--record", str(CASE / "record.json"), "--registry",
                           str(CASE / "keys.json"), "--lab-verify", str(LAB_VERIFY), flag],
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 2 and "--write-held-state writes the file --held-state names" in proc.stderr


def test_a_link_planted_at_every_name_the_temporary_may_take_is_never_written_through(tmp_path):
    # another account of the folder plants a link at the name of the process id and at the name the (fixed) random
    # source gives: the file they name is never written, the held-state file is never a link, the write is refused
    victim = tmp_path / "victim.txt"
    victim.write_text("victim bytes\n")
    proc, state, left = run(tmp_path, "link")
    assert proc.returncode == 2 and "cannot write the held-state file" in proc.stdout + proc.stderr, proc.stdout
    assert victim.read_text() == "victim bytes\n"
    assert not (tmp_path / "held.json").is_symlink() and state is None
    assert [name for name in left if name != "victim.txt" and not (tmp_path / name).is_symlink()] == []
