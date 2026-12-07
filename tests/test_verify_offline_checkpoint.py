# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""bin/verify_offline.py's own part of the log checkpoint checks (CHECKPOINTS.md): it hands the flags to bin/lab-verify
as given, with the co-signature beside the record; it FAILS with exit 6 on a checkpoint_ verdict, and on a pass that
does not say every checkpoint check held; without the flags it hands on nothing new. The checks themselves are
Requisition's verify_receipt.py's, run over the evaluation environment's vectors by Requisition's
own suite. Here bin/lab-verify is a stand-in that records what it was given and answers as
told, so each part of this file is seen alone."""

import json
import subprocess
import sys

from .test_verify_offline import SCRIPT, records  # noqa: F401 (the fixture)

from .conftest import ACT_TYPE
from .lab_pass import lab_pass

HELD = "log checkpoint: all checks held: inclusion, witness quorum, not older than the held size"

FLAGS = ["--checkpoint", "n", "--inclusion-proof", "p.json", "--witness-policy", "w", "--held-size", "3",
         "--held-root", "r", "--consistency-proof", "c.json", "--key-transition", "t.json",
         "--held-to-transition-proof", "h.json"]

STAND_IN = r'''
import json, sys
args = sys.argv[1:]
with open(sys.argv[0] + ".seen", "w") as handle:
    json.dump({"args": args, "record": json.load(open(args[args.index("--receipt") + 1]))}, handle)
answer = open(sys.argv[0] + ".answer").read()
print(answer)
sys.exit(8)
'''


def _stand_in(tmp_path, answer):
    script = tmp_path / "lab-verify"
    script.write_text(STAND_IN)
    (tmp_path / "lab-verify.answer").write_text(answer)
    return script


def _run(paths, record, lab_verify, extra):
    proc = subprocess.run(
        [sys.executable, "-I", str(SCRIPT), "--arguments", str(paths["args"]), "--act-type", ACT_TYPE,
         "--record", str(paths[record]), "--lab-verify", str(lab_verify), "--registry", str(paths["registry"])] + extra
        + ([] if "--accept-signer" in extra else ["--accept-signer", "any"]),
        capture_output=True, text=True, timeout=120,
    )
    return proc, json.loads((lab_verify.parent / "lab-verify.seen").read_text())


def _with_cosignature(paths, tmp_path):
    decision = json.loads(paths["allow"].read_text())["decision"]
    cosignature = dict(decision, signature="AAAA", key_id="a-co-signing-key")
    path = tmp_path / "cosigned.json"
    path.write_text(json.dumps({"decision": decision, "cosignature": cosignature}))
    return path, cosignature


def test_the_flags_are_handed_on_only_with_the_checkpoint_and_the_co_signature_always(records, tmp_path):  # noqa: F811
    lab_verify = _stand_in(tmp_path, "lab checks.\n" + HELD + "\n\nverdict_code: lab_dev_key")
    records["cosigned"], cosignature = _with_cosignature(records, tmp_path)
    held = str(tmp_path / "held.json")
    _proc, seen = _run(records, "cosigned", lab_verify, FLAGS + ["--held-state", held, "--write-held-state"])
    # every checkpoint flag is handed on, and --write-held-state never is: verify_offline.py writes the held-state
    # file itself, after its own PASS (HELD-STATE)
    assert seen["args"][-len(FLAGS) - 2:] == FLAGS + ["--held-state", held]
    assert "--write-held-state" not in seen["args"]
    assert seen["record"]["cosignature"] == cosignature
    _proc, seen = _run(records, "cosigned", lab_verify, [])
    assert not any(flag in seen["args"] for flag in FLAGS[::2])
    # the co-signature rides beside the record always: bin/lab-verify judges a stripped one by the same bytes
    assert seen["record"]["cosignature"] == cosignature


def test_a_checkpoint_refusal_fails_with_exit_6_naming_it(records, tmp_path):  # noqa: F811
    lab_verify = _stand_in(tmp_path, "TRUST NOT ESTABLISHED -- the log checkpoint.\n\nverdict_code: checkpoint_quorum_not_met")
    proc, _seen = _run(records, "allow", lab_verify, FLAGS)
    assert proc.returncode == 6, proc.stdout
    assert "verdict: FAIL (the log checkpoint: checkpoint_quorum_not_met)" in proc.stdout


def test_a_pass_that_does_not_say_every_check_held_fails_with_exit_6(records, tmp_path):  # noqa: F811
    lab_verify = _stand_in(tmp_path, "lab checks.\n\nverdict_code: lab_dev_key")
    proc, _seen = _run(records, "allow", lab_verify, FLAGS)
    assert proc.returncode == 6, proc.stdout
    assert "verdict: FAIL (the log checkpoint: bin/lab-verify did not say every check held)" in proc.stdout


def test_a_pass_with_every_check_held_says_what_the_checkpoint_shows(records, tmp_path):  # noqa: F811
    lab_verify = _stand_in(tmp_path, "lab checks.\n" + HELD + "\n\nverdict_code: lab_dev_key")
    proc, _seen = _run(records, "allow", lab_verify, FLAGS)
    assert lab_pass(proc), proc.stdout
    assert "== 4. the log checkpoint" in proc.stdout and "  " + HELD in proc.stdout
    assert "not older than the tree size given (section 4)." in proc.stdout
    proc, _seen = _run(records, "allow", lab_verify, [])
    assert lab_pass(proc) and "== 4." not in proc.stdout and "section 4" not in proc.stdout


def test_a_usage_error_in_the_checkpoint_inputs_is_exit_2(records, tmp_path):  # noqa: F811
    lab_verify = _stand_in(tmp_path, "usage: --held-size and --held-root go together")
    (tmp_path / "lab-verify").write_text(STAND_IN.replace("sys.exit(8)", "sys.exit(2)"))
    proc, _seen = _run(records, "allow", lab_verify, FLAGS)
    assert proc.returncode == 2, proc.stdout
    assert "verdict: USAGE (the log checkpoint's inputs, as bin/lab-verify reports them above)" in proc.stdout


# --- a co-signature is given by its flag or its member, whatever JSON value it holds ------------------------------
# (a --cosignature file, or the member "cosignature" beside the record in a /v1 answer: null is a given co-signature of
# the wrong form, like false, 0, true, [] and {}; only a flag or a member left out is "no co-signature")

BARE = ["null", "false", "0", "true", "[]", "{}"]


def _answer_with(paths, tmp_path, text):
    decision = json.loads(paths["allow"].read_text())["decision"]
    path = tmp_path / "answer.json"
    path.write_text('{"decision": %s, "cosignature": %s}' % (json.dumps(decision), text))
    return path


def test_a_cosignature_given_as_any_bare_value_is_handed_on_as_given_under_the_checkpoint(records, tmp_path):  # noqa: F811
    lab_verify = _stand_in(tmp_path, "lab checks.\n" + HELD + "\n\nverdict_code: lab_dev_key")
    for text in BARE:
        given = tmp_path / "cosig.json"
        given.write_text(text)
        _proc, seen = _run(records, "allow", lab_verify, FLAGS + ["--cosignature", str(given)])
        assert "cosignature" in seen["record"] and seen["record"]["cosignature"] == json.loads(text), (text, seen["record"])
        # a member beside the wrapped record that is not a four-field envelope is no co-signature (the record format's
        # rule, as the libraries read it): nothing is handed on beside the record
        records["answer"] = _answer_with(records, tmp_path, text)
        _proc, seen = _run(records, "answer", lab_verify, FLAGS)
        assert "cosignature" not in seen["record"], (text, seen["record"])


def test_a_cosignature_given_as_null_is_refused_as_false_is_without_the_checkpoint(records, tmp_path):  # noqa: F811
    """A file named by --cosignature is a co-signature, whatever value it holds: one that is not a four-field envelope
    is of the wrong form (refused). A member beside the wrapped record that is not one is no co-signature (the record
    format's rule): the same value there leaves the record as it is with no member (this record announces none)."""
    lab_verify = _stand_in(tmp_path, "lab checks.\n\nverdict_code: lab_dev_key")
    answers = {}
    for text in BARE:
        given = tmp_path / "cosig.json"
        given.write_text(text)
        flag, _seen = _run(records, "allow", lab_verify, ["--cosignature", str(given)])
        assert flag.returncode != 0 and "co-signature: not a four-field envelope" in flag.stdout, (text, flag.stdout)
        assert "verdict: PASS" not in flag.stdout, (text, flag.stdout)
        records["answer"] = _answer_with(records, tmp_path, text)
        member, _seen = _run(records, "answer", lab_verify, [])
        assert "co-signature: not a four-field envelope" not in member.stdout, (text, member.stdout)
        assert "is not a four-field envelope of text members, so it is no co-signature" in member.stdout, (text, member.stdout)
        answers[text] = (flag.returncode, member.returncode)
    assert len(set(answers.values())) == 1, answers


def test_a_stripped_answer_of_lab_verify_must_agree_with_this_files_own_co_signature_check(records, tmp_path):  # noqa: F811
    """bin/lab-verify's lab_cosignature_stripped (exit 5, its last check) is read as every check before it held; this
    file then judges the co-signature itself. A record that carries a co-signature (this file's check does not find it
    stripped), answered stripped by bin/lab-verify, is two answers that disagree: FAIL, exit 3, naming lab-verify's code; and no flag of this file's
    call to bin/lab-verify asks it to leave the co-signature out (only --allow-classical-only is given)."""
    script = tmp_path / "lab-verify"
    script.write_text(STAND_IN.replace("sys.exit(8)", "sys.exit(5)"))
    (tmp_path / "lab-verify.answer").write_text("TRUST NOT ESTABLISHED -- stripped.\n\nverdict_code: lab_cosignature_stripped")
    records["cosigned"], _cosignature = _with_cosignature(records, tmp_path)
    proc, seen = _run(records, "cosigned", script, [])
    assert proc.returncode == 3, proc.stdout
    assert proc.stdout.rstrip("\n").split("\n")[-1] == "verdict_code: lab_cosignature_stripped", proc.stdout
    assert "the two answers disagree" in proc.stdout, proc.stdout
    assert "--allow-classical-only" in seen["args"] and not any("caller" in a for a in seen["args"]), seen["args"]
