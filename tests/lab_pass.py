# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""verify_offline.py's pass under a development key: a LAB PASS, exit 8, its last line "verdict_code: lab_dev_key" (a
development key is exportable and served by the lab; exit 0 is a pass under lab KMS keys alone)."""

LAB_PASS_CODE = "verdict_code: lab_dev_key"


def lab_pass(proc):
    lines = proc.stdout.rstrip("\n").split("\n")
    return proc.returncode == 8 and lines[-1] == LAB_PASS_CODE
