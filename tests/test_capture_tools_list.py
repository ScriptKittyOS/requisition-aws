# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""deploy/gateway/capture_tools_list.py --go without usable AWS credentials: one clear line and a non-zero exit, nothing
sent. boto3 is a stand-in here: no AWS profile is read and no AWS endpoint is called."""

import importlib.util
import pathlib
import sys
import types

import pytest
from botocore.exceptions import ClientError, ProfileNotFound, UnauthorizedSSOTokenError

ROOT = pathlib.Path(__file__).resolve().parent.parent
URL = "https://gateway.invalid/mcp"


class Expired:
    def get_frozen_credentials(self):
        raise UnauthorizedSSOTokenError()


class RoleRefused:
    """A role profile AWS STS refuses: botocore raises ClientError, whose message can quote the signed request."""

    def get_frozen_credentials(self):
        raise ClientError({"Error": {"Code": "SignatureDoesNotMatch", "Message": "The Canonical String for this request "
                                     "should have been\nx-amz-security-token:PLANTED"}}, "AssumeRole")


def run(monkeypatch, answer, *flags):
    """main() of the script with a stand-in boto3 whose session answers ``answer`` (an exception is raised)."""
    spec = importlib.util.spec_from_file_location("capture_tools_list", ROOT / "deploy" / "gateway" / "capture_tools_list.py")
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    sent = []
    monkeypatch.setattr(script, "post_once", lambda *a: sent.append(a))

    class Session:
        def __init__(self, **kw):
            if isinstance(answer, Exception):
                raise answer

        def get_credentials(self):
            return answer

    monkeypatch.setitem(sys.modules, "boto3", types.SimpleNamespace(Session=Session))
    with pytest.raises(SystemExit) as stop:
        script.main(["--go", "--url", URL, *flags])
    assert sent == []
    return stop.value.code


@pytest.mark.parametrize("answer, flags, says", [
    (None, (), "refused: no AWS credentials for the boto3 default chain"),
    (None, ("--profile", "demo"), "refused: no AWS credentials for the profile demo"),
    (ProfileNotFound(profile="demo"), ("--profile", "demo"), "refused: no AWS credentials for the profile demo"),
    (Expired(), (), "refused: no AWS credentials for the boto3 default chain"),
    (RoleRefused(), ("--profile", "demo"), "refused: no AWS credentials for the profile demo (AWS answered "
     "'SignatureDoesNotMatch' to AssumeRole)"),
])
def test_go_without_aws_credentials_is_one_clear_line_and_sends_nothing(monkeypatch, answer, flags, says):
    code = run(monkeypatch, answer, *flags)
    assert isinstance(code, str) and code.startswith(says) and "nothing sent" in code  # Python prints it and exits 1
    assert "\n" not in code and "PLANTED" not in code and "x-amz" not in code
