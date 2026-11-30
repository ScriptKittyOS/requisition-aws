# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""A JWT caller key keeps a subject and a client id apart; the README says when a caller source is verified.

The review found the JWT caller key was ``jwt:<iss>|<sub, else client_id>``: a token with no ``sub`` whose
``client_id`` equals another token's ``sub`` was the same caller. Now the key names which claim it is:
``jwt:<iss>|sub:<sub>`` or ``jwt:<iss>|client:<client_id>``.

The review also noted that the ``sigv4`` default is a verified caller only on an ``AWS_IAM`` gateway that forwards the
original ``Authorization`` (``passRequestHeaders`` true), and that on a gateway whose inbound authorizer is ``NONE``
no caller source is verified (the interceptor cannot tell which gateway it is behind): the README says so now."""

import pathlib

from .test_stateless_interceptor import (AUDIENCE, ISSUER, bearer, claims_for, jwks, jwt_caller,  # noqa: F401
                                         rsa_key, sign_jwt)

ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_a_subject_and_a_client_id_of_the_same_text_are_two_callers(jwt_caller, rsa_key, clock):
    c = jwt_caller(audiences=(AUDIENCE,), clients=("svc-1",))
    by_sub = c.key({"Authorization": bearer(sign_jwt(rsa_key, claims_for(clock(), sub="svc-1")))})
    by_client = c.key({"Authorization": bearer(sign_jwt(rsa_key, claims_for(clock(), sub=None, aud=None,
                                                                            client_id="svc-1")))})
    assert by_sub == f"jwt:{ISSUER}|sub:svc-1"
    assert by_client == f"jwt:{ISSUER}|client:svc-1"
    assert by_sub != by_client


def test_the_readme_says_when_a_caller_source_is_verified():
    text = " ".join((ROOT / "README.md").read_text().split())
    assert "verified caller only on an `AWS_IAM` gateway with `passRequestHeaders: true`" in text
    assert "on a gateway whose inbound authorizer is `NONE`, no caller source is verified" in text
