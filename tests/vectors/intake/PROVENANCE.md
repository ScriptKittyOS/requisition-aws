# Intake vectors (shared with requisition-ts)

`intake.json` is written by requisition-ts's `tools/gen_python_vectors.py`, which runs this repository's own
`requisition_aws` code (`client.loads_tool_call`, the tool-call body reader, `canonical.check_arguments`, `canonical.encode`,
`canonical.ArgsSchema`) over raw JSON texts and argument objects and records each answer. requisition-ts commits the
same file, byte for byte, as `test/vectors/python/intake.json`, and replays it against its own intake.

requisition_aws tree: `a398ba8bd5cadbb35c3b8aa360fbee532e23a17b` (`git rev-parse HEAD:requisition_aws`)

| file | SHA-256 |
|---|---|
| `intake.json` | `f21c007a8e5b84ce4a40f5aa3cbd9672f2e0a27c851f5a0cb44b96e2d1225969` |

Never edit it by hand. `tests/test_intake_vectors.py` checks the SHA-256 above and replays every row against the
code in this checkout.
