# Intake vectors (shared with requisition-ts)

`intake.json` is written by requisition-ts's `tools/gen_python_vectors.py`, which runs this repository's own
`requisition_aws` code (`client.loads_tool_call`, the tool-call body reader, `canonical.check_arguments`, `canonical.encode`,
`canonical.ArgsSchema`) over raw JSON texts and argument objects and records each answer. requisition-ts commits the
same file, byte for byte, as `test/vectors/python/intake.json`, and replays it against its own intake.

requisition_aws tree: `4987b7c9b43d88c7e4c231029ce75f99be3fdbb4` (`git rev-parse HEAD:requisition_aws`)

| file | SHA-256 |
|---|---|
| `intake.json` | `ae3e306182d01c95b24355a7c2902ec7588598a70eeb4ee30a290f5c874bd75c` |

Never edit it by hand. `tests/test_intake_vectors.py` checks the SHA-256 above and replays every row against the
code in this checkout.
