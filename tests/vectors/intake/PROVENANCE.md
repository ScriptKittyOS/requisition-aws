# Intake vectors (shared with requisition-ts)

`intake.json` is written by requisition-ts's `tools/gen_python_vectors.py`, which runs this repository's own
`requisition_aws` code (`client.loads_tool_call`, the tool-call body reader, `canonical.check_arguments`, `canonical.encode`,
`canonical.ArgsSchema`) over raw JSON texts and argument objects and records each answer. requisition-ts commits the
same file, byte for byte, as `test/vectors/python/intake.json`, and replays it against its own intake.

requisition_aws tree: `addb5b6ca3c7a2e0c8b3ee6137dc6823028f2cc2` (`git rev-parse HEAD:requisition_aws`)

| file | SHA-256 |
|---|---|
| `intake.json` | `ccb28ce3fe2bd5a3c50eb001c49968783cba52937fff0ceb8deb991ec1cf4472` |

Never edit it by hand. `tests/test_intake_vectors.py` checks the SHA-256 above and replays every row against the
code in this checkout.
