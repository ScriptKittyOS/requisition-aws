# Two files of the Requisition repository, byte for byte

Copied from the Requisition repository (its files with the sha256 below), at the same relative paths, so that
`bin/lab-verify` finds `verify_receipt.py` where it looks for it (`../bench/holytrinity-v2/verifier/` from its own
folder). The tests run `bin/verify_offline.py` with this `bin/lab-verify` (its `--lab-verify`), and compare the key
rule's source text in it with `requisition_aws/keys.py` (`tests/test_key_rule.py`).

```
fbad20aa55a793d09386b1567ee626088a23f5485c32c3654c667ad91a040960  bin/lab-verify
ea511d6d8b5c7853745b535e03af68e0caa78a891be6f5fac5392db63f5a3c93  bench/holytrinity-v2/verifier/verify_receipt.py
```

Requisition's own test suite checks that these two files are still byte copies of its own and that the sha256 lines
above are theirs; when Requisition changes either file, that check fails until the copies here are refreshed.
