# Two files of the Requisition repository, byte for byte

Copied from the Requisition repository (its files with the sha256 below), at the same relative paths, so that
`bin/lab-verify` finds `verify_receipt.py` where it looks for it (`../bench/holytrinity-v2/verifier/` from its own
folder). The tests run `bin/verify_offline.py` with this `bin/lab-verify` (its `--lab-verify`), and compare the key
rule's source text in it with `requisition_aws/keys.py` (`tests/test_key_rule.py`).

```
66fc35e92aa3c9e8add160519cd116d967ae59bae7d4c486e8b386e3e7c93072  bin/lab-verify
e43c2632694c28a5cca2ddadcd911de75d637b93285d548cab57c9f4e53e546e  bench/holytrinity-v2/verifier/verify_receipt.py
```

Requisition's own test suite checks that these two files are still byte copies of its own and that the sha256 lines
above are theirs; when Requisition changes either file, that check fails until the copies here are refreshed.
