# Four files of the Requisition repository, byte for byte

Copied from the Requisition repository (its files with the sha256 below), at the same relative paths, so that
`bin/lab-verify` finds `verify_receipt.py` where it looks for it (`../bench/holytrinity-v2/verifier/` from its own
folder). The tests run `bin/verify_offline.py` with this `bin/lab-verify` (its `--lab-verify`), and compare the key
rule's source text in it with `requisition_aws/keys.py` (`tests/test_key_rule.py`). `verify_receipt.py` checks the
ML-DSA-87 lines of a record of version 1 with the vendored file beside it (`vendor/mldsa.py`, the same bytes as this
package's `bin/vendor/mldsa.py`, with its licence), so that file is here too (`tests/test_record_v1_readers.py`).

```
6578b4ea3c179b242e058e31bd048ea5854115eb4e3afcaa830ac50ec0d1eba4  bin/lab-verify
f811c80835be590b48eba15b46e953f142de374bdb9c9599f37b5129a20fb274  bench/holytrinity-v2/verifier/verify_receipt.py
0e8885d01ed76919f3152caa160f90949c03efc6a3748865aaf4beb2737c7a4a  bench/holytrinity-v2/verifier/vendor/mldsa.py
74b344a43288283ca7896b38d859bd6b91035110bb9c69856afbc60a01ff65e4  bench/holytrinity-v2/verifier/vendor/LICENSE.mldsa
```

Requisition's own test suite checks that these files are still byte copies of its own and that the sha256 lines
above are theirs; when Requisition changes one of them, that check fails until the copies here are refreshed.
