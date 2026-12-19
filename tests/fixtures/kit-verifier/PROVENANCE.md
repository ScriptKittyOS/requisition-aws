# Three files of the offline verifier kit, byte for byte

The kit's `verifier/lab-verify` and `verifier/verify_receipt.py`, with the vendored `vendor/mldsa.py` and its licence, at the
same relative paths. `bin/verify_offline.py` is the kit's file too, and the verifier a relying party pairs it with is the
kit's: its pass names the log key that signed the checkpoint (the held-state file carries it). The conformance corpus
and the held-state tests run through this copy; the copy under `tests/fixtures/requisition/` is Requisition's own and
is not changed by it.

```
23f6470323b1dd37346d6cabbeeddc9def8ab41de2010ae42eca4d16a73145e1  lab-verify
f811c80835be590b48eba15b46e953f142de374bdb9c9599f37b5129a20fb274  verify_receipt.py
0e8885d01ed76919f3152caa160f90949c03efc6a3748865aaf4beb2737c7a4a  vendor/mldsa.py
74b344a43288283ca7896b38d859bd6b91035110bb9c69856afbc60a01ff65e4  vendor/LICENSE.mldsa
```
