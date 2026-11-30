# Test case files for the ML-DSA-87 check of RELEASE-SHA256SUMS

Made once with a test key (OpenSSL 3.5.9, `openssl genpkey -algorithm ML-DSA-87`), whose private key was not kept in
this repository: `RELEASE-SHA256SUMS` is an example digest list, `RELEASE-SHA256SUMS.mldsa87.json` its signature, and
`RELEASE-KEYS.json` the test key (status `test`). `../../test-release-scripts.sh` changes copies of them and expects
each change to be refused.
