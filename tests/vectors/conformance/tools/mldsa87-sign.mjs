// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// Synthetic ML-DSA-87 keys and signatures for the conformance corpus, deterministic: a key from a 32-byte seed
// (FIPS 204 ML-DSA.KeyGen_internal), a signature with no added randomness (the deterministic variant), pure,
// empty context. Used only to BUILD the corpus; running the corpus needs no ML-DSA signer.
// usage: node mldsa87-sign.mjs NOBLE_DIR < requests.json > answers.json
//   NOBLE_DIR: a folder holding node_modules/@noble/post-quantum (0.7.1)
//   requests: [{"seed": hex32, "message": base64 | null, "context": base64 (optional; absent: the empty context)}]
//   answers: [{"public_key": b64, "signature": b64 | null}]
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const dir = process.argv[2];
const { ml_dsa87 } = await import(pathToFileURL(join(dir, "node_modules/@noble/post-quantum/ml-dsa.js")).href);
const requests = JSON.parse(readFileSync(0, "utf8"));
const cache = new Map();
const out = requests.map(({ seed, message, context }) => {
  if (!cache.has(seed)) cache.set(seed, ml_dsa87.keygen(Uint8Array.from(Buffer.from(seed, "hex"))));
  const { publicKey, secretKey } = cache.get(seed);
  const signature = message === null ? null
    : Buffer.from(ml_dsa87.sign(Uint8Array.from(Buffer.from(message, "base64")), secretKey, { extraEntropy: false, ...(context ? { context: Uint8Array.from(Buffer.from(context, "base64")) } : {}) })).toString("base64");
  return { public_key: Buffer.from(publicKey).toString("base64"), signature };
});
process.stdout.write(JSON.stringify(out));
