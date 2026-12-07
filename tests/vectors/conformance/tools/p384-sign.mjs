// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// Synthetic ECDSA P-384 keys and signatures for the conformance corpus, deterministic: a key from a 48-byte secret
// scalar, a signature with the nonce of RFC 6979 (no added randomness), over SHA-384 of the message unless the request
// names another digest. Used only to BUILD the corpus; running the corpus needs no ECDSA signer.
// usage: node p384-sign.mjs NOBLE_DIR < requests.json > answers.json
//   NOBLE_DIR: a folder holding node_modules/@noble/curves (2.4.0)
//   requests: [{"secret": hex48, "message": base64 | null, "format": "compact" | "der", "digest": "sha384" | "sha256"}]
//   answers: [{"public_key": b64 (0x04 || X || Y), "public_key_compressed": b64, "signature": b64 | null}]
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const dir = process.argv[2];
const { p384 } = await import(pathToFileURL(join(dir, "node_modules/@noble/curves/nist.js")).href);
const requests = JSON.parse(readFileSync(0, "utf8"));
const out = requests.map(({ secret, message, format, digest }) => {
  const sk = Uint8Array.from(Buffer.from(secret, "hex"));
  const b64 = (bytes) => Buffer.from(bytes).toString("base64");
  let signature = null;
  if (message !== null) {
    const msg = Buffer.from(message, "base64");
    const opts = { lowS: false, format: format || "compact" };
    signature = digest === "sha256"
      ? p384.sign(Uint8Array.from(createHash("sha256").update(msg).digest()), sk, { ...opts, prehash: false })
      : p384.sign(Uint8Array.from(msg), sk, opts);
    signature = b64(signature);
  }
  return { public_key: b64(p384.getPublicKey(sk, false)), public_key_compressed: b64(p384.getPublicKey(sk, true)), signature };
});
process.stdout.write(JSON.stringify(out));
