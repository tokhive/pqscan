import { secp256k1 } from "@noble/curves/secp256k1";
import { p256 } from "@noble/curves/p256";
import { generateKeyPairSync, createHash } from "node:crypto";

export async function passkeyKey() {
  return crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
}

export function legacyRsa() {
  return generateKeyPairSync("rsa", { modulusLength: 2048 });
}

export const digest = (b: Buffer) => createHash("sha1").update(b).digest(); // pqscan:ignore
export const jwtAlg = "ES256";
