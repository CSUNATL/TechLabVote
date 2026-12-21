// The voter's ballot access key: an ECDSA P-256 key made and used by the browser's own
// cryptography. Whoever holds the private half controls the ballot.

import { fromBase64, toBase64 } from "./bytes.js";

const keyAlgorithm = { name: "ECDSA", namedCurve: "P-256" };
const signatureAlgorithm = { name: "ECDSA", hash: "SHA-256" };

// generateBallotKey returns a new key pair as base64 text, ready to be stored.
export async function generateBallotKey() {
  // Extractable, so that the voter can save it to a file.
  const pair = await crypto.subtle.generateKey(keyAlgorithm, true, ["sign", "verify"]);
  return {
    privateKey: toBase64(new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey))),
    publicKey: toBase64(new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey))),
  };
}

// signVote returns the signature that makes a vote valid, as base64 text. The text
// signed must match signedText in internal/ballot/ballot.go.
export async function signVote(privateKey, issue, option, counter) {
  const text = `TechLab Vote ballot, version 1\nissue ${issue}\noption ${option}\ncounter ${counter}`;
  return toBase64(await sign(privateKey, new TextEncoder().encode(text)));
}

// signLookup returns the signature with which the holder of the key asks for the
// ballot's current version, as base64 text. The text signed must match lookupText
// in internal/ballot/ballot.go.
export async function signLookup(privateKey, issue, challenge) {
  const text = `TechLab Vote ballot lookup, version 1\nissue ${issue}\nchallenge ${challenge}`;
  return toBase64(await sign(privateKey, new TextEncoder().encode(text)));
}

// isKeyPair reports whether the two halves belong together, by a trial signature.
export async function isKeyPair(privateKey, publicKey) {
  try {
    const trial = new TextEncoder().encode("TechLab Vote key check");
    const signature = await sign(privateKey, trial);
    const key = await crypto.subtle.importKey("spki", fromBase64(publicKey), keyAlgorithm, false, ["verify"]);
    return await crypto.subtle.verify(signatureAlgorithm, key, signature, trial);
  } catch {
    return false; // One of the halves is not a key at all.
  }
}

async function sign(privateKey, data) {
  const key = await crypto.subtle.importKey("pkcs8", fromBase64(privateKey), keyAlgorithm, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign(signatureAlgorithm, key, data));
}
