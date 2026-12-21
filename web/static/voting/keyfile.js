// The ballot access key file, with which a voter can change their vote from another
// browser. It names neither the voter nor the option chosen. A voter may protect
// it with a passphrase; the browser's own cryptography does the encryption.

import { fromBase64, toBase64 } from "./bytes.js";

const formatName = "TechLab Vote ballot access key";
// Names under which earlier versions wrote the same format. Files saved with them
// must still restore.
const earlierFormatNames = ["TechLab Vote ballot key"];
const formatVersion = 1;
// Makes guessing a passphrase slow. The number is stored in the file, so it can be
// raised later.
const derivationRounds = 600000;
const maximumDerivationRounds = 10000000;

// writeKeyFile returns the text of a key file. An empty passphrase leaves the file
// unprotected.
export async function writeKeyFile(issue, ballot, passphrase) {
  const contents = {
    issue,
    signingKey: ballot.signingKey,
    privateKey: ballot.privateKey,
    publicKey: ballot.publicKey,
    credential: ballot.credential,
  };
  const file = { format: formatName, version: formatVersion, protected: passphrase !== "" };
  if (file.protected) {
    Object.assign(file, await encrypt(contents, passphrase));
  } else {
    file.contents = contents;
  }
  return JSON.stringify(file, null, 2);
}

// readKeyFile returns the contents of a key file, or throws an error that says
// what is wrong with it.
export async function readKeyFile(text, passphrase) {
  let file;
  try {
    file = JSON.parse(text);
  } catch {
    throw new Error("This is not a ballot access key file.");
  }
  if (file === null || ![formatName, ...earlierFormatNames].includes(file.format)) {
    throw new Error("This is not a ballot access key file.");
  }
  if (file.version !== formatVersion) {
    throw new Error("This ballot access key file has an unknown version.");
  }
  if (file.protected && passphrase === "") {
    throw new Error("This ballot access key file is protected. Enter its passphrase.");
  }
  const contents = file.protected ? await decrypt(file, passphrase) : file.contents;
  if (!isComplete(contents)) {
    throw new Error("This ballot access key file is damaged.");
  }
  return contents;
}

// isComplete reports whether a key file's contents have every field that
// writeKeyFile gives them. Whether the values are right is checked by the caller.
function isComplete(contents) {
  const fields = ["issue", "signingKey", "privateKey", "publicKey", "credential"];
  return typeof contents === "object" && contents !== null
    && fields.every((field) => typeof contents[field] === "string");
}

async function encrypt(contents, passphrase) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(passphrase, salt, derivationRounds);
  const plaintext = new TextEncoder().encode(JSON.stringify(contents));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, plaintext);
  return {
    rounds: derivationRounds,
    salt: toBase64(salt),
    nonce: toBase64(nonce),
    ciphertext: toBase64(new Uint8Array(ciphertext)),
  };
}

async function decrypt(file, passphrase) {
  if (!(file.rounds >= 1 && file.rounds <= maximumDerivationRounds)) {
    throw new Error("This ballot access key file is damaged.");
  }
  try {
    const key = await deriveKey(passphrase, fromBase64(file.salt), file.rounds);
    const algorithm = { name: "AES-GCM", iv: fromBase64(file.nonce) };
    const plaintext = await crypto.subtle.decrypt(algorithm, key, fromBase64(file.ciphertext));
    return JSON.parse(new TextDecoder().decode(plaintext));
  } catch {
    // Encryption of this kind cannot tell the two causes apart.
    throw new Error("The passphrase is wrong, or the file is damaged.");
  }
}

async function deriveKey(passphrase, salt, iterations) {
  const material = await crypto.subtle.importKey("raw", new TextEncoder().encode(passphrase), "PBKDF2", false, ["deriveKey"]);
  const derivation = { name: "PBKDF2", hash: "SHA-256", salt, iterations };
  return crypto.subtle.deriveKey(derivation, material, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
