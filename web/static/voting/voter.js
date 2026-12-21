// What a voter can do with their ballot. This file knows the protocol but nothing
// about the page; page.js connects the two. See ARCHITECTURE.md section 3.
//
// Every function takes the issue's number and the voter's email address. The
// address only selects the right stored ballot and is never sent.

import { generateBallotKey, isKeyPair, signLookup, signVote } from "./ballotkey.js";
import { blind, unblind } from "./blinding.js";
import { fromBase64, toBase64 } from "./bytes.js";
import { readKeyFile, writeKeyFile } from "./keyfile.js";
import { fetchSigningKey, lookUpBallot, Refusal, requestCredential, sendBallot } from "./server.js";
import { loadBallot, removeBallot, saveBallot } from "./storage.js";

// signingKeys holds the signing keys already fetched, by issue. An issue's key never
// changes, so each page needs to fetch it only once.
const signingKeys = new Map();

// signingKeyOf returns an issue's public signing key as base64 text.
async function signingKeyOf(issue) {
  if (!signingKeys.has(issue)) {
    signingKeys.set(issue, await fetchSigningKey(issue));
  }
  return signingKeys.get(issue);
}

// findBallot returns this browser's ballot for the issue, or null if there is none.
// A ballot left from another issue that had the same number is ignored.
export async function findBallot(issue, voter) {
  const ballot = await loadBallot(issue, voter);
  if (ballot === null || ballot.signingKey !== (await signingKeyOf(issue))) {
    return null;
  }
  return ballot;
}

// castVote casts the voter's first vote or changes it. It can be repeated after any
// failure: every step that must not be lost is stored before the next begins.
export function castVote(issue, voter, token, option) {
  // Only one tab at a time, or two tabs could each make a ballot access key for the one
  // credential the voter can have.
  return navigator.locks.request("techlab-vote", async () => {
    let ballot = await findBallot(issue, voter);
    if (ballot === null) {
      ballot = await createBallot(issue);
      await saveBallot(issue, voter, ballot);
    }
    if (ballot.credential === undefined) {
      ballot = await obtainCredential(issue, voter, token, ballot);
    }
    const counter = await deliverVote(issue, ballot, option);
    await saveBallot(issue, voter, { ...ballot, counter });
  });
}

// createBallot makes a ballot access key and blinds it for the server to sign.
async function createBallot(issue) {
  const signingKey = await signingKeyOf(issue);
  const { privateKey, publicKey } = await generateBallotKey();
  const { blindedMessage, secret } = await blind(fromBase64(signingKey), fromBase64(publicKey));
  return {
    signingKey, privateKey, publicKey,
    blindedKey: toBase64(blindedMessage), secret: toBase64(secret),
    counter: 0,
  };
}

// obtainCredential returns the ballot with its credential, after storing it. The
// blinding secret is dropped, as it could connect the ballot access key to the request.
async function obtainCredential(issue, voter, token, ballot) {
  let blindSignature;
  try {
    blindSignature = await requestCredential(issue, token, ballot.blindedKey);
  } catch (problem) {
    if (problem instanceof Refusal && problem.code === "already-issued") {
      // The voter's credential belongs to another ballot access key, so this is useless.
      await removeBallot(issue, voter);
    }
    throw problem;
  }
  const { blindedKey, secret, ...kept } = ballot;
  const credential = await unblind(
    fromBase64(ballot.signingKey), fromBase64(ballot.publicKey), fromBase64(secret), blindSignature);
  const complete = { ...kept, credential: toBase64(credential) };
  await saveBallot(issue, voter, complete);
  return complete;
}

// deliverVote sends the vote and returns the counter with which it was accepted. If
// it does not directly follow the version the server holds, which may have been cast
// from another browser or be unconfirmed because of a lost answer, the vote is
// signed again to follow that one.
async function deliverVote(issue, ballot, option) {
  let counter = ballot.counter + 1;
  for (let attempt = 1; ; attempt++) {
    const signature = await signVote(ballot.privateKey, issue, option, counter);
    try {
      await sendBallot(issue, {
        ballotKey: ballot.publicKey, credential: ballot.credential, option, counter, signature,
      });
      return counter;
    } catch (problem) {
      const isStale = problem instanceof Refusal && problem.code === "stale-counter";
      if (!isStale || attempt === 3) {
        throw problem;
      }
      counter = problem.counter + 1;
    }
  }
}

// refreshBallot asks the server for the current version of the ballot, which may
// have changed from another browser. It takes over the counter and returns the
// option voted for, or null if there is no vote or no ballot access key here.
export function refreshBallot(issue, voter) {
  return navigator.locks.request("techlab-vote", async () => {
    const ballot = await findBallot(issue, voter);
    if (ballot === null || ballot.credential === undefined) {
      return null;
    }
    const sign = (challenge) => signLookup(ballot.privateKey, issue, challenge);
    const current = await lookUpBallot(issue, ballot.publicKey, sign);
    await saveBallot(issue, voter, { ...ballot, counter: current.found ? current.counter : 0 });
    return current.found ? current.option : null;
  });
}

// exportBallot returns the text of a ballot access key file for the voter to keep.
export async function exportBallot(issue, voter, passphrase) {
  const ballot = await findBallot(issue, voter);
  if (ballot === null || ballot.credential === undefined) {
    throw new Error("There is no ballot in this browser yet. Vote first.");
  }
  return writeKeyFile(issue, ballot, passphrase);
}

// importBallot stores the ballot from a key file in this browser. It never replaces
// a different ballot, which might be the only copy.
export function importBallot(issue, voter, text, passphrase) {
  return navigator.locks.request("techlab-vote", async () => {
    const contents = await readKeyFile(text, passphrase);
    const signingKey = await signingKeyOf(issue);
    if (contents.issue !== issue || contents.signingKey !== signingKey) {
      throw new Error("This ballot access key file belongs to a different issue.");
    }
    if (!(await isKeyPair(contents.privateKey, contents.publicKey))) {
      throw new Error("This ballot access key file is damaged.");
    }
    const existing = await findBallot(issue, voter);
    if (existing !== null && existing.credential !== undefined) {
      if (existing.publicKey === contents.publicKey) {
        return; // Already here, and with more recent details.
      }
      throw new Error("This browser already holds a different ballot of yours for this issue.");
    }
    await saveBallot(issue, voter, {
      signingKey,
      privateKey: contents.privateKey,
      publicKey: contents.publicKey,
      credential: contents.credential,
      counter: 0,
    });
  });
}

// forgetBallot deletes the ballot from this browser. The vote itself stands.
export async function forgetBallot(issue, voter) {
  await removeBallot(issue, voter);
}
