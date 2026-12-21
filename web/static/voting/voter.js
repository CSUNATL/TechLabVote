// What a voter can do with their ballot. This file knows the protocol but nothing
// about the page; page.js connects the two. See ARCHITECTURE.md section 3.
//
// Every function takes the issue's number and the voter's email address. The
// address only selects the right stored ballot and is never sent.

import { generateBallotKey, isKeyPair, signVote } from "./ballotkey.js";
import { blind, unblind } from "./blinding.js";
import { fromBase64, toBase64 } from "./bytes.js";
import { readKeyFile, writeKeyFile } from "./keyfile.js";
import { fetchSigningKey, Refusal, requestCredential, sendBallot } from "./server.js";
import { loadBallot, removeBallot, saveBallot } from "./storage.js";

// findBallot returns this browser's ballot for the issue, or null if there is none.
// A ballot left from another issue that had the same number is ignored.
export async function findBallot(issue, voter) {
  const ballot = await loadBallot(issue, voter);
  if (ballot === null || ballot.signingKey !== (await fetchSigningKey(issue))) {
    return null;
  }
  return ballot;
}

// castVote casts the voter's first vote or changes it. It can be repeated after any
// failure: every step that must not be lost is stored before the next begins.
//
// waitBeforeSending is awaited just before the ballot is sent. The page uses it for
// a random delay, so that the anonymous ballot does not arrive right after this
// voter's identified requests, from the same address. Whoever watches the network
// then cannot pair the two by timing alone, if others vote in the meantime.
export function castVote(issue, voter, token, option, waitBeforeSending) {
  // Only one tab at a time, or two tabs could each make a ballot key for the one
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
    await waitBeforeSending();
    const counter = await deliverVote(issue, ballot, option);
    await saveBallot(issue, voter, { ...ballot, option, counter });
  });
}

// createBallot makes a ballot key and blinds it for the server to sign.
async function createBallot(issue) {
  const signingKey = await fetchSigningKey(issue);
  const { privateKey, publicKey } = await generateBallotKey();
  const { blindedMessage, secret } = await blind(fromBase64(signingKey), fromBase64(publicKey));
  return {
    signingKey, privateKey, publicKey,
    blindedKey: toBase64(blindedMessage), secret: toBase64(secret),
    counter: 0, option: null,
  };
}

// obtainCredential returns the ballot with its credential, after storing it. The
// blinding secret is dropped, as it could connect the ballot key to the request.
async function obtainCredential(issue, voter, token, ballot) {
  let blindSignature;
  try {
    blindSignature = await requestCredential(issue, token, ballot.blindedKey);
  } catch (problem) {
    if (problem instanceof Refusal && problem.code === "already-issued") {
      // The voter's credential belongs to another ballot key, so this is useless.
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
// the server holds a newer version, cast from another browser or unconfirmed
// because of a lost answer, the vote is signed again to follow that one.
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

// exportBallot returns the text of a ballot key file for the voter to keep.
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
    const signingKey = await fetchSigningKey(issue);
    if (contents.issue !== issue || contents.signingKey !== signingKey) {
      throw new Error("This ballot key file belongs to a different issue.");
    }
    if (typeof contents.credential !== "string" || !(await isKeyPair(contents.privateKey, contents.publicKey))) {
      throw new Error("This ballot key file is damaged.");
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
      option: null,
    });
  });
}

// forgetBallot deletes the ballot from this browser. The vote itself stands.
export async function forgetBallot(issue, voter) {
  await removeBallot(issue, voter);
}
