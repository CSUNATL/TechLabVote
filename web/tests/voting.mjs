// Tests the voting code of the page against a running site. It is started by
// TestBrowserCode in internal/web/browser_test.go, which provides:
//   SITE            the site's address
//   VOTERS          JSON: for each voter, email, cookie, and token
//   BLIND_WASM      path of the compiled blind-signature library
//   WASM_EXEC       path of its loader
// At the end the first voter's vote is for option 2 and the second's for option 1.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";

createRequire(import.meta.url)(process.env.WASM_EXEC);
const voters = JSON.parse(process.env.VOTERS);
const issue = "1";
const wrongVoterText = /started voting on this issue in another browser/;

// The browser features that Node lacks.
let storage = new Map();
globalThis.localStorage = {
  getItem: (name) => storage.get(name) ?? null,
  setItem: (name, value) => storage.set(name, value),
  removeItem: (name) => storage.delete(name),
};
if (globalThis.navigator?.locks === undefined) {
  Object.defineProperty(globalThis, "navigator", {
    value: { locks: { request: (_, action) => action() } }, configurable: true,
  });
}

// fetch behaves as in a browser in which currentVoter is logged in.
let currentVoter = voters[0];
let loseAnswerFrom = null; // Part of an address whose next answer gets lost.
const anonymousRequests = [];
const realFetch = globalThis.fetch;
globalThis.fetch = async (address, options = {}) => {
  if (address === "/static/blind.wasm") {
    return new Response(readFileSync(process.env.BLIND_WASM), { headers: { "Content-Type": "application/wasm" } });
  }
  const headers = { ...options.headers };
  if (address.startsWith("/anon/")) {
    assert.equal(options.credentials, "omit", "an anonymous request could carry cookies");
    anonymousRequests.push(JSON.stringify([address, headers, options.body ?? ""]));
  } else {
    headers.Cookie = currentVoter.cookie;
  }
  const response = await realFetch(process.env.SITE + address, { ...options, headers });
  if (loseAnswerFrom !== null && address.includes(loseAnswerFrom)) {
    loseAnswerFrom = null;
    throw new Error("test: answer lost");
  }
  return response;
};

const voting = await import("../static/voting/voter.js");
const [first, second] = voters;
const vote = (voter, option) => {
  currentVoter = voter;
  return voting.castVote(issue, voter.email, voter.token, option);
};
// The option that the server says the voter's ballot names.
const optionOf = (voter) => voting.refreshBallot(issue, voter.email);

// A first vote, resumed after each answer is lost in turn.
assert.equal(await voting.findBallot(issue, first.email), null);
loseAnswerFrom = "/credential";
await assert.rejects(vote(first, 1), /answer lost/);
// The browser also believes that it voted before, while the server holds no ballot.
const [unfinishedName, unfinishedText] = [...storage][0];
storage.set(unfinishedName, JSON.stringify({ ...JSON.parse(unfinishedText), counter: 7 }));
loseAnswerFrom = "/ballot";
await assert.rejects(vote(first, 1), /answer lost/);
await vote(first, 1);
assert.equal(await optionOf(first), 1);

// The stored ballot keeps nothing that connects it to the credential request.
const stored = await voting.findBallot(issue, first.email);
assert.equal(stored.secret, undefined);
assert.equal(stored.blindedKey, undefined);
// Nor does it keep the option, also if an earlier version had stored it.
assert.equal(stored.option, undefined);
const [storedName, storedText] = [...storage][0];
storage.set(storedName, JSON.stringify({ ...JSON.parse(storedText), option: 1 }));
await optionOf(first);
assert.ok(!storage.get(storedName).includes("option"));
assert.ok(![...storage].flat().join().includes(first.email));

// Key files, with and without a passphrase, reveal neither voter nor option.
const plainFile = await voting.exportBallot(issue, first.email, "");
const protectedFile = await voting.exportBallot(issue, first.email, "correct horse");
assert.ok(!plainFile.includes(first.email) && !plainFile.includes("option"));
assert.ok(!protectedFile.includes(stored.privateKey) && !protectedFile.includes(stored.publicKey));

// Another person at the same computer has a ballot of their own.
await vote(second, 2);
await vote(second, 1);
assert.equal(await optionOf(second), 1);
assert.equal(await optionOf(first), 1);
await assert.rejects(voting.importBallot(issue, second.email, plainFile, ""), /different ballot/);

// In a new browser, a second first vote is refused and leaves nothing behind.
const originalStorage = storage;
storage = new Map();
await assert.rejects(vote(first, 2), wrongVoterText);
assert.equal(storage.size, 0);

// Restoring the file allows a change there, and afterwards in the old browser.
await assert.rejects(voting.importBallot(issue, first.email, protectedFile, ""), /protected/);
await assert.rejects(voting.importBallot(issue, first.email, protectedFile, "wrong"), /passphrase is wrong/);
await assert.rejects(voting.importBallot(issue, first.email, "{}", ""), /not a ballot access key file/);
// Damaged files are reported as such, whatever is missing.
for (const contents of [undefined, null, "text", { ...JSON.parse(plainFile).contents, credential: undefined }]) {
  const damagedFile = JSON.stringify({ ...JSON.parse(plainFile), contents });
  await assert.rejects(voting.importBallot(issue, first.email, damagedFile, ""), /file is damaged/);
}
assert.equal(JSON.parse(plainFile).format, "TechLab Vote ballot access key");
// A file saved before the format was renamed still restores.
const olderFile = JSON.stringify({ ...JSON.parse(plainFile), format: "TechLab Vote ballot key" });
storage = new Map();
await voting.importBallot(issue, first.email, olderFile, "");
storage = new Map();
await assert.rejects(voting.importBallot("2", first.email, plainFile, ""), Error);
await voting.importBallot(issue, first.email, protectedFile, "correct horse");
assert.equal(await optionOf(first), 1, "a restored key learns its current vote");
await vote(first, 2);
await vote(first, 1);
storage = originalStorage;
const staleCounter = (await voting.findBallot(issue, first.email)).counter;
assert.equal(await optionOf(first), 1, "a stale browser learns the vote changed elsewhere");
assert.ok((await voting.findBallot(issue, first.email)).counter > staleCounter, "the newer counter is taken over");
await vote(first, 2);
assert.equal(await optionOf(first), 2);

// A browser that believes in a newer version than the server holds, as after a loss
// of data there, can still vote.
const [aheadName, aheadText] = [...storage].find(([, text]) => JSON.parse(text).publicKey === stored.publicKey);
storage.set(aheadName, JSON.stringify({ ...JSON.parse(aheadText), counter: 50 }));
await vote(first, 2);
assert.equal(await optionOf(first), 2);

// The issue's signing key is fetched once, however often it is needed.
assert.equal(anonymousRequests.filter((request) => request.includes("/issues/1/key")).length, 1);

// Forgetting a ballot removes it.
storage = new Map(originalStorage);
await voting.forgetBallot(issue, first.email);
assert.equal(await voting.findBallot(issue, first.email), null);

// Nothing sent anonymously names a voter or their session.
for (const request of anonymousRequests) {
  for (const voter of voters) {
    assert.ok(!request.includes(voter.email) && !request.includes(voter.token) && !request.includes(voter.cookie));
  }
}
console.log("browser code passed");
process.exit(0); // The WebAssembly program never ends by itself.
