// Requests to the server. There are two kinds, and they must never be mixed: the
// request for a credential says who is asking, and all others must not.

import { fromBase64 } from "./bytes.js";

// Refusal is an error whose message the server wrote for the voter. Its code, if
// there is one, tells the program what happened.
export class Refusal extends Error {
  constructor(answer) {
    super(answer.error);
    this.code = answer.code;
    this.counter = answer.counter;
  }
}

// fetchSigningKey returns an issue's public key as base64 text. It is fetched
// anonymously, so that the server cannot give this voter a special key.
export async function fetchSigningKey(issue) {
  return (await sendAnonymously(`/anon/issues/${issue}/key`, { method: "GET" })).publicKey;
}

// requestCredential identifies the voter and returns the server's blind signature.
export async function requestCredential(issue, token, blindedKey) {
  const response = await fetch(`/u/issues/${issue}/credential`, {
    method: "POST",
    credentials: "same-origin",
    redirect: "error",
    headers: { "Content-Type": "application/json", "X-Anti-Forgery-Token": token },
    body: JSON.stringify({ blindedKey }),
  });
  return fromBase64((await readAnswer(response)).blindSignature);
}

// sendBallot delivers a signed ballot anonymously.
export async function sendBallot(issue, submission) {
  await sendAnonymously(`/anon/issues/${issue}/ballot`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(submission),
  });
}

// lookUpBallot asks anonymously which option the ballot of a key names now. The
// key's holder proves possession by signing a fresh challenge from the server.
// The answer is {found, option, counter}.
export async function lookUpBallot(issue, ballotKey, signChallenge) {
  const { challenge } = await sendAnonymously(`/anon/issues/${issue}/challenge`, { method: "GET" });
  return sendAnonymously(`/anon/issues/${issue}/ballot/lookup`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ballotKey, challenge, signature: await signChallenge(challenge) }),
  });
}

// sendAnonymously makes a request without cookies or anything else that says who
// is calling.
async function sendAnonymously(address, options) {
  const response = await fetch(address, {
    ...options,
    credentials: "omit",
    referrerPolicy: "no-referrer",
    cache: "no-store",
    redirect: "error",
  });
  return readAnswer(response);
}

// readAnswer returns the server's answer, or throws a Refusal.
async function readAnswer(response) {
  if (response.headers.get("Content-Type") !== "application/json") {
    // A page instead of an answer: normally, the login has expired.
    throw new Error("Your session has ended or the server had a problem. Reload the page and try again.");
  }
  const answer = await response.json();
  if (!response.ok) {
    throw new Refusal(answer);
  }
  return answer;
}
