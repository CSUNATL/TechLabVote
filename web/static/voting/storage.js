// Storage of the voter's ballot in this browser. Local storage is used and never a
// cookie, because cookies are sent to the server (ANON-7).
//
// A stored ballot has these fields, with byte strings in base64:
//   signingKey              the issue's public key, which tells issues apart even
//                           if their numbers are reused
//   privateKey, publicKey   the ballot access key
//   blindedKey, secret      present until the credential has been received
//   credential              present afterwards
//   counter                 the counter of the last accepted vote, or 0
//
// The option voted for is deliberately not stored: it would stay readable on a
// shared computer after voting closes. The server is asked for it instead (ANON-9).

// storageName returns the name under which a ballot is stored. It depends on the
// voter, so that people sharing a computer do not use each other's ballots. It is a
// hash, so that the stored data does not name the voter outright.
async function storageName(issue, voter) {
  const identity = new TextEncoder().encode(`issue ${issue}, voter ${voter}`);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", identity));
  const label = Array.from(hash.slice(0, 16), (byte) => byte.toString(16).padStart(2, "0")).join("");
  return `techlab-vote-ballot-${label}`;
}

// loadBallot returns the stored ballot, or null if there is none.
export async function loadBallot(issue, voter) {
  const text = localStorage.getItem(await storageName(issue, voter));
  if (text === null) {
    return null;
  }
  // Earlier versions stored the option. It is dropped here and so disappears when
  // the ballot is next saved.
  const { option, ...ballot } = JSON.parse(text);
  return ballot;
}

// saveBallot stores the ballot and throws if the browser did not keep it.
export async function saveBallot(issue, voter, ballot) {
  const name = await storageName(issue, voter);
  const text = JSON.stringify(ballot);
  try {
    localStorage.setItem(name, text);
  } catch {
    // Reported below, together with browsers that fail silently.
  }
  if (localStorage.getItem(name) !== text) {
    throw new Error("Your browser refuses to store data for this site, so you cannot vote with it. Private browsing may be the cause.");
  }
}

// removeBallot deletes the stored ballot, if there is one.
export async function removeBallot(issue, voter) {
  localStorage.removeItem(await storageName(issue, voter));
}
