// Connects the voting form on an issue's page to voter.js.

import { castVote, exportBallot, findBallot, forgetBallot, importBallot, refreshBallot } from "./voter.js";

const panel = document.getElementById("voting");
const { issue, voter, token } = panel.dataset;
// hasCredential tells whether this voter has voted, from this browser or another.
// It becomes true with the first vote cast on this page.
let hasCredential = panel.dataset.hasCredential === "true";
const status = document.getElementById("voting-status");
const voteForm = document.getElementById("vote-form");
const saveForm = document.getElementById("save-form");
const restoreForm = document.getElementById("restore-form");
const forgetButton = document.getElementById("forget-ballot");
const keyStatus = document.getElementById("key-status");
const keySection = document.getElementById("key-section");
const buttons = panel.querySelectorAll("button");

// howToChange tells voters where a vote can be changed, since only the ballot access key
// can change it.
const howToChange = "You can change it until voting closes from this browser or if you restore the ballot access key file.";

// showBallot brings the page in line with the ballot stored in this browser.
//
// A voter who has voted but whose ballot access key is not here sees no options: a vote
// from this browser would need a second credential, which the server refuses. A
// browser holding an unfinished first vote still shows them, since repeating it
// completes it.
async function showBallot() {
  const ballot = await findBallot(issue, voter);
  const hasBallot = ballot !== null && ballot.credential !== undefined;
  const hasUnfinishedVote = ballot !== null && !hasBallot;
  hasCredential ||= hasBallot;
  const mustRestore = hasCredential && !hasBallot && !hasUnfinishedVote;
  voteForm.hidden = mustRestore;
  // A voter who has never voted has no key file, so the section would only puzzle.
  keySection.hidden = !hasBallot && !mustRestore;
  saveForm.hidden = !hasBallot;
  restoreForm.hidden = hasBallot;
  keyStatus.textContent = hasBallot ? "Your ballot access key is in this browser." : "There is no ballot access key in this browser.";
  markCurrentVote(hasBallot ? ballot.option : null);
  if (mustRestore) {
    return "A vote has already been recorded for you. Restore your ballot access key file to see or change your vote.";
  }
  if (!hasBallot) {
    return `Choose an option and submit your vote. ${howToChange}`;
  }
  if (ballot.option === null) {
    return "Your ballot access key is in this browser. Choose an option to cast or change your vote.";
  }
  const chosen = voteForm.querySelector(`input[value="${ballot.option}"]`);
  chosen.checked = true;
  return `This browser last voted for: ${optionText(chosen)}. ${howToChange}`;
}

// markCurrentVote highlights the option the ballot names, or none if option is
// null. The option is what the server answered to the last lookup, or what this
// browser last sent, whichever is newer.
function markCurrentVote(option) {
  for (const label of voteForm.querySelectorAll("label")) {
    label.classList.remove("current-vote");
    label.querySelector(".current-vote-note")?.remove();
  }
  if (option === null) {
    return;
  }
  const label = voteForm.querySelector(`input[value="${option}"]`).closest("label");
  label.classList.add("current-vote");
  const note = document.createElement("span");
  note.className = "current-vote-note";
  note.textContent = " (your current vote)";
  label.append(note);
}

// optionText returns an option's text as written, without the mark.
function optionText(input) {
  const label = input.closest("label").cloneNode(true);
  label.querySelector(".current-vote-note")?.remove();
  return label.textContent.trim();
}

// perform runs an action with the buttons disabled and reports how it went in
// the given place: the vote section's status, or the key file section's. The vote
// section always ends up describing the ballot now in this browser.
async function perform(place, progress, action) {
  buttons.forEach((button) => { button.disabled = true; });
  place.textContent = progress;
  try {
    const outcome = await action();
    const ballotDescription = await showBallot();
    if (place === status) {
      status.textContent = [outcome, ballotDescription].filter(Boolean).join(" ");
    } else {
      status.textContent = ballotDescription;
      place.textContent = outcome;
    }
  } catch (problem) {
    place.textContent = `Not done: ${problem.message}`;
  } finally {
    buttons.forEach((button) => { button.disabled = false; });
  }
}

// refreshQuietly updates the stored ballot from the server. If that fails, the
// page still works with what this browser remembers, so the failure is not shown.
async function refreshQuietly() {
  try {
    await refreshBallot(issue, voter);
  } catch {
    // The highlight may be out of date until the next vote or visit.
  }
}

// offerDownload saves text as a file on the voter's computer.
function offerDownload(text, name) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  link.download = name;
  link.click();
  // Released later, since the browser may still be reading it.
  setTimeout(() => URL.revokeObjectURL(link.href), 60000);
}

voteForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const option = Number(new FormData(voteForm).get("option"));
  perform(status, "Submitting your vote…", async () => {
    await castVote(issue, voter, token, option);
    return "Your vote was accepted. Save your ballot access key file below if you may want to change it from another browser.";
  });
});

saveForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const passphrase = saveForm.elements.passphrase;
  perform(keyStatus, "Preparing the file…", async () => {
    offerDownload(await exportBallot(issue, voter, passphrase.value), `ballot-access-key-issue-${issue}.json`);
    passphrase.value = "";
    return "Your ballot access key was saved as a file. Whoever has it can change your vote.";
  });
});

restoreForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const { file, passphrase } = restoreForm.elements;
  perform(keyStatus, "Reading the file…", async () => {
    await importBallot(issue, voter, await file.files[0].text(), passphrase.value);
    restoreForm.reset();
    try {
      await refreshBallot(issue, voter);
    } catch (problem) {
      return `Your ballot access key was restored, but your current vote could not be loaded: ${problem.message} Reload the page to try again.`;
    }
    return "Your ballot access key was restored.";
  });
});

forgetButton.addEventListener("click", () => {
  const question = "Remove your ballot access key from this browser? Your vote still counts, but you can change it only with your ballot access key file.";
  if (confirm(question)) {
    perform(keyStatus, "Removing…", async () => {
      await forgetBallot(issue, voter);
      voteForm.reset();
      return "Your ballot access key was removed from this browser.";
    });
  }
});

panel.hidden = false;
perform(status, "Loading…", async () => {
  await refreshQuietly();
  return "";
});
