// Connects the voting form on an issue's page to voter.js.

import { castVote, exportBallot, findBallot, forgetBallot, importBallot } from "./voter.js";

const panel = document.getElementById("voting");
const { issue, voter, token } = panel.dataset;
const status = document.getElementById("voting-status");
const voteForm = document.getElementById("vote-form");
const saveForm = document.getElementById("save-form");
const restoreForm = document.getElementById("restore-form");
const forgetButton = document.getElementById("forget-ballot");
const buttons = panel.querySelectorAll("button");

// howToChange tells voters where a vote can be changed, since only the ballot key
// can change it.
const howToChange = "You can change it until voting closes from this browser or if you restore the ballot key file.";

// showBallot brings the page in line with the ballot stored in this browser.
async function showBallot() {
  const ballot = await findBallot(issue, voter);
  const hasBallot = ballot !== null && ballot.credential !== undefined;
  saveForm.hidden = !hasBallot;
  forgetButton.hidden = !hasBallot;
  restoreForm.hidden = hasBallot;
  if (!hasBallot) {
    return `Choose an option and submit your vote. ${howToChange}`;
  }
  if (ballot.option === null) {
    return "Your ballot key is in this browser. Choose an option to cast or change your vote.";
  }
  const chosen = voteForm.querySelector(`input[value="${ballot.option}"]`);
  chosen.checked = true;
  const text = chosen.closest("label").textContent.trim();
  return `This browser last voted for: ${text}. ${howToChange}`;
}

// perform runs an action with the buttons disabled and reports how it went.
async function perform(progress, action) {
  buttons.forEach((button) => { button.disabled = true; });
  status.textContent = progress;
  try {
    const outcome = await action();
    status.textContent = [outcome, await showBallot()].filter(Boolean).join(" ");
  } catch (problem) {
    status.textContent = `Not done: ${problem.message}`;
  } finally {
    buttons.forEach((button) => { button.disabled = false; });
  }
}

// Bounds of the random delay before a ballot is sent, in seconds. Longer delays
// hide a ballot among more others, but more voters may leave before it is sent.
const shortestDelay = 10;
const longestDelay = 60;

// randomDelay returns a delay in seconds, chosen with the browser's cryptographic
// random numbers so that the server cannot predict it.
function randomDelay() {
  const [random] = crypto.getRandomValues(new Uint32Array(1));
  return shortestDelay + (random % (longestDelay - shortestDelay + 1));
}

// waitRandomly waits a random time, counting down on the page. Until it ends the
// browser asks before the page is left, since the vote would not be sent.
async function waitRandomly() {
  const keepPageOpen = (event) => event.preventDefault();
  window.addEventListener("beforeunload", keepPageOpen);
  try {
    for (let remaining = randomDelay(); remaining > 0; remaining--) {
      const unit = remaining === 1 ? "second" : "seconds";
      status.textContent = `Your vote will be sent in ${remaining} ${unit}. Keep this page open. ` +
        "The wait makes it harder to tell from network traffic which ballot is yours.";
      await new Promise((resume) => setTimeout(resume, 1000));
    }
  } finally {
    window.removeEventListener("beforeunload", keepPageOpen);
  }
  status.textContent = "Submitting your vote…";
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
  perform("Preparing your ballot…", async () => {
    await castVote(issue, voter, token, option, waitRandomly);
    return "Your vote was accepted. Save your ballot key below if you may want to change it from another browser.";
  });
});

saveForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const passphrase = saveForm.elements.passphrase;
  perform("Preparing the file…", async () => {
    offerDownload(await exportBallot(issue, voter, passphrase.value), `ballot-key-issue-${issue}.json`);
    passphrase.value = "";
    return "Your ballot key was saved as a file. Whoever has it can change your vote.";
  });
});

restoreForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const { file, passphrase } = restoreForm.elements;
  perform("Reading the file…", async () => {
    await importBallot(issue, voter, await file.files[0].text(), passphrase.value);
    restoreForm.reset();
    return "Your ballot key was restored.";
  });
});

forgetButton.addEventListener("click", () => {
  const question = "Remove your ballot from this browser? Your vote still counts, but you can change it only with your ballot key file.";
  if (confirm(question)) {
    perform("Removing…", async () => {
      await forgetBallot(issue, voter);
      voteForm.reset();
      return "Your ballot was removed from this browser.";
    });
  }
});

panel.hidden = false;
perform("Loading…", async () => "");
