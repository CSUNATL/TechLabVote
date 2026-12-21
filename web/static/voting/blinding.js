// Access to the blind-signature library, which is the server's own Go code compiled
// to WebAssembly (see cmd/blindwasm). The page must load wasm_exec.js first; it
// defines the class Go.

let library = null;

// loadLibrary starts the WebAssembly program once and returns its functions.
async function loadLibrary() {
  if (library === null) {
    const go = new Go();
    const module = await WebAssembly.instantiateStreaming(fetch("/static/blind.wasm"), go.importObject);
    // The program defines its functions and then waits; it never finishes.
    go.run(module.instance);
    library = globalThis.blindSignatures;
  }
  return library;
}

// checked turns the library's way of reporting failure into an exception.
function checked(result) {
  if (result.error !== undefined) {
    throw new Error(`Blind signature failed: ${result.error}`);
  }
  return result;
}

// blind hides a message from the server. The secret in the result is needed to
// unblind the server's signature, and must never be sent anywhere.
export async function blind(issueKey, message) {
  return checked((await loadLibrary()).blind(issueKey, message));
}

// unblind returns the server's signature over the message, after verifying it.
export async function unblind(issueKey, message, secret, blindSignature) {
  return checked((await loadLibrary()).unblind(issueKey, message, secret, blindSignature)).signature;
}
