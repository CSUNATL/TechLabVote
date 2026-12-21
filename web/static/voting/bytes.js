// Conversion between byte arrays and base64 text, in which the server and the key
// file carry them.

export function toBase64(bytes) {
  let characters = "";
  for (const byte of bytes) {
    characters += String.fromCharCode(byte);
  }
  return btoa(characters);
}

export function fromBase64(text) {
  return Uint8Array.from(atob(text), (character) => character.charCodeAt(0));
}
