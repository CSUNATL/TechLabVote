package store

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
)

const (
	// encryptionKeyLength selects AES-256, in bytes.
	encryptionKeyLength = 32
	// formatVersion is the first byte of every file. It allows the file format to
	// change later without guessing how an existing file was written.
	formatVersion byte = 1
)

// errUndecryptable deliberately covers every cause, because authenticated
// encryption cannot tell them apart.
var errUndecryptable = errors.New("cannot be decrypted: wrong DATA_ENCRYPTION_KEY, or the file was damaged, altered, or moved")

// fileCipher encrypts whole files with AES-256-GCM. An encrypted file is the
// format version, a random nonce, and the ciphertext with its tag.
type fileCipher struct {
	aead cipher.AEAD
}

// newFileCipher returns a cipher using the given 32-byte key.
func newFileCipher(key []byte) (fileCipher, error) {
	if len(key) != encryptionKeyLength {
		return fileCipher{}, fmt.Errorf("encryption key is %d bytes, expected %d", len(key), encryptionKeyLength)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return fileCipher{}, err
	}
	// This variant generates a fresh nonce for each message and stores it in
	// front of the ciphertext, so a nonce cannot be reused by mistake.
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return fileCipher{}, err
	}
	return fileCipher{aead: aead}, nil
}

// encrypt returns the complete contents of the file to be stored under name.
func (fileCipher fileCipher) encrypt(name string, plaintext []byte) []byte {
	return fileCipher.aead.Seal([]byte{formatVersion}, nil, plaintext, associatedData(name))
}

// decrypt reverses encrypt. It fails if the contents were altered or were
// written under a different name.
func (fileCipher fileCipher) decrypt(name string, contents []byte) ([]byte, error) {
	if len(contents) == 0 {
		return nil, errors.New("file is empty")
	}
	if contents[0] != formatVersion {
		return nil, fmt.Errorf("unsupported file format version %d", contents[0])
	}
	plaintext, err := fileCipher.aead.Open(nil, nil, contents[1:], associatedData(name))
	if err != nil {
		return nil, errUndecryptable
	}
	return plaintext, nil
}

// associatedData binds a file to its format version and logical name, so one
// encrypted file cannot be passed off as another.
func associatedData(name string) []byte {
	return append([]byte{formatVersion}, name...)
}
