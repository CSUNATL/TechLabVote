// Package email defines the one normal form of an email address.
//
// An email address is a person's identity in this application (AUTH-3). Every
// address must pass through Normalize, wherever it comes from, so that the same
// person is always recognised and two people are never confused.
package email

import (
	"errors"
	"net/mail"
	"strings"
)

// Normalize returns the lower-case form of a plain address such as
// "user@example.edu". Its errors do not repeat the address.
//
// Characters outside ASCII are refused because some of them become ordinary
// letters when lower-cased, which would let one address pass for another.
func Normalize(address string) (string, error) {
	for _, character := range []byte(address) {
		if character <= ' ' || character > '~' {
			return "", errors.New("must be a plain email address without spaces or non-ASCII characters")
		}
	}
	parsed, err := mail.ParseAddress(address)
	// ParseAddress also accepts "<user@host>"; only the bare form is wanted.
	if err != nil || parsed.Address != address {
		return "", errors.New("must be a plain email address")
	}
	return strings.ToLower(address), nil
}
