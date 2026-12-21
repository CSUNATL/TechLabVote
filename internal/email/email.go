// Package email defines the one normal form of an email address.
//
// An email address is a person's identity in this application (AUTH-3). Every
// address must pass through Normalize, wherever it comes from, so that the same
// person is always recognised and two people are never confused.
package email

import (
	"errors"
	"fmt"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"unicode"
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

// ParseList returns the normalised addresses in text typed or pasted by a person,
// in order and without repeats. Addresses may be separated by spaces, line breaks,
// commas, or semicolons. If any entry is not an address, the error names all such
// entries and no addresses are returned, so that a list is never used in part.
func ParseList(text string) ([]string, error) {
	var addresses, invalidEntries []string
	for _, entry := range strings.FieldsFunc(text, isListSeparator) {
		address, err := Normalize(entry)
		if err != nil {
			invalidEntries = append(invalidEntries, strconv.Quote(entry))
		} else if !slices.Contains(addresses, address) {
			addresses = append(addresses, address)
		}
	}
	if len(invalidEntries) > 0 {
		return nil, fmt.Errorf("not email addresses: %s", strings.Join(invalidEntries, ", "))
	}
	return addresses, nil
}

// isListSeparator reports whether a character separates entries in a list.
func isListSeparator(character rune) bool {
	return unicode.IsSpace(character) || character == ',' || character == ';'
}
