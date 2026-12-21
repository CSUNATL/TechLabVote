package email

import (
	"slices"
	"strings"
	"testing"
)

func TestNormalizeLowersCase(t *testing.T) {
	normalized, err := Normalize("Some.User+tag@Example.EDU")
	if err != nil || normalized != "some.user+tag@example.edu" {
		t.Errorf("Normalize = %q, error %v", normalized, err)
	}
}

func TestNormalizeRefusesOtherForms(t *testing.T) {
	for _, address := range []string{
		"", "user", "@example.edu", "user@", "<user@example.edu>", "User <user@example.edu>",
		" user@example.edu", "user@example.edu\n", "a@example.edu,b@example.edu",
		"\u212Aim@example.edu", // The Kelvin sign, which lower-cases to "k".
	} {
		if normalized, err := Normalize(address); err == nil {
			t.Errorf("%q was accepted as %q", address, normalized)
		}
	}
}

func TestParseListAcceptsCommonSeparators(t *testing.T) {
	addresses, err := ParseList(" A@example.edu,b@example.edu;\r\nc@example.edu\ta@EXAMPLE.edu\n")
	if err != nil {
		t.Fatal(err)
	}
	if expected := []string{"a@example.edu", "b@example.edu", "c@example.edu"}; !slices.Equal(addresses, expected) {
		t.Errorf("addresses = %q, expected %q", addresses, expected)
	}
	if addresses, err := ParseList(" \n"); err != nil || len(addresses) != 0 {
		t.Errorf("blank text gave %q, error %v", addresses, err)
	}
}

func TestParseListNamesEveryInvalidEntry(t *testing.T) {
	addresses, err := ParseList("a@example.edu, bad, b@example.edu, worse@")
	if err == nil || addresses != nil {
		t.Fatalf("addresses = %q, error %v", addresses, err)
	}
	if !strings.Contains(err.Error(), `"bad", "worse@"`) {
		t.Errorf("error does not name both entries: %v", err)
	}
}
