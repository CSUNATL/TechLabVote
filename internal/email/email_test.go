package email

import "testing"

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
