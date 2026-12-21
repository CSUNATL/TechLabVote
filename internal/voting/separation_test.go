package voting

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const modulePath = "vote.techlab.csun.edu/votingapp/internal/"

// TestIdentityAndBallotsStaySeparate checks that the anonymous half of voting has
// no access, even indirectly, to code that knows who people are, and that the
// other half has none to ballots.
func TestIdentityAndBallotsStaySeparate(t *testing.T) {
	forbidden := map[string][]string{
		"ballot":     {"audit", "auth", "credential", "email", "issue", "roles", "voting", "web"},
		"credential": {"audit", "ballot", "voting", "web"},
	}
	for name, unwanted := range forbidden {
		output, err := exec.Command("go", "list", "-deps", modulePath+name).Output()
		if err != nil {
			t.Fatal(err)
		}
		dependencies := strings.Fields(string(output))
		for _, other := range unwanted {
			if slices.Contains(dependencies, modulePath+other) {
				t.Errorf("package %s depends on package %s", name, other)
			}
		}
	}
}
