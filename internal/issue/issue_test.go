package issue

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"vote.techlab.csun.edu/votingapp/internal/audit"
	"vote.techlab.csun.edu/votingapp/internal/roles"
	"vote.techlab.csun.edu/votingapp/internal/store"
)

const (
	root  = "root@example.edu"
	alice = "alice@example.edu"
	bob   = "bob@example.edu"
	carol = "carol@example.edu"
	// stranger is never put on the site user list.
	stranger = "stranger@example.edu"
)

var yesNo = []string{"Yes", "No"}

// testSite is a registry with the parts it depends on.
type testSite struct {
	*Registry
	path      string
	store     *store.Store
	log       *audit.Log
	directory *roles.Directory
	voting    *fakeVotingData
}

// fakeVotingData records for which issues voting data exists.
type fakeVotingData struct {
	prepared map[string]bool
	// failure, if set, is returned by both methods.
	failure error
}

func (fake *fakeVotingData) Prepare(issueID string) error {
	if fake.failure == nil {
		fake.prepared[issueID] = true
	}
	return fake.failure
}

func (fake *fakeVotingData) IsLost(issueID string) (bool, error) {
	return !fake.prepared[issueID], fake.failure
}

// Count reports one more vote for each option than for the one before.
func (fake *fakeVotingData) Count(_ string, optionCount int) ([]int, error) {
	counts := make([]int, optionCount)
	for position := range counts {
		counts[position] = position
	}
	return counts, fake.failure
}

func (fake *fakeVotingData) Discard(issueID string) error {
	if fake.failure == nil {
		delete(fake.prepared, issueID)
	}
	return fake.failure
}

// newTestSite returns a site without issues whose users are root, alice, bob, and
// carol.
func newTestSite(t *testing.T) *testSite {
	t.Helper()
	site := &testSite{path: t.TempDir(), voting: &fakeVotingData{prepared: make(map[string]bool)}}
	if err := os.Chmod(site.path, 0o700); err != nil {
		t.Fatal(err)
	}
	site.open(t)
	t.Cleanup(func() { site.store.Close() })
	if _, err := site.directory.AddUsers(root, []string{alice, bob, carol}); err != nil {
		t.Fatal(err)
	}
	return site
}

// open loads the site from disk, as at startup.
func (site *testSite) open(t *testing.T) {
	t.Helper()
	var err error
	if site.store, err = store.Open(site.path, bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatal(err)
	}
	if site.log, err = audit.Open(site.store); err != nil {
		t.Fatal(err)
	}
	activeMembership := func(emailAddress string) roles.Membership { return site.ActiveMembership(emailAddress) }
	if site.directory, err = roles.OpenDirectory(site.store, site.log, root, roles.RootRoleAdmin, activeMembership); err != nil {
		t.Fatal(err)
	}
	if site.Registry, err = OpenRegistry(site.store, site.log, site.directory, site.voting); err != nil {
		t.Fatal(err)
	}
}

// must stops the test if a preparatory step failed.
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func expectError(t *testing.T, description string, actual, expected error) {
	t.Helper()
	if !errors.Is(actual, expected) {
		t.Errorf("%s: error = %v, expected %v", description, actual, expected)
	}
}

// issueIn creates an issue, managed by alice, and brings it to the given state.
func (site *testSite) issueIn(t *testing.T, state State) (id string) {
	t.Helper()
	issue, err := site.Create(root, "Shall we?", yesNo)
	must(t, err)
	must(t, site.PromoteManager(root, issue.ID, alice))
	steps := []func(actor, id string) error{site.Open, site.Close, site.Reveal, site.Archive}
	order := []State{StateDraft, StateOpen, StateClosed, StateRevealed, StateArchived}
	for _, step := range steps[:slices.Index(order, state)] {
		must(t, step(alice, issue.ID))
	}
	return issue.ID
}

func (site *testSite) mustFind(t *testing.T, id string) Issue {
	t.Helper()
	issue, found := site.Find(id)
	if !found {
		t.Fatalf("issue %s not found", id)
	}
	return issue
}

func TestIssuesSurviveRestart(t *testing.T) {
	site := newTestSite(t)
	site.issueIn(t, StateArchived)
	id := site.issueIn(t, StateOpen)
	_, err := site.AddVoters(alice, id, []string{carol, bob})
	must(t, err)
	must(t, site.SetResultsPublic(alice, id, true))

	before := site.All()
	site.store.Close()
	site.open(t)
	if after := site.All(); !reflect.DeepEqual(before, after) {
		t.Errorf("after restart: %+v, before: %+v", after, before)
	}
	expected := Issue{
		ID: "2", Text: "Shall we?", Options: yesNo, State: StateOpen, ResultsPublic: true,
		Managers: []string{alice}, Voters: []string{bob, carol},
		VotersAddedAfterOpening: 2,
	}
	if issue := site.mustFind(t, id); !reflect.DeepEqual(issue, expected) {
		t.Errorf("issue = %+v, expected %+v", issue, expected)
	}
}

// TestStateTransitions tries every transition from every state.
func TestStateTransitions(t *testing.T) {
	allowed := map[State]map[string]State{
		StateDraft:    {"open": StateOpen},
		StateOpen:     {"close": StateClosed},
		StateClosed:   {"reopen": StateOpen, "reveal": StateRevealed},
		StateRevealed: {"archive": StateArchived},
		StateArchived: {},
	}
	for from, permitted := range allowed {
		for _, name := range []string{"open", "close", "reopen", "reveal", "archive"} {
			site := newTestSite(t)
			id := site.issueIn(t, from)
			transitions := map[string]func(actor, id string) error{
				"open": site.Open, "close": site.Close, "reopen": site.Reopen, "reveal": site.Reveal,
				"archive": site.Archive,
			}
			err := transitions[name](alice, id)
			expected, isPermitted := permitted[name]
			if !isPermitted {
				expectError(t, string(from)+" "+name, err, ErrWrongState)
				expected = from
			} else if err != nil {
				t.Errorf("%s %s: %v", from, name, err)
			}
			if state := site.mustFind(t, id).State; state != expected {
				t.Errorf("%s %s led to %s, expected %s", from, name, state, expected)
			}
		}
	}
}

// TestChangesAllowedInEachState covers the state rules in ARCHITECTURE.md section 5.
func TestChangesAllowedInEachState(t *testing.T) {
	type permissions struct{ edit, addVoter, removeVoter, setPublic, managers bool }
	expected := map[State]permissions{
		StateDraft:    {true, true, true, true, true},
		StateOpen:     {false, true, false, true, true},
		StateClosed:   {false, false, false, true, true},
		StateRevealed: {false, false, false, true, true},
		StateArchived: {},
	}
	for state, permitted := range expected {
		site := newTestSite(t)
		issue, err := site.Create(root, "Shall we?", yesNo)
		must(t, err)
		id := issue.ID
		_, err = site.AddVoters(root, id, []string{bob})
		must(t, err)
		steps := []func(actor, id string) error{site.Open, site.Close, site.Reveal, site.Archive}
		for _, step := range steps[:slices.Index([]State{StateDraft, StateOpen, StateClosed, StateRevealed, StateArchived}, state)] {
			must(t, step(root, id))
		}

		_, addError := site.AddVoters(root, id, []string{carol})
		actual := permissions{
			edit:        site.Edit(root, id, "Changed?", yesNo) == nil,
			addVoter:    addError == nil,
			removeVoter: site.RemoveVoter(root, id, bob) == nil,
			setPublic:   site.SetResultsPublic(root, id, true) == nil,
			managers:    site.PromoteManager(root, id, bob) == nil && site.DemoteManager(root, id, bob) == nil,
		}
		if actual != permitted {
			t.Errorf("%s: permitted = %+v, expected %+v", state, actual, permitted)
		}
	}
}

func TestVotersAddedAfterOpeningAreCounted(t *testing.T) {
	site := newTestSite(t)
	id := site.issueIn(t, StateDraft)
	expectAdded := func(expected int, emailAddresses ...string) {
		t.Helper()
		_, err := site.AddVoters(alice, id, emailAddresses)
		must(t, err)
		if added := site.mustFind(t, id).VotersAddedAfterOpening; added != expected {
			t.Errorf("after adding %v: %d counted, expected %d", emailAddresses, added, expected)
		}
	}
	expectAdded(0, bob)
	must(t, site.Open(alice, id))
	expectAdded(1, bob, carol) // Bob was a voter already.
	expectAdded(1, carol)
	expectAdded(2, alice)
}

func TestVotersStayFrozenAfterReopen(t *testing.T) {
	site := newTestSite(t)
	id := site.issueIn(t, StateClosed)
	must(t, site.Reopen(alice, id))
	_, err := site.AddVoters(alice, id, []string{bob})
	expectError(t, "add after reopen", err, ErrVotersFrozen)
}

func TestOnlyOneIssueIsActive(t *testing.T) {
	for _, state := range []State{StateDraft, StateOpen, StateClosed, StateRevealed} {
		site := newTestSite(t)
		site.issueIn(t, state)
		_, err := site.Create(root, "Another?", yesNo)
		expectError(t, "create beside "+string(state), err, ErrIssueActive)
	}
	site := newTestSite(t)
	site.issueIn(t, StateArchived)
	if issue, err := site.Create(root, "Another?", yesNo); err != nil || issue.ID != "2" {
		t.Errorf("issue %q, error %v", issue.ID, err)
	}
}

func TestOpenRefusesIncompleteWording(t *testing.T) {
	site := newTestSite(t)
	id := site.issueIn(t, StateDraft)
	for description, wording := range map[string]struct {
		text    string
		options []string
	}{
		"no text":         {" ", yesNo},
		"no options":      {"Shall we?", nil},
		"one option":      {"Shall we?", []string{"Yes"}},
		"blank option":    {"Shall we?", []string{"Yes", " "}},
		"repeated option": {"Shall we?", []string{"Yes", "No", "yes "}},
	} {
		must(t, site.Edit(alice, id, wording.text, wording.options))
		if site.Open(alice, id) == nil {
			t.Fatalf("%s: issue was opened", description)
		}
	}
	must(t, site.Edit(alice, id, " Shall we? ", []string{" Yes ", "No"}))
	must(t, site.Open(alice, id))
	if issue := site.mustFind(t, id); issue.Text != "Shall we?" || !slices.Equal(issue.Options, yesNo) {
		t.Errorf("wording was not tidied: %q %q", issue.Text, issue.Options)
	}
}

// TestOnlyAdministratorsAndManagersMakeChanges tries every action as people who
// have no right to it, including a voter on the issue.
func TestOnlyAdministratorsAndManagersMakeChanges(t *testing.T) {
	site := newTestSite(t)
	id := site.issueIn(t, StateDraft)
	_, err := site.AddVoters(root, id, []string{bob})
	must(t, err)

	attempt := func(actor, id string) map[string]error {
		_, addError := site.AddVoters(actor, id, []string{carol})
		return map[string]error{
			"edit": site.Edit(actor, id, "x", yesNo), "open": site.Open(actor, id), "close": site.Close(actor, id),
			"reopen": site.Reopen(actor, id), "reveal": site.Reveal(actor, id), "archive": site.Archive(actor, id),
			"publish": site.SetResultsPublic(actor, id, true), "add voter": addError,
			"remove voter": site.RemoveVoter(actor, id, bob), "promote": site.PromoteManager(actor, id, actor),
			"demote": site.DemoteManager(actor, id, alice),
		}
	}
	for _, actor := range []string{bob, carol, stranger, ""} {
		for name, err := range attempt(actor, id) {
			expectError(t, name+" by "+actor, err, ErrNotPermitted)
		}
	}
	for name, err := range attempt(root, "99") {
		expectError(t, name+" on an absent issue", err, ErrNotPermitted)
	}

	// Managing one issue does not include creating another.
	_, err = site.Create(alice, "Another?", yesNo)
	expectError(t, "create by a manager", err, ErrNotPermitted)
}

func TestListsAcceptOnlySiteUsers(t *testing.T) {
	site := newTestSite(t)
	id := site.issueIn(t, StateDraft)
	_, err := site.AddVoters(alice, id, []string{bob, stranger})
	expectError(t, "add stranger as voter", err, roles.ErrNotSiteUser)
	expectError(t, "promote stranger", site.PromoteManager(alice, id, stranger), roles.ErrNotSiteUser)
	if voters := site.mustFind(t, id).Voters; len(voters) != 0 {
		t.Errorf("part of a refused list was added: %v", voters)
	}
}

func TestAddVotersReportsOnlyNewOnes(t *testing.T) {
	site := newTestSite(t)
	id := site.issueIn(t, StateOpen)
	_, err := site.AddVoters(alice, id, []string{bob})
	must(t, err)
	added, err := site.AddVoters(alice, id, []string{bob, carol, carol})
	if err != nil || !slices.Equal(added, []string{carol}) {
		t.Errorf("added %v, error %v", added, err)
	}
}

func TestManagerCannotBeRemovedFromSiteUntilDemoted(t *testing.T) {
	site := newTestSite(t)
	id := site.issueIn(t, StateDraft)
	expectError(t, "remove an active manager", site.directory.RemoveUser(root, alice), roles.ErrActiveManager)
	must(t, site.DemoteManager(root, id, alice))
	must(t, site.directory.RemoveUser(root, alice))
	_, err := site.directory.AddUsers(root, []string{alice})
	must(t, err)
	expectError(t, "former manager added again", site.Open(alice, id), ErrNotPermitted)
}

func TestManagerCanBeRemovedFromSiteAfterArchive(t *testing.T) {
	site := newTestSite(t)
	site.issueIn(t, StateArchived)
	must(t, site.directory.RemoveUser(root, alice))
}

// TestVotingDataOfDeletedIssueIsDiscarded covers an issue that is deleted after its
// voting data could not be.
func TestVotingDataOfDeletedIssueIsDiscarded(t *testing.T) {
	site := newTestSite(t)
	id := site.issueIn(t, StateDraft)
	must(t, site.Open(alice, id))
	must(t, site.Close(alice, id))
	must(t, site.Reveal(alice, id))
	site.voting.failure = errors.New("test failure")
	if site.Archive(alice, id) == nil {
		t.Error("the failed deletion was not reported")
	}
	must(t, site.Delete(root, id))
	site.voting.failure = nil
	site.store.Close()
	site.open(t)
	if site.voting.prepared[id] {
		t.Error("voting data of a deleted issue remains after a restart")
	}
}

func TestVoterCannotBeRemovedFromSiteUntilArchive(t *testing.T) {
	site := newTestSite(t)
	id := site.issueIn(t, StateDraft)
	_, err := site.AddVoters(alice, id, []string{bob})
	must(t, err)
	for _, step := range []func(actor, id string) error{site.Open, site.Close, site.Reveal, site.Archive} {
		expectError(t, "remove an active voter", site.directory.RemoveUser(root, bob), roles.ErrActiveVoter)
		must(t, step(alice, id))
	}
	must(t, site.directory.RemoveUser(root, bob))
}

func TestReturnedIssuesAreCopies(t *testing.T) {
	site := newTestSite(t)
	id := site.issueIn(t, StateDraft)
	site.mustFind(t, id).Managers[0] = stranger
	site.All()[0].Options[0] = "Altered"
	if issue := site.mustFind(t, id); issue.Managers[0] != alice || issue.Options[0] != "Yes" {
		t.Error("altering a returned issue altered the registry")
	}
}

func TestEveryChangeIsAudited(t *testing.T) {
	site := newTestSite(t)
	id := site.issueIn(t, StateDraft)
	_, err := site.AddVoters(alice, id, []string{bob, carol})
	must(t, err)
	must(t, site.RemoveVoter(alice, id, carol))
	must(t, site.Edit(alice, id, "Really?", yesNo))
	must(t, site.Open(alice, id))
	must(t, site.Close(alice, id))
	must(t, site.Reopen(alice, id))
	must(t, site.Close(alice, id))
	must(t, site.SetResultsPublic(alice, id, true))
	must(t, site.SetResultsPublic(alice, id, true)) // No change, so no entry.
	must(t, site.SetResultsPublic(alice, id, false))
	must(t, site.DemoteManager(alice, id, alice))
	must(t, site.Reveal(root, id))
	must(t, site.Archive(root, id))

	entries, err := site.log.ForIssue(id)
	must(t, err)
	var events []audit.Event
	for _, entry := range entries {
		events = append(events, entry.Event)
	}
	expected := []audit.Event{
		{Actor: root, Action: audit.ActionCreateIssue, Detail: "Shall we?\n1. Yes\n2. No"},
		{Actor: root, Action: audit.ActionPromoteIssueManager, Targets: []string{alice}},
		{Actor: alice, Action: audit.ActionAddVoters, Targets: []string{bob, carol}},
		{Actor: alice, Action: audit.ActionRemoveVoters, Targets: []string{carol}},
		{Actor: alice, Action: audit.ActionEditIssue, Detail: "Really?\n1. Yes\n2. No"},
		{Actor: alice, Action: audit.ActionOpenIssue},
		{Actor: alice, Action: audit.ActionCloseIssue},
		{Actor: alice, Action: audit.ActionReopenIssue},
		{Actor: alice, Action: audit.ActionCloseIssue},
		{Actor: alice, Action: audit.ActionMakeResultsPublic},
		{Actor: alice, Action: audit.ActionMakeResultsPrivate},
		{Actor: alice, Action: audit.ActionDemoteIssueManager, Targets: []string{alice}},
		{Actor: root, Action: audit.ActionRevealResults},
		{Actor: root, Action: audit.ActionArchiveIssue},
	}
	for position := range expected {
		expected[position].IssueID = id
	}
	if !reflect.DeepEqual(events, expected) {
		t.Errorf("events = %+v, expected %+v", events, expected)
	}
}

// TestNothingChangesUnlessAudited replaces the audit file with a directory, so
// that writing to it fails.
func TestNothingChangesUnlessAudited(t *testing.T) {
	site := newTestSite(t)
	id := site.issueIn(t, StateDraft)
	auditFile := filepath.Join(site.path, "audit/audit.jsonl.enc")
	must(t, os.Remove(auditFile))
	must(t, os.Mkdir(auditFile, 0o700))
	if site.Open(alice, id) == nil {
		t.Error("the issue was opened without an audit entry")
	}
	if state := site.mustFind(t, id).State; state != StateDraft {
		t.Errorf("state = %s", state)
	}
}

// TestSiteRemovalAndVoterAdditionExclude races the two changes that must not both
// succeed. It would also hang if they took their locks in different orders.
func TestSiteRemovalAndVoterAdditionExclude(t *testing.T) {
	site := newTestSite(t)
	id := site.issueIn(t, StateDraft)
	for range 20 {
		var addError, removeError error
		var workers sync.WaitGroup
		workers.Go(func() { _, addError = site.AddVoters(alice, id, []string{bob}) })
		workers.Go(func() { removeError = site.directory.RemoveUser(root, bob) })
		workers.Wait()

		if (addError == nil) == (removeError == nil) {
			t.Fatalf("add error %v, remove error %v; exactly one must succeed", addError, removeError)
		}
		if addError == nil {
			must(t, site.RemoveVoter(alice, id, bob))
		} else {
			_, err := site.directory.AddUsers(root, []string{bob})
			must(t, err)
		}
	}
}

func TestLoadRefusesTwoActiveIssues(t *testing.T) {
	site := newTestSite(t)
	for _, id := range []string{"1", "2"} {
		must(t, site.store.WriteJSON(storeName(id), Issue{ID: id, State: StateDraft}))
	}
	if _, err := OpenRegistry(site.store, site.log, site.directory, site.voting); err == nil {
		t.Error("two active issues were accepted")
	}
}

func TestVotingDataFollowsIssue(t *testing.T) {
	site := newTestSite(t)
	id := site.issueIn(t, StateDraft)
	site.voting.failure = errors.New("test failure")
	if site.Open(alice, id) == nil || site.mustFind(t, id).State != StateDraft {
		t.Error("the issue was opened although voting could not be prepared")
	}
	site.voting.failure = nil
	expectError(t, "open by a stranger", site.Open(bob, id), ErrNotPermitted)
	if site.voting.prepared[id] {
		t.Error("a person without rights caused voting data to be prepared")
	}
	must(t, site.Open(alice, id))
	must(t, site.Close(alice, id))
	if !site.voting.prepared[id] {
		t.Error("voting data does not outlast closing, so the issue could not be reopened")
	}
	must(t, site.Reveal(alice, id))

	// A deletion that fails is repeated at the next start.
	site.voting.failure = errors.New("test failure")
	if site.Archive(alice, id) == nil {
		t.Error("the failed deletion was not reported")
	}
	site.voting.failure = nil
	site.store.Close()
	site.open(t)
	if site.mustFind(t, id).State != StateArchived || site.voting.prepared[id] {
		t.Error("voting data of an archived issue remains after a restart")
	}
}

func TestWhileVotingAdmitsOnlyVotersWhileOpen(t *testing.T) {
	expected := map[State]error{
		StateDraft: ErrNotPermitted, StateOpen: nil, StateClosed: ErrWrongState,
		StateRevealed: ErrWrongState, StateArchived: ErrWrongState,
	}
	order := []State{StateDraft, StateOpen, StateClosed, StateRevealed, StateArchived}
	site := newTestSite(t)
	id := site.issueIn(t, StateDraft)
	_, err := site.AddVoters(alice, id, []string{bob})
	must(t, err)
	steps := []func(actor, id string) error{site.Open, site.Close, site.Reveal, site.Archive}
	for position, state := range order {
		ran := false
		expectError(t, string(state), site.WhileVoting(bob, id, func() error { ran = true; return nil }), expected[state])
		if ran != (state == StateOpen) {
			t.Errorf("%s: action ran: %t", state, ran)
		}
		for _, other := range []string{alice, root, carol, stranger} {
			expectError(t, other, site.WhileVoting(other, id, func() error { return nil }), ErrNotPermitted)
		}
		if position < len(steps) {
			must(t, steps[position](alice, id))
		}
	}
	expectError(t, "absent issue", site.WhileVoting(bob, "9", func() error { return nil }), ErrNotPermitted)
}

// TestCountsExistOnlyOnceRevealed checks that no tally exists while the vote could
// still change, as two tallies could show how someone voted in between.
func TestCountsExistOnlyOnceRevealed(t *testing.T) {
	site := newTestSite(t)
	id := site.issueIn(t, StateOpen)
	expectCounts := func(moment string, expected ...int) {
		t.Helper()
		if counts := site.mustFind(t, id).Counts; !slices.Equal(counts, expected) {
			t.Errorf("%s: counts = %v, expected %v", moment, counts, expected)
		}
	}
	expectCounts("open")
	must(t, site.Close(alice, id))
	expectCounts("closed")
	must(t, site.Reopen(alice, id))
	expectCounts("reopened")
	must(t, site.Close(alice, id))
	site.voting.failure = errors.New("test failure")
	if site.Reveal(alice, id) == nil || site.mustFind(t, id).State != StateClosed {
		t.Error("the results were revealed although the votes could not be counted")
	}
	site.voting.failure = nil
	must(t, site.Reveal(alice, id))
	expectCounts("revealed", 0, 1)
	must(t, site.Archive(alice, id))
	expectCounts("archived", 0, 1)
}

// TestIssueWithoutVotesBecomesVoid restarts the site after the voting data was lost,
// in each state. Only an opened issue without revealed results is affected.
func TestIssueWithoutVotesBecomesVoid(t *testing.T) {
	expected := map[State]State{
		StateDraft: StateDraft, StateOpen: StateVoid, StateClosed: StateVoid,
		StateRevealed: StateRevealed, StateArchived: StateArchived,
	}
	for before, after := range expected {
		site := newTestSite(t)
		id := site.issueIn(t, before)
		clear(site.voting.prepared)
		site.store.Close()
		site.open(t)
		if state := site.mustFind(t, id).State; state != after {
			t.Errorf("%s became %s, expected %s", before, state, after)
		}
	}
}

// TestDamagedVotingDataPreventsStart checks that nothing is decided about an issue
// if it is unclear whether its votes are lost.
func TestDamagedVotingDataPreventsStart(t *testing.T) {
	site := newTestSite(t)
	site.issueIn(t, StateOpen)
	site.voting.failure = errors.New("test failure")
	if _, err := OpenRegistry(site.store, site.log, site.directory, site.voting); err == nil {
		t.Error("the site started")
	}
}

func TestWhileOpenAdmitsOnlyOpenIssues(t *testing.T) {
	for _, state := range []State{StateDraft, StateOpen, StateClosed, StateRevealed, StateArchived} {
		site := newTestSite(t)
		id := site.issueIn(t, state)
		ran := false
		err := site.WhileOpen(id, func(Issue) error { ran = true; return nil })
		if ran != (state == StateOpen) || (err == nil) != ran {
			t.Errorf("%s: action ran: %t, error %v", state, ran, err)
		}
	}
}

func TestOnlyAdministratorsDeleteArchivedIssues(t *testing.T) {
	site := newTestSite(t)
	id := site.issueIn(t, StateRevealed)
	if err := site.Delete(root, id); !errors.Is(err, ErrWrongState) {
		t.Errorf("deleting an issue that is not archived: %v", err)
	}
	must(t, site.Archive(alice, id))
	if err := site.Delete(alice, id); !errors.Is(err, ErrNotPermitted) {
		t.Errorf("a manager deleted the issue: %v", err)
	}
	must(t, site.Delete(root, id))
	if _, found := site.Find(id); found || len(site.All()) != 0 {
		t.Error("the deleted issue is still visible")
	}
	if err := site.SetResultsPublic(root, id, true); !errors.Is(err, ErrNotPermitted) {
		t.Errorf("a deleted issue was changed: %v", err)
	}

	// The next issue gets a new number, also after a restart.
	created, err := site.Create(root, "Next?", []string{"Yes", "No"})
	must(t, err)
	if created.ID == id {
		t.Errorf("the number %s was reused", id)
	}
	site.store.Close()
	site.open(t)
	if issues := site.All(); len(issues) != 1 || issues[0].ID != created.ID {
		t.Errorf("after a restart: %v", issues)
	}
	// Nothing but the number and the state is kept.
	if stored := site.issues[0]; !reflect.DeepEqual(stored, Issue{ID: id, State: StateDeleted}) {
		t.Errorf("stored after deletion: %+v", stored)
	}
}

func TestReferenceMaterialIsFixedWhenVotingOpens(t *testing.T) {
	site := newTestSite(t)
	id := site.issueIn(t, StateDraft)
	must(t, site.SetReference(alice, id, " Background ", "# Background\n\nDetails."))
	if found := site.mustFind(t, id); found.Reference != "# Background\n\nDetails." || found.ReferenceTitle != "Background" {
		t.Errorf("reference material stored as %q, %q", found.ReferenceTitle, found.Reference)
	}
	if err := site.SetReference(alice, id, " ", "text"); err == nil {
		t.Error("reference material without a title was accepted")
	}
	if err := site.SetReference(alice, id, "Big", strings.Repeat("x", maximumReferenceBytes+1)); err == nil {
		t.Error("oversized reference material was accepted")
	}
	if err := site.SetReference(alice, id, "Bad", "\xff"); err == nil {
		t.Error("text that is not UTF-8 was accepted")
	}
	if err := site.SetReference(bob, id, "Mine", "voter's text"); !errors.Is(err, ErrNotPermitted) {
		t.Errorf("a voter set reference material: %v", err)
	}
	must(t, site.Open(alice, id))
	expectError(t, "after opening", site.SetReference(alice, id, "", ""), ErrWrongState)
	entries, err := site.log.ForIssue(id)
	must(t, err)
	if !strings.Contains(entries[len(entries)-2].Detail, `reference material set: "Background", 22 bytes`) {
		t.Errorf("audit entry: %+v", entries[len(entries)-2])
	}
}
