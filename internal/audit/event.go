package audit

import (
	"errors"
	"fmt"
	"time"
)

// Action names something an administrator or manager did.
//
// The list is closed, and Append refuses anything else. In particular there must
// never be an action for issuing a credential or for casting or changing a
// ballot (AUD-2): this log carries names and times, so such an entry would
// reveal who voted and when.
type Action string

// Site-wide actions.
const (
	ActionAddUsers     Action = "users.add"
	ActionRemoveUsers  Action = "users.remove"
	ActionPromoteAdmin Action = "admin.promote"
	ActionDemoteAdmin  Action = "admin.demote"
)

// Actions on one issue.
const (
	ActionCreateIssue         Action = "issue.create"
	ActionEditIssue           Action = "issue.edit"
	ActionOpenIssue           Action = "issue.open"
	ActionCloseIssue          Action = "issue.close"
	ActionReopenIssue         Action = "issue.reopen"
	ActionRevealResults       Action = "results.reveal"
	ActionArchiveIssue        Action = "issue.archive"
	ActionVoidIssue           Action = "issue.void"
	ActionDeleteIssue         Action = "issue.delete"
	ActionMakeResultsPublic   Action = "results.make-public"
	ActionMakeResultsPrivate  Action = "results.make-private"
	ActionAddVoters           Action = "voters.add"
	ActionRemoveVoters        Action = "voters.remove"
	ActionPromoteIssueManager Action = "manager.promote"
	ActionDemoteIssueManager  Action = "manager.demote"
)

// actionConcernsIssue lists every permitted action and whether it belongs to one
// issue. The distinction decides which entries an issue's managers may read.
var actionConcernsIssue = map[Action]bool{
	ActionAddUsers:     false,
	ActionRemoveUsers:  false,
	ActionPromoteAdmin: false,
	ActionDemoteAdmin:  false,

	ActionCreateIssue:         true,
	ActionEditIssue:           true,
	ActionOpenIssue:           true,
	ActionCloseIssue:          true,
	ActionReopenIssue:         true,
	ActionRevealResults:       true,
	ActionArchiveIssue:        true,
	ActionVoidIssue:           true,
	ActionDeleteIssue:         true,
	ActionMakeResultsPublic:   true,
	ActionMakeResultsPrivate:  true,
	ActionAddVoters:           true,
	ActionRemoveVoters:        true,
	ActionPromoteIssueManager: true,
	ActionDemoteIssueManager:  true,
}

// ActorService is the actor of the few events that nobody caused by a request.
const ActorService = "voting service"

// Event describes one action, as supplied by the code that performs it.
type Event struct {
	// Actor is the email of the person acting, or ActorService.
	Actor  string `json:"actor"`
	Action Action `json:"action"`
	// IssueID is set exactly when the action concerns an issue.
	IssueID string `json:"issueId,omitempty"`
	// Targets are the emails of the people acted upon, if any. A bulk change is
	// one event with many targets.
	Targets []string `json:"targets,omitempty"`
	// Detail is optional explanatory text, such as the new wording of an issue.
	Detail string `json:"detail,omitempty"`
}

// Entry is an Event as recorded in the log.
type Entry struct {
	// Time is in UTC, to the second.
	Time time.Time `json:"time"`
	Event
}

// validate refuses an event that is incomplete, is not a permitted action, or
// would be shown to the wrong readers because its issue is missing or unexpected.
func (event Event) validate() error {
	if event.Actor == "" {
		return errors.New("event has no actor")
	}
	concernsIssue, permitted := actionConcernsIssue[event.Action]
	if !permitted {
		return fmt.Errorf("action %q may not be recorded", event.Action)
	}
	if concernsIssue != (event.IssueID != "") {
		return fmt.Errorf("action %q: issue identifier required is %t, but it is %q",
			event.Action, concernsIssue, event.IssueID)
	}
	return nil
}
