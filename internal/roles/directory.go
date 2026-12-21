// Package roles keeps the site user list and decides what each person may do.
//
// The root administrator named in the configuration is recognised by comparing
// addresses every time, not by anything stored. No change to the data can
// therefore remove their rights (ROLE-4, AUTH-7).
package roles

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"

	"vote.techlab.csun.edu/votingapp/internal/audit"
	"vote.techlab.csun.edu/votingapp/internal/email"
	"vote.techlab.csun.edu/votingapp/internal/store"
)

// usersName is where the site user list is kept in the store.
const usersName = "site/users.json"

// Reasons for refusing a change. Their texts are suitable for showing to the
// administrator who asked.
var (
	ErrNotAdministrator     = errors.New("only an administrator may do this")
	ErrRootAdministrator    = errors.New("the root administrator cannot be demoted or removed")
	ErrNotSiteUser          = errors.New("not on the site user list")
	ErrAlreadyAdministrator = errors.New("already an administrator")
	ErrNotAnAdministrator   = errors.New("not an administrator")
	ErrActiveVoter          = errors.New("is a voter on an issue that is not archived")
	ErrActiveManager        = errors.New("is a manager of an issue that is not archived; demote them there first")
)

// User is one entry of the site user list.
type User struct {
	Email         string `json:"email"`
	Administrator bool   `json:"administrator"`
}

// userList is the stored form of the site user list.
type userList struct {
	Users []User `json:"users"`
}

// ActiveMembershipCheck returns the roles a person has on issues that are not
// archived. It is called while the directory is locked, so it must not call back
// into the directory.
type ActiveMembershipCheck func(emailAddress string) Membership

// Directory is the site user list. Its methods may be called concurrently.
//
// Every address passed to it must be in the form returned by email.Normalize.
// Each change checks that the actor is an administrator at that moment, so a
// demotion takes effect even for people who are logged in.
type Directory struct {
	store            *store.Store
	auditLog         *audit.Log
	rootAdmin        string
	rootRole         RootRole
	activeMembership ActiveMembershipCheck

	mutex sync.RWMutex
	// administrators has a key for every stored user; the value tells whether the
	// user is an administrator. It changes only after the store has.
	administrators map[string]bool
}

// OpenDirectory loads the site user list, which is empty on first use. The root
// administrator gets the rights of rootRole.
func OpenDirectory(dataStore *store.Store, auditLog *audit.Log, rootAdminEmail string, rootRole RootRole, activeMembership ActiveMembershipCheck) (*Directory, error) {
	var stored userList
	if err := dataStore.ReadJSON(usersName, &stored); err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("load site users: %w", err)
	}

	administrators := make(map[string]bool, len(stored.Users))
	for _, user := range stored.Users {
		administrators[user.Email] = user.Administrator
	}
	return &Directory{
		store:            dataStore,
		auditLog:         auditLog,
		rootAdmin:        rootAdminEmail,
		rootRole:         rootRole,
		activeMembership: activeMembership,
		administrators:   administrators,
	}, nil
}

// Identify returns what the list says about a person.
func (directory *Directory) Identify(emailAddress string) Person {
	directory.mutex.RLock()
	defer directory.mutex.RUnlock()
	return directory.identify(emailAddress)
}

// Identifier returns what the site user list says about a person.
type Identifier func(emailAddress string) Person

// WhileUnchanged runs action while nobody can alter the list, so that a decision
// based on identify still holds when action finishes. The action must use identify
// and must not call the directory's own methods, which could wait forever.
//
// Code with a lock of its own must take it inside action, never around this call.
// RemoveUser takes the locks in that order too, through its ActiveMembershipCheck.
func (directory *Directory) WhileUnchanged(action func(identify Identifier) error) error {
	directory.mutex.RLock()
	defer directory.mutex.RUnlock()
	return action(directory.identify)
}

// identify is Identify for callers that already hold the mutex.
func (directory *Directory) identify(emailAddress string) Person {
	if emailAddress == directory.rootAdmin {
		return Person{
			Email: emailAddress, SiteUser: true, Administrator: directory.rootRole == RootRoleAdmin, RootRole: directory.rootRole,
		}
	}
	administrator, listed := directory.administrators[emailAddress]
	return Person{Email: emailAddress, SiteUser: listed, Administrator: administrator}
}

// Users returns the whole list in alphabetical order. The root administrator is
// always included, even before their first login.
func (directory *Directory) Users() []User {
	directory.mutex.RLock()
	defer directory.mutex.RUnlock()

	administrators := maps.Clone(directory.administrators)
	administrators[directory.rootAdmin] = true
	return sortedUsers(administrators)
}

// RecordLogin stores the root administrator's record at their first login
// (AUTH-5). For anyone else, and on later logins, it does nothing. It is not
// audited, because no administrator acted.
func (directory *Directory) RecordLogin(emailAddress string) error {
	directory.mutex.Lock()
	defer directory.mutex.Unlock()
	if emailAddress != directory.rootAdmin || directory.administrators[emailAddress] {
		return nil
	}
	changed := maps.Clone(directory.administrators)
	changed[emailAddress] = true
	return directory.save(changed)
}

// AddUsers puts people on the list and returns those who were not on it already.
func (directory *Directory) AddUsers(actor string, emailAddresses []string) (added []string, err error) {
	if err := requireNormalized(emailAddresses); err != nil {
		return nil, err
	}
	directory.mutex.Lock()
	defer directory.mutex.Unlock()
	if !directory.identify(actor).MayAdministerSite() {
		return nil, ErrNotAdministrator
	}

	changed := maps.Clone(directory.administrators)
	for _, emailAddress := range emailAddresses {
		_, listed := changed[emailAddress]
		if !listed && emailAddress != directory.rootAdmin {
			changed[emailAddress] = false
			added = append(added, emailAddress)
		}
	}
	if len(added) == 0 {
		return nil, nil
	}

	event := audit.Event{Actor: actor, Action: audit.ActionAddUsers, Targets: added}
	if err := directory.recordAndSave(event, changed); err != nil {
		return nil, err
	}
	return added, nil
}

// RemoveUser takes a person off the list, along with any administrator right. It
// is refused while they are a voter on an issue that is not archived (USER-2), or a
// manager of one: they would stay on its list and silently regain their rights if
// they were ever added again (USER-3).
func (directory *Directory) RemoveUser(actor, emailAddress string) error {
	directory.mutex.Lock()
	defer directory.mutex.Unlock()
	if err := directory.checkChange(actor, emailAddress); err != nil {
		return err
	}
	if emailAddress == directory.rootAdmin {
		return ErrRootAdministrator
	}
	active := directory.activeMembership(emailAddress)
	if active.Voter {
		return fmt.Errorf("%s %w", emailAddress, ErrActiveVoter)
	}
	if active.Manager {
		return fmt.Errorf("%s %w", emailAddress, ErrActiveManager)
	}

	event := audit.Event{Actor: actor, Action: audit.ActionRemoveUsers, Targets: []string{emailAddress}}
	if directory.administrators[emailAddress] {
		event.Detail = "was an administrator"
	}
	changed := maps.Clone(directory.administrators)
	delete(changed, emailAddress)
	return directory.recordAndSave(event, changed)
}

// PromoteAdministrator makes a site user an administrator.
func (directory *Directory) PromoteAdministrator(actor, emailAddress string) error {
	directory.mutex.Lock()
	defer directory.mutex.Unlock()
	if err := directory.checkChange(actor, emailAddress); err != nil {
		return err
	}
	if emailAddress == directory.rootAdmin || directory.identify(emailAddress).Administrator {
		return fmt.Errorf("%s: %w", emailAddress, ErrAlreadyAdministrator)
	}
	return directory.setAdministrator(actor, emailAddress, true, audit.ActionPromoteAdmin)
}

// DemoteAdministrator withdraws the administrator right. Administrators may demote
// themselves (ROLE-3), but nobody may demote the root administrator.
func (directory *Directory) DemoteAdministrator(actor, emailAddress string) error {
	directory.mutex.Lock()
	defer directory.mutex.Unlock()
	if err := directory.checkChange(actor, emailAddress); err != nil {
		return err
	}
	if emailAddress == directory.rootAdmin {
		return ErrRootAdministrator
	}
	if !directory.administrators[emailAddress] {
		return fmt.Errorf("%s: %w", emailAddress, ErrNotAnAdministrator)
	}
	return directory.setAdministrator(actor, emailAddress, false, audit.ActionDemoteAdmin)
}

// checkChange makes the checks common to every change to an existing user. The
// caller must hold the mutex.
func (directory *Directory) checkChange(actor, emailAddress string) error {
	if !directory.identify(actor).MayAdministerSite() {
		return ErrNotAdministrator
	}
	if !directory.identify(emailAddress).SiteUser {
		return fmt.Errorf("%s: %w", emailAddress, ErrNotSiteUser)
	}
	return nil
}

// setAdministrator records and stores one user's administrator right. The caller
// must hold the mutex and have checked that the change is allowed.
func (directory *Directory) setAdministrator(actor, emailAddress string, administrator bool, action audit.Action) error {
	changed := maps.Clone(directory.administrators)
	changed[emailAddress] = administrator
	return directory.recordAndSave(audit.Event{Actor: actor, Action: action, Targets: []string{emailAddress}}, changed)
}

// recordAndSave writes the audit entry and then makes the change. If the entry
// cannot be written, nothing changes. The caller must hold the mutex.
func (directory *Directory) recordAndSave(event audit.Event, changed map[string]bool) error {
	if err := directory.auditLog.Append(event); err != nil {
		return err
	}
	return directory.save(changed)
}

// save stores a new version of the list and then uses it. The caller must hold
// the mutex and must not change the map afterwards.
func (directory *Directory) save(changed map[string]bool) error {
	if err := directory.store.WriteJSON(usersName, userList{Users: sortedUsers(changed)}); err != nil {
		return fmt.Errorf("save site users: %w", err)
	}
	directory.administrators = changed
	return nil
}

// sortedUsers converts the map to a list in alphabetical order.
func sortedUsers(administrators map[string]bool) []User {
	users := make([]User, 0, len(administrators))
	for _, emailAddress := range slices.Sorted(maps.Keys(administrators)) {
		users = append(users, User{Email: emailAddress, Administrator: administrators[emailAddress]})
	}
	return users
}

// requireNormalized refuses addresses that did not pass through email.Normalize.
// Stored as they are, they would never match the person's login.
func requireNormalized(emailAddresses []string) error {
	for _, emailAddress := range emailAddresses {
		normalized, err := email.Normalize(emailAddress)
		if err != nil || normalized != emailAddress {
			return fmt.Errorf("%q is not a normalised email address", emailAddress)
		}
	}
	return nil
}
