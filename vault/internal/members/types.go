// Package members owns the member registry: the human-identity records the
// invite flow (internal/invites) and the group RBAC store (internal/groups)
// both hang off. Design-decisions §6.6 defines the member entity; the SQLite
// schema there is preserved for the DB-reintroduction phase, but this build
// (like groups/tokens) uses a YAML file loaded once at startup behind a
// sync.RWMutex and persisted with a 100ms debounce via atomic rename.
package members

// Member is one human identity. ID is an immutable UUIDv4 assigned at
// registration; Email is the mutable-but-unique person key (same rule the
// groups/tokens stores use for their user key); Status tracks the invite
// lifecycle.
type Member struct {
	ID          string `yaml:"id" json:"id"`                     // immutable UUIDv4
	Email       string `yaml:"email" json:"email"`               // unique, mutable
	DisplayName string `yaml:"display_name" json:"display_name"` // free text
	Status      string `yaml:"status" json:"status"`             // active|invited|disabled
	CreatedAt   string `yaml:"created_at" json:"created_at"`     // RFC3339 UTC
}

// Member status enum. A freshly registered member is "invited" until the
// invite is accepted (Activate); "disabled" is a soft delete that keeps the
// row (and its email reservation) but bars access.
const (
	StatusActive   = "active"
	StatusInvited  = "invited"
	StatusDisabled = "disabled"
)

// validStatus reports whether s is one of the three known member statuses.
func validStatus(s string) bool {
	switch s {
	case StatusActive, StatusInvited, StatusDisabled:
		return true
	default:
		return false
	}
}

// allowedStatusTransition encodes the Update status rules: any state may be
// soft-deleted (→disabled); a disabled member may be restored (→active); a
// no-op (from==to) is allowed. invited→active is deliberately NOT allowed
// here — that transition is owned by Activate (the invite-accept hook), so a
// PATCH cannot silently activate a member who never accepted.
func allowedStatusTransition(from, to string) bool {
	switch {
	case from == to:
		return true
	case to == StatusDisabled:
		return true
	case from == StatusDisabled && to == StatusActive:
		return true
	default:
		return false
	}
}
