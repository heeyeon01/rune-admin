// Package invites owns the one-time invite wrap store: it seals a freshly
// minted access token behind an opaque single-use handle, hands the caller a
// secret-free clear bundle to deliver, and releases the token exactly once
// on Unwrap. Field names track design-decisions §8.3 Wrap, with the §8.3
// "User" split into MemberID + Email so the store links back to the member
// registry (internal/members) without re-deriving identity from an address.
//
// Storage mirrors internal/groups / internal/tokens: a YAML file loaded once
// at startup behind a sync.RWMutex, persisted with a 100ms debounce via
// atomic rename — plus a synchronous persist-before-return on Unwrap.
package invites

// Invite is one wrapped token. Handle is the opaque single-use reference that
// travels to the invitee; TokenValue is the sealed plaintext, cleared to ""
// the instant it is consumed. LeaseID is the durable reference used to report
// a post-consumption compromise.
type Invite struct {
	Handle       string `yaml:"handle"`        // opaque single-use: hex(16 random bytes)
	MemberID     string `yaml:"member_id"`     // links to members.Member.ID
	Email        string `yaml:"email"`         // member email at issue time
	TokenValue   string `yaml:"token_value"`   // sealed plaintext; "" once consumed
	Role         string `yaml:"role"`          // token role bound to the invite
	LeaseID      string `yaml:"lease_id"`       // durable ref for ReportCompromise
	CreationPath string `yaml:"creation_path"` // wrap-path binding (§8.3)
	CreatedAt    string `yaml:"created_at"`    // RFC3339 UTC
	ExpiresAt    string `yaml:"expires_at"`    // RFC3339 UTC
	Status       string `yaml:"status"`        // pending|consumed|compromised|expired
}

// ClearBundle is what leaves the vault — zero secrets. It is safe to put in
// an email body or an HTTP response verbatim; the TokenValue is never here.
type ClearBundle struct {
	Handle       string `json:"handle"`
	LeaseID      string `json:"lease_id"`
	CreationPath string `json:"creation_path"`
	Email        string `json:"email"`
	Role         string `json:"role"`
	ExpiresAt    string `json:"expires_at"`
}

// Invite status enum.
const (
	StatusPending     = "pending"
	StatusConsumed    = "consumed"
	StatusCompromised = "compromised"
	StatusExpired     = "expired"
)

func validInviteStatus(s string) bool {
	switch s {
	case StatusPending, StatusConsumed, StatusCompromised, StatusExpired:
		return true
	default:
		return false
	}
}

// clearBundle projects the secret-free view of an invite.
func (inv *Invite) clearBundle() *ClearBundle {
	return &ClearBundle{
		Handle:       inv.Handle,
		LeaseID:      inv.LeaseID,
		CreationPath: inv.CreationPath,
		Email:        inv.Email,
		Role:         inv.Role,
		ExpiresAt:    inv.ExpiresAt,
	}
}
