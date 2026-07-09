package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/CryptoLabInc/rune-admin/vault/internal/invites"
	"github.com/CryptoLabInc/rune-admin/vault/internal/members"
)

// inviteCreationPath binds every admin-socket-issued invite to a known wrap
// path (§8.3). A future Lookup/Unwrap surface presents the same path.
const inviteCreationPath = "admin.member.invite"

// memberSubsystem bundles the member registry, invite store, mailer, and the
// invite defaults. It is threaded into buildAdminMux explicitly rather than
// stored on Vault (see NewMemberAdminFactory / grpc.go note).
type memberSubsystem struct {
	members *members.Store
	invites *invites.Store
	mailer  Mailer
	conn    InviteConnInfo
	ttl     time.Duration
}

// registerMemberRoutes adds the member CRUD + invite routes. The token/role/
// group routes and all shared idioms (readJSON/writeJSON/writeError/
// localAdminActor) are reused from admin.go.
func registerMemberRoutes(mux *http.ServeMux, v *Vault, ms *memberSubsystem) {
	mux.HandleFunc("GET /members", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"members": ms.members.List()})
	})

	mux.HandleFunc("POST /members", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Email       string `json:"email"`
			DisplayName string `json:"display_name"`
			Actor       string `json:"actor"`
		}
		if err := readJSON(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if body.Email == "" {
			writeError(w, http.StatusBadRequest, "Missing required field: email")
			return
		}
		m, err := ms.members.Add(body.Email, body.DisplayName)
		if err != nil {
			writeMemberError(w, err)
			return
		}
		auditAdminMember(v, "admin.member.create", body.Actor)
		writeJSON(w, http.StatusCreated, m)
	})

	mux.HandleFunc("PATCH /members/{id}", func(w http.ResponseWriter, r *http.Request) {
		// Partial update: only the keys present in the body change (nil =
		// untouched). Same raw-map idiom as PUT /roles.
		var raw map[string]json.RawMessage
		if err := readJSON(r, &raw); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		email, err := optStringField(raw, "email")
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		displayName, err := optStringField(raw, "display_name")
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		status, err := optStringField(raw, "status")
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if email == nil && displayName == nil && status == nil {
			writeError(w, http.StatusBadRequest, "No fields to update")
			return
		}
		actor := ""
		if v, ok := raw["actor"]; ok {
			_ = json.Unmarshal(v, &actor)
		}
		m, err := ms.members.Update(r.PathValue("id"), email, displayName, status)
		if err != nil {
			writeMemberError(w, err)
			return
		}
		auditAdminMember(v, "admin.member.update", actor)
		writeJSON(w, http.StatusOK, m)
	})

	mux.HandleFunc("POST /members/{id}/invite", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Role       string `json:"role"`
			TTLMinutes *int   `json:"ttl_minutes"`
			Actor      string `json:"actor"`
		}
		if err := readJSON(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if body.Role == "" {
			writeError(w, http.StatusBadRequest, "Missing required field: role")
			return
		}
		id := r.PathValue("id")
		m, err := ms.members.Get(id)
		if err != nil {
			writeMemberError(w, err)
			return
		}
		// Only active/invited members may be invited; a disabled member must
		// be restored first.
		if m.Status == members.StatusDisabled {
			writeError(w, http.StatusConflict, fmt.Sprintf("member '%s' is disabled", id))
			return
		}
		// Pre-checks so error mapping is precise without matching untyped
		// tokens-store error text: unknown role → 400, existing token → 409.
		if !tokenRoleExists(v, body.Role) {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("role '%s' does not exist", body.Role))
			return
		}
		if tokenExistsForUser(v, m.Email) {
			writeError(w, http.StatusConflict, fmt.Sprintf("a token already exists for member email '%s'", m.Email))
			return
		}
		// Mint the evt_ token via the existing tokens store, keyed by member
		// email, then wrap it. The clear bundle never carries the token.
		tok, err := v.Tokens().AddToken(m.Email, body.Role, nil)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		ttl := ms.ttl
		if body.TTLMinutes != nil && *body.TTLMinutes > 0 {
			ttl = time.Duration(*body.TTLMinutes) * time.Minute
		}
		bundle, err := ms.invites.Issue(invites.IssueParams{
			MemberID:     m.ID,
			Email:        m.Email,
			Role:         body.Role,
			TokenValue:   tok.Token,
			CreationPath: inviteCreationPath,
			TTL:          ttl,
		})
		if err != nil {
			// Roll back the just-minted token so a failed wrap leaves no
			// stranded token.
			v.Tokens().RevokeToken(m.Email)
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := ms.mailer.SendInvite(r.Context(), m.Email, *bundle, ms.conn); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("invite issued but delivery failed: %v", err))
			return
		}
		auditAdminMember(v, "admin.invite.issue", body.Actor)
		writeJSON(w, http.StatusCreated, bundle)
	})
}

// optStringField extracts an optional string field from a raw JSON map:
// absent → nil (untouched), present-but-not-a-string → error.
func optStringField(raw map[string]json.RawMessage, key string) (*string, error) {
	v, ok := raw[key]
	if !ok {
		return nil, nil
	}
	var s string
	if err := json.Unmarshal(v, &s); err != nil {
		return nil, fmt.Errorf("%s must be a string", key)
	}
	return &s, nil
}

// tokenRoleExists reports whether roleName is a known token role.
func tokenRoleExists(v *Vault, roleName string) bool {
	for _, r := range v.Tokens().ListRoles() {
		if r.Name == roleName {
			return true
		}
	}
	return false
}

// tokenExistsForUser reports whether the tokens store already holds a token
// for user (the store enforces 1-user-1-token).
func tokenExistsForUser(v *Vault, user string) bool {
	for _, t := range v.Tokens().ListTokens() {
		if t.User == user {
			return true
		}
	}
	return false
}

// writeMemberError maps members package errors onto admin HTTP statuses:
// unknown member → 404, duplicate email → 409, invalid email/status → 400.
func writeMemberError(w http.ResponseWriter, err error) {
	switch {
	case errors.As(err, new(members.ErrMemberNotFound)):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.As(err, new(members.ErrDuplicateEmail)):
		writeError(w, http.StatusConflict, err.Error())
	case errors.As(err, new(members.ErrInvalidEmail)),
		errors.As(err, new(members.ErrInvalidStatus)):
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		writeError(w, http.StatusBadRequest, err.Error())
	}
}

// auditAdminMember emits an audit entry for a member/invite mutation over the
// admin socket (sibling of auditAdminGroup; methods admin.member.create|
// update, admin.invite.issue).
func auditAdminMember(v *Vault, method, actor string) {
	if v.audit == nil || !v.audit.Enabled() {
		return
	}
	v.audit.Log(AuditEntry{
		Timestamp: nowUTCISO(),
		UserID:    localAdminActor(actor),
		Method:    method,
		Status:    "success",
		SourceIP:  "admin-uds",
	})
}
