package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CryptoLabInc/rune-admin/vault/internal/groups"
	"github.com/CryptoLabInc/rune-admin/vault/internal/invites"
	"github.com/CryptoLabInc/rune-admin/vault/internal/members"
	"github.com/CryptoLabInc/rune-admin/vault/internal/tokens"
)

// memberAdminServer wires a member subsystem over the given vault and returns
// the test server plus the mail-log path.
func memberAdminServer(t *testing.T, v *Vault) (*httptest.Server, string) {
	t.Helper()
	mailLog := filepath.Join(t.TempDir(), "mail.log")
	ms := &memberSubsystem{
		members: members.NewStore(),
		invites: invites.NewStore(),
		mailer:  NewLogMailer(mailLog),
		conn:    InviteConnInfo{VaultEndpoint: "vault.example:8443"},
		ttl:     30 * time.Minute,
	}
	ts := httptest.NewServer(buildAdminMux(v, ms))
	t.Cleanup(ts.Close)
	return ts, mailLog
}

func newFileAuditVault(t *testing.T, auditPath string) *Vault {
	t.Helper()
	cfg := &Config{
		Tokens: TokensConfig{TeamSecret: "test-secret"},
		Keys:   KeysConfig{Path: t.TempDir(), EmbeddingDim: 1024},
	}
	store := tokens.NewStore()
	store.LoadDefaultsWithDemoToken()
	audit, err := NewAuditLogger(AuditConfig{Mode: "file", Path: auditPath})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = audit.Close() })
	return NewVault(cfg, store, groups.NewStore(), nil, audit)
}

func createMember(t *testing.T, ts *httptest.Server, email string) string {
	t.Helper()
	body := `{"email":"` + email + `","display_name":"X","actor":"heeyeon"}`
	resp, err := http.Post(ts.URL+"/members", "application/json", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create member status = %d", resp.StatusCode)
	}
	var m map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m["id"].(string)
}

func TestAdminPostMembers(t *testing.T) {
	ts, _ := memberAdminServer(t, newAdminTestVault(t))

	// Valid create → 201 with registered status (invite not yet issued).
	resp, err := http.Post(ts.URL+"/members", "application/json",
		bytes.NewReader([]byte(`{"email":"alice@corp.com","display_name":"Alice","actor":"heeyeon"}`)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, want 201", resp.StatusCode)
	}
	var m map[string]any
	json.NewDecoder(resp.Body).Decode(&m)
	if m["status"] != "registered" || m["email"] != "alice@corp.com" {
		t.Errorf("member = %+v", m)
	}

	// Missing email → 400.
	resp2, err := http.Post(ts.URL+"/members", "application/json", bytes.NewReader([]byte(`{"display_name":"x"}`)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Errorf("missing email status = %d, want 400", resp2.StatusCode)
	}

	// Duplicate email → 409.
	resp3, err := http.Post(ts.URL+"/members", "application/json",
		bytes.NewReader([]byte(`{"email":"alice@corp.com","display_name":"Al2"}`)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp3.Body.Close()
	if resp3.StatusCode != http.StatusConflict {
		t.Errorf("duplicate status = %d, want 409", resp3.StatusCode)
	}
}

func TestAdminPatchMembers(t *testing.T) {
	ts, _ := memberAdminServer(t, newAdminTestVault(t))
	id := createMember(t, ts, "patch@corp.com")

	// Partial update: change display_name only.
	req, _ := http.NewRequest("PATCH", ts.URL+"/members/"+id,
		bytes.NewReader([]byte(`{"display_name":"Renamed","actor":"heeyeon"}`)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("patch status = %d, want 200", resp.StatusCode)
	}
	var m map[string]any
	json.NewDecoder(resp.Body).Decode(&m)
	if m["display_name"] != "Renamed" || m["email"] != "patch@corp.com" {
		t.Errorf("patched member = %+v", m)
	}

	// Non-existent id → 404.
	req2, _ := http.NewRequest("PATCH", ts.URL+"/members/no-such-id",
		bytes.NewReader([]byte(`{"display_name":"x"}`)))
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusNotFound {
		t.Errorf("patch missing status = %d, want 404", resp2.StatusCode)
	}
}

func TestAdminInviteIssuesWrappedToken(t *testing.T) {
	v := newAdminTestVault(t)
	ts, mailLog := memberAdminServer(t, v)
	id := createMember(t, ts, "invitee@corp.com")

	resp, err := http.Post(ts.URL+"/members/"+id+"/invite", "application/json",
		bytes.NewReader([]byte(`{"role":"member","actor":"heeyeon"}`)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("invite status = %d, want 201", resp.StatusCode)
	}
	raw, _ := io.ReadAll(resp.Body)
	// The response is the clear bundle: a handle, but never the evt_ token.
	if !strings.Contains(string(raw), `"handle"`) {
		t.Errorf("invite response missing handle: %s", raw)
	}
	if strings.Contains(string(raw), "evt_") {
		t.Errorf("invite response leaked an evt_ token: %s", raw)
	}

	// The token store now holds a token for the member email.
	found := false
	for _, tk := range v.Tokens().ListTokens() {
		if tk.User == "invitee@corp.com" {
			found = true
		}
	}
	if !found {
		t.Error("no token issued for invitee@corp.com")
	}

	// The mailer recorded exactly one line.
	data, err := os.ReadFile(mailLog)
	if err != nil {
		t.Fatal(err)
	}
	lines := 0
	for _, ln := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		if strings.TrimSpace(ln) != "" {
			lines++
		}
	}
	if lines != 1 {
		t.Errorf("mail log has %d lines, want 1: %s", lines, data)
	}
	if strings.Contains(string(data), "evt_") {
		t.Errorf("mail log leaked an evt_ token: %s", data)
	}
}

func TestAdminInviteAuditEntry(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	v := newFileAuditVault(t, auditPath)
	ts, _ := memberAdminServer(t, v)
	id := createMember(t, ts, "audited@corp.com")

	resp, err := http.Post(ts.URL+"/members/"+id+"/invite", "application/json",
		bytes.NewReader([]byte(`{"role":"member","actor":"heeyeon"}`)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("invite status = %d, want 201", resp.StatusCode)
	}

	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"method":"admin.invite.issue"`) {
		t.Errorf("audit missing admin.invite.issue: %s", data)
	}
	if !strings.Contains(string(data), `"user_id":"local-admin:heeyeon"`) {
		t.Errorf("audit missing local-admin actor: %s", data)
	}
}

// getMembers returns the decoded member list from GET /members.
func getMembers(t *testing.T, ts *httptest.Server) []map[string]any {
	t.Helper()
	resp, err := http.Get(ts.URL + "/members")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		Members []map[string]any `json:"members"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out.Members
}

// memberStatusByEmail finds a member by email and returns its status; ok is
// false when no member has that email.
func memberStatusByEmail(t *testing.T, ts *httptest.Server, email string) (string, bool) {
	t.Helper()
	for _, m := range getMembers(t, ts) {
		if m["email"] == email {
			return m["status"].(string), true
		}
	}
	return "", false
}

func TestAdminRegisterWithGroupGrantAtomic(t *testing.T) {
	v := newAdminTestVault(t)
	g, err := v.Groups().CreateGroup("eng", "")
	if err != nil {
		t.Fatal(err)
	}
	ts, _ := memberAdminServer(t, v)

	body := `{"email":"reg@corp.com","display_name":"Reg","group":"` + g.ID + `","group_role":"write","actor":"heeyeon"}`
	resp, err := http.Post(ts.URL+"/members", "application/json", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, want 201", resp.StatusCode)
	}
	var m map[string]any
	json.NewDecoder(resp.Body).Decode(&m)
	if m["status"] != "registered" {
		t.Errorf("status = %v, want registered (invite not yet issued)", m["status"])
	}
	// The grant committed: a membership for the member email exists on the group.
	found := false
	for _, ms := range v.Groups().ListMemberships() {
		if ms.User == "reg@corp.com" && ms.GroupID == g.ID {
			found = true
		}
	}
	if !found {
		t.Errorf("no membership for reg@corp.com on group %s", g.ID)
	}
}

func TestAdminRegisterGrantRollsBackMemberOnFailure(t *testing.T) {
	v := newAdminTestVault(t)
	ts, _ := memberAdminServer(t, v)

	// Grant onto a group that does not exist: the register+grant transaction
	// fails and the just-created member must be rolled back entirely.
	body := `{"email":"ghost@corp.com","display_name":"G","group":"no-such-group","group_role":"write","actor":"heeyeon"}`
	resp, err := http.Post(ts.URL+"/members", "application/json", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusCreated {
		t.Fatalf("status = 201, want a failure (grant should have been rejected)")
	}
	// Rollback: the member left no trace.
	if _, ok := memberStatusByEmail(t, ts, "ghost@corp.com"); ok {
		t.Errorf("member ghost@corp.com survived a failed grant (rollback did not run)")
	}
	// And the freed email can be registered again (plain register).
	if status := createAndStatus(t, ts, "ghost@corp.com"); status != "registered" {
		t.Errorf("re-register after rollback status = %q, want registered", status)
	}
}

// createAndStatus posts a plain member (no group) and returns its status.
func createAndStatus(t *testing.T, ts *httptest.Server, email string) string {
	t.Helper()
	body := `{"email":"` + email + `","display_name":"X"}`
	resp, err := http.Post(ts.URL+"/members", "application/json", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	json.NewDecoder(resp.Body).Decode(&m)
	return m["status"].(string)
}

func TestAdminInviteAdvancesMemberToInvited(t *testing.T) {
	v := newAdminTestVault(t)
	ts, _ := memberAdminServer(t, v)
	id := createMember(t, ts, "adv@corp.com")

	// A freshly created member is registered, not invited.
	if status, _ := memberStatusByEmail(t, ts, "adv@corp.com"); status != "registered" {
		t.Fatalf("pre-invite status = %q, want registered", status)
	}
	resp, err := http.Post(ts.URL+"/members/"+id+"/invite", "application/json",
		bytes.NewReader([]byte(`{"role":"member","actor":"heeyeon"}`)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("invite status = %d, want 201", resp.StatusCode)
	}
	// Issuing the envelope advanced the member registered→invited.
	if status, _ := memberStatusByEmail(t, ts, "adv@corp.com"); status != "invited" {
		t.Errorf("post-invite status = %q, want invited", status)
	}
}

// errMailer always fails delivery, exercising the best-effort mail contract.
type errMailer struct{}

func (errMailer) SendInvite(_ context.Context, _ string, _ invites.ClearBundle, _ InviteConnInfo) error {
	return fmt.Errorf("smtp unavailable")
}

func TestAdminInviteMailFailureIsNonFatal(t *testing.T) {
	v := newAdminTestVault(t)
	ms := &memberSubsystem{
		members: members.NewStore(),
		invites: invites.NewStore(),
		mailer:  errMailer{},
		conn:    InviteConnInfo{VaultEndpoint: "vault.example:8443"},
		ttl:     30 * time.Minute,
	}
	ts := httptest.NewServer(buildAdminMux(v, ms))
	t.Cleanup(ts.Close)

	id := createMember(t, ts, "mailfail@corp.com")
	resp, err := http.Post(ts.URL+"/members/"+id+"/invite", "application/json",
		bytes.NewReader([]byte(`{"role":"member","actor":"heeyeon"}`)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	// Mail delivery failed, but the invite was durably issued → still 201.
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("invite status = %d, want 201 (mail failure must be non-fatal)", resp.StatusCode)
	}
	// The invite stands: a token was minted and the member advanced to invited.
	found := false
	for _, tk := range v.Tokens().ListTokens() {
		if tk.User == "mailfail@corp.com" {
			found = true
		}
	}
	if !found {
		t.Error("token not issued despite a successful (mail-failed) invite")
	}
	if status, _ := memberStatusByEmail(t, ts, "mailfail@corp.com"); status != "invited" {
		t.Errorf("status = %q, want invited", status)
	}
}
