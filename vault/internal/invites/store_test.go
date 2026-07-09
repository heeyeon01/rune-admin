package invites

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func issueTest(t *testing.T, s *Store, token string) *ClearBundle {
	t.Helper()
	b, err := s.Issue(IssueParams{
		MemberID:     "member-1",
		Email:        "u@corp.com",
		Role:         "member",
		TokenValue:   token,
		CreationPath: "test.path",
		TTL:          30 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestIssueThenLookupExposesNoSecret(t *testing.T) {
	s := NewStore()
	b := issueTest(t, s, "evt_secretABC")
	if b.Handle == "" || b.LeaseID == "" {
		t.Errorf("bundle missing handle/lease: %+v", b)
	}
	// The clear bundle must not carry the token in any field.
	raw, _ := json.Marshal(b)
	if strings.Contains(string(raw), "evt_secretABC") {
		t.Errorf("clear bundle leaked the token: %s", raw)
	}

	got, err := s.Lookup(b.Handle, "test.path")
	if err != nil {
		t.Fatalf("Lookup = %v", err)
	}
	if got.Handle != b.Handle {
		t.Errorf("Lookup handle = %q, want %q", got.Handle, b.Handle)
	}
	// A creation-path mismatch is refused.
	if _, err := s.Lookup(b.Handle, "wrong.path"); !errors.As(err, new(ErrCreationPathMismatch)) {
		t.Errorf("path mismatch = %v, want ErrCreationPathMismatch", err)
	}
}

func TestUnwrapReturnsTokenAndClearsIt(t *testing.T) {
	s := NewStore()
	b := issueTest(t, s, "evt_tok10")
	tok, mid, err := s.Unwrap(b.Handle)
	if err != nil {
		t.Fatal(err)
	}
	if tok != "evt_tok10" {
		t.Errorf("token = %q, want evt_tok10", tok)
	}
	if mid != "member-1" {
		t.Errorf("memberID = %q, want member-1", mid)
	}
	// The sealed plaintext is gone from the store the instant it is consumed.
	if s.byHandle[b.Handle].TokenValue != "" {
		t.Errorf("TokenValue not cleared: %q", s.byHandle[b.Handle].TokenValue)
	}
	if s.byHandle[b.Handle].Status != StatusConsumed {
		t.Errorf("status = %q, want consumed", s.byHandle[b.Handle].Status)
	}
}

func TestUnwrapTwiceFails(t *testing.T) {
	s := NewStore()
	b := issueTest(t, s, "evt_tok11")
	if _, _, err := s.Unwrap(b.Handle); err != nil {
		t.Fatal(err)
	}
	_, _, err := s.Unwrap(b.Handle)
	if !errors.As(err, new(ErrInviteConsumed)) {
		t.Errorf("second unwrap = %v, want ErrInviteConsumed", err)
	}
}

func TestUnwrapPersistsBeforeReturn(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "invites.yml")
	s := NewStore()
	if err := s.LoadFromFile(path); err != nil {
		t.Fatal(err)
	}
	b := issueTest(t, s, "evt_persist12")
	tok, _, err := s.Unwrap(b.Handle)
	if err != nil || tok != "evt_persist12" {
		t.Fatalf("Unwrap = (%q, %v)", tok, err)
	}

	// Reload from the file exactly as it stands after Unwrap returned: the
	// consumed state (and cleared token) must already be on disk.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "evt_persist12") {
		t.Errorf("persisted file still holds the token: %s", data)
	}
	s2 := NewStore()
	if err := s2.LoadFromFile(path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s2.Unwrap(b.Handle); !errors.As(err, new(ErrInviteConsumed)) {
		t.Errorf("reloaded unwrap = %v, want ErrInviteConsumed (consumed state must be durable)", err)
	}
}

func TestConcurrentUnwrapExactlyOneWinner(t *testing.T) {
	s := NewStore()
	b := issueTest(t, s, "evt_race")

	const n = 64
	var wg sync.WaitGroup
	var mu sync.Mutex
	successes, consumed := 0, 0
	var otherErrs []error
	var winnerToken string
	start := make(chan struct{})

	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			tok, _, err := s.Unwrap(b.Handle)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				successes++
				winnerToken = tok
			case errors.As(err, new(ErrInviteConsumed)):
				consumed++
			default:
				otherErrs = append(otherErrs, err)
			}
		}()
	}
	close(start)
	wg.Wait()

	if successes != 1 {
		t.Errorf("successes = %d, want exactly 1", successes)
	}
	if consumed != n-1 {
		t.Errorf("consumed refusals = %d, want %d", consumed, n-1)
	}
	if len(otherErrs) != 0 {
		t.Errorf("unexpected errors: %v", otherErrs)
	}
	if winnerToken != "evt_race" {
		t.Errorf("winner token = %q, want evt_race", winnerToken)
	}
}

// TestConcurrentUnwrapPersistsAllConsumedToDisk exercises the disk-ordering
// path that TestConcurrentUnwrapExactlyOneWinner cannot (that one uses an
// empty path, so writeSnapshot no-ops). Many distinct invites are unwrapped
// concurrently, each persisting synchronously; after every Unwrap has
// returned, a reload from disk must find them all consumed. If concurrent
// writeSnapshot renames were unordered, a slow older write could rename last
// and revert a just-consumed invite to pending on disk, letting its live
// token be re-issued after restart.
func TestConcurrentUnwrapPersistsAllConsumedToDisk(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "invites.yml")
	s := NewStore()
	if err := s.LoadFromFile(path); err != nil {
		t.Fatal(err)
	}

	const n = 48
	handles := make([]string, n)
	for i := 0; i < n; i++ {
		b := issueTest(t, s, "evt_conc_"+strconv.Itoa(i))
		handles[i] = b.Handle
	}
	// The all-pending baseline is already durable (Issue is persist-before-
	// return); Flush is a belt-and-suspenders no-op guaranteeing no writer is
	// in flight, so the only writers during the race below are the synchronous
	// Unwrap persists.
	s.Flush()

	var wg sync.WaitGroup
	var mu sync.Mutex
	var unwrapErrs []error
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			<-start
			if _, _, err := s.Unwrap(h); err != nil {
				mu.Lock()
				unwrapErrs = append(unwrapErrs, err)
				mu.Unlock()
			}
		}(handles[i])
	}
	close(start)
	wg.Wait()
	if len(unwrapErrs) != 0 {
		t.Fatalf("unexpected unwrap errors: %v", unwrapErrs)
	}

	// Reload exactly as disk stands the instant every Unwrap returned — no
	// Flush/Shutdown — and confirm no invite reverted to pending.
	s2 := NewStore()
	if err := s2.LoadFromFile(path); err != nil {
		t.Fatalf("reload: %v", err)
	}
	for i, h := range handles {
		if _, _, err := s2.Unwrap(h); !errors.As(err, new(ErrInviteConsumed)) {
			t.Errorf("handle %d (%s): reloaded unwrap = %v, want ErrInviteConsumed (consumed state must be durable, not clobbered)", i, h, err)
		}
	}
}

func TestExpiredInviteRefusesUnwrapAndLookup(t *testing.T) {
	base := time.Date(2026, 7, 8, 12, 0, 0, 0, time.UTC)
	s := NewStore()
	s.now = func() time.Time { return base }
	b := issueTest(t, s, "evt_exp14") // ExpiresAt = base + 30m

	// Advance the injected clock past expiry.
	s.now = func() time.Time { return base.Add(31 * time.Minute) }

	if _, _, err := s.Unwrap(b.Handle); !errors.As(err, new(ErrInviteExpired)) {
		t.Errorf("expired unwrap = %v, want ErrInviteExpired", err)
	}
	if _, err := s.Lookup(b.Handle, "test.path"); !errors.As(err, new(ErrInviteExpired)) {
		t.Errorf("expired lookup = %v, want ErrInviteExpired", err)
	}
}

func TestReportCompromiseOnlyOnConsumed(t *testing.T) {
	s := NewStore()

	// Consumed invite: compromise is accepted.
	consumed := issueTest(t, s, "evt_c15")
	if _, _, err := s.Unwrap(consumed.Handle); err != nil {
		t.Fatal(err)
	}
	if err := s.ReportCompromise(consumed.LeaseID); err != nil {
		t.Errorf("ReportCompromise on consumed = %v, want nil", err)
	}
	if s.byLease[consumed.LeaseID].Status != StatusCompromised {
		t.Errorf("status = %q, want compromised", s.byLease[consumed.LeaseID].Status)
	}

	// Pending invite: compromise is refused (DoS-A defense).
	pending := issueTest(t, s, "evt_c15b")
	if err := s.ReportCompromise(pending.LeaseID); !errors.As(err, new(ErrNotConsumed)) {
		t.Errorf("ReportCompromise on pending = %v, want ErrNotConsumed", err)
	}

	// Unknown lease.
	if err := s.ReportCompromise("no-such-lease"); !errors.As(err, new(ErrInviteNotFound)) {
		t.Errorf("ReportCompromise unknown = %v, want ErrInviteNotFound", err)
	}
}

func TestRevokePendingBlocksUnwrap(t *testing.T) {
	s := NewStore()
	b := issueTest(t, s, "evt_rev16")
	if err := s.RevokePending(b.Handle); err != nil {
		t.Fatal(err)
	}
	if s.byHandle[b.Handle].TokenValue != "" {
		t.Errorf("revoked invite still holds token: %q", s.byHandle[b.Handle].TokenValue)
	}
	if _, _, err := s.Unwrap(b.Handle); !errors.As(err, new(ErrInviteExpired)) {
		t.Errorf("unwrap after revoke = %v, want ErrInviteExpired", err)
	}
	// A consumed/terminal invite cannot be revoke-pending'd.
	other := issueTest(t, s, "evt_rev16b")
	if _, _, err := s.Unwrap(other.Handle); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokePending(other.Handle); err == nil {
		t.Error("RevokePending on consumed invite should fail")
	}
}

func TestPersistReloadRoundtripAndFileMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "invites.yml")
	s := NewStore()
	if err := s.LoadFromFile(path); err != nil {
		t.Fatal(err)
	}
	b1 := issueTest(t, s, "evt_keep17a")
	issueTest(t, s, "evt_keep17b")
	s.Flush()
	s.Shutdown()

	// invites.yml holds pending plaintext tokens → must be 0600.
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("invites.yml mode = %04o, want 0600", mode)
	}

	s2 := NewStore()
	if err := s2.LoadFromFile(path); err != nil {
		t.Fatalf("reload: %v", err)
	}
	// A pending invite survives restart with its sealed token intact.
	tok, _, err := s2.Unwrap(b1.Handle)
	if err != nil || tok != "evt_keep17a" {
		t.Errorf("reloaded unwrap = (%q, %v), want (evt_keep17a, nil)", tok, err)
	}
}
