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

// TestUnwrapAgeOutScrubsSealedToken guards the fix for the age-out leak: when
// an Unwrap finds a pending invite past its TTL, it flips it to expired AND
// scrubs the sealed evt_ plaintext, so the token never lingers on disk.
func TestUnwrapAgeOutScrubsSealedToken(t *testing.T) {
	base := time.Date(2026, 7, 8, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	path := filepath.Join(dir, "invites.yml")
	s := NewStore()
	if err := s.LoadFromFile(path); err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return base }
	b := issueTest(t, s, "evt_ageout20") // ExpiresAt = base + 30m

	s.now = func() time.Time { return base.Add(31 * time.Minute) }
	if _, _, err := s.Unwrap(b.Handle); !errors.As(err, new(ErrInviteExpired)) {
		t.Fatalf("aged unwrap = %v, want ErrInviteExpired", err)
	}
	if got := s.byHandle[b.Handle]; got.Status != StatusExpired || got.TokenValue != "" {
		t.Errorf("after age-out: status=%q tokenValue=%q, want expired/empty", got.Status, got.TokenValue)
	}
	s.Flush()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "evt_ageout20") {
		t.Errorf("aged-out invite left its token on disk: %s", data)
	}
}

// TestRevokePendingSurvivesShutdown guards the fix for the shutdown-flush loss:
// a RevokePending is debounced, so a Shutdown that does not flush would lose it
// and resurrect the invite as pending (with a live token) on reload.
func TestRevokePendingSurvivesShutdown(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "invites.yml")
	s := NewStore()
	if err := s.LoadFromFile(path); err != nil {
		t.Fatal(err)
	}
	b := issueTest(t, s, "evt_revsd21")
	if err := s.RevokePending(b.Handle); err != nil {
		t.Fatal(err)
	}
	// Shutdown WITHOUT an explicit Flush — the debounced revoke must still land.
	s.Shutdown()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "evt_revsd21") {
		t.Errorf("revoked token survived on disk after shutdown: %s", data)
	}
	s2 := NewStore()
	if err := s2.LoadFromFile(path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s2.Unwrap(b.Handle); !errors.As(err, new(ErrInviteExpired)) {
		t.Errorf("reloaded revoked invite unwrap = %v, want ErrInviteExpired (revoke must be durable)", err)
	}
}

// TestSnapshotScrubsExpiredTokenWithoutUnwrap locks in the path-independent
// scrub: an invite that ages out but is NEVER Unwrapped (the common case —
// the invitee never clicks) must still have its sealed token blanked on disk
// by any later persist, while a still-live pending invite keeps its token.
func TestSnapshotScrubsExpiredTokenWithoutUnwrap(t *testing.T) {
	base := time.Date(2026, 7, 8, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	path := filepath.Join(dir, "invites.yml")
	s := NewStore()
	if err := s.LoadFromFile(path); err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return base }
	issueTest(t, s, "evt_neverclicked30") // invite A, expires base+30m

	// A ages out; nobody unwraps it. A later, unrelated Issue triggers a
	// synchronous snapshot that re-serializes A — which must scrub A's token.
	s.now = func() time.Time { return base.Add(31 * time.Minute) }
	if _, err := s.Issue(IssueParams{
		MemberID: "m2", Email: "b@corp.com", Role: "member",
		TokenValue: "evt_live31", CreationPath: "test.path", TTL: 30 * time.Minute,
	}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "evt_neverclicked30") {
		t.Errorf("expired-but-never-unwrapped invite left its token on disk: %s", data)
	}
	if !strings.Contains(string(data), "evt_live31") {
		t.Errorf("live pending invite lost its token on disk: %s", data)
	}
}

// TestShutdownVsDebouncedPersistOrdering guards the beginPersist restructure:
// the debounce-timer callback used to Add to persistWG inside the write path,
// AFTER an unlocked closed-check, so it could race a Shutdown whose Wait had
// already seen a zero counter — WaitGroup misuse (-race can abort), a "final"
// flush that was not final, and a persist landing after Shutdown returned.
// A fully deterministic repro would need to pause the timer callback between
// its closed-check and its write, which the store has no seam for, so this is
// a stress harness: debounced writers (RevokePending) and Flush race Shutdown
// across iterations (run under -race), and each iteration asserts the two
// invariants that must hold regardless of interleaving — the file never
// changes after Shutdown returns, and it always parses.
func TestShutdownVsDebouncedPersistOrdering(t *testing.T) {
	const iterations = 12
	for i := 0; i < iterations; i++ {
		dir := t.TempDir()
		path := filepath.Join(dir, "invites.yml")
		s := NewStore()
		if err := s.LoadFromFile(path); err != nil {
			t.Fatal(err)
		}
		const n = 6
		handles := make([]string, n)
		for j := 0; j < n; j++ {
			b := issueTest(t, s, "evt_sd_"+strconv.Itoa(j))
			handles[j] = b.Handle
		}

		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(2)
		go func() { // debounced writers racing Shutdown
			defer wg.Done()
			<-start
			for _, h := range handles[:n-1] {
				_ = s.RevokePending(h)
			}
		}()
		go func() { // Flush racing Shutdown (it Waits on persistWG too)
			defer wg.Done()
			<-start
			s.Flush()
		}()
		close(start)
		s.Shutdown()
		wg.Wait()

		// Post-close mutation: only a writer leaked past Shutdown could ever
		// put this on disk.
		_ = s.RevokePending(handles[n-1])

		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(persistDebounce + 50*time.Millisecond) // any leaked timer would have fired
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(before) != string(after) {
			t.Fatalf("iteration %d: file changed after Shutdown returned (leaked persist)", i)
		}
		// Whatever interleaving won, the snapshot on disk is well-formed.
		if err := NewStore().LoadFromFile(path); err != nil {
			t.Fatalf("iteration %d: post-shutdown file does not load: %v", i, err)
		}
	}
}

func TestLoadRejectsUnparseableExpiresAt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "invites.yml")
	content := `invites:
  - handle: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    member_id: m1
    email: u@corp.com
    token_value: evt_x
    role: member
    lease_id: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
    creation_path: test.path
    created_at: "2026-07-08T00:00:00Z"
    expires_at: "not-a-timestamp"
    status: pending
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := NewStore().LoadFromFile(path); err == nil || !strings.Contains(err.Error(), "expires_at") {
		t.Errorf("load = %v, want an expires_at parse error", err)
	}
}

func TestLoadRejectsTooPermissiveFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "invites.yml")
	content := `invites:
  - handle: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    member_id: m1
    email: u@corp.com
    token_value: evt_x
    role: member
    lease_id: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
    creation_path: test.path
    created_at: "2026-07-08T00:00:00Z"
    expires_at: "2026-07-08T00:30:00Z"
    status: pending
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	// Force a group/other-readable mode regardless of umask.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := NewStore().LoadFromFile(path); err == nil || !strings.Contains(err.Error(), "too-permissive") {
		t.Errorf("load of 0644 file = %v, want a too-permissive mode error", err)
	}
	// The same file, owner-only, loads cleanly.
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := NewStore().LoadFromFile(path); err != nil {
		t.Errorf("0600 load = %v, want nil", err)
	}
}
