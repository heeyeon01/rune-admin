package invites

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

const persistDebounce = 100 * time.Millisecond

// Store holds wrapped invites behind two indexes (by handle, by lease) with
// debounced YAML persistence plus a synchronous persist path for Unwrap.
type Store struct {
	mu       sync.RWMutex
	byHandle map[string]*Invite
	byLease  map[string]*Invite

	path string

	now func() time.Time

	persistMu     sync.Mutex
	persistTimer  *time.Timer
	persistWG     sync.WaitGroup
	persistClosed bool

	// writeMu serializes the whole snapshot (state read + temp write + rename)
	// so concurrent persists cannot reorder their renames. It is distinct from
	// persistMu (which only guards the debounce timer) and is never held while
	// mutating store state, so it does not block Issue/Unwrap on disk I/O.
	writeMu sync.Mutex
}

func NewStore() *Store {
	return &Store{
		byHandle: make(map[string]*Invite),
		byLease:  make(map[string]*Invite),
		now:      func() time.Time { return time.Now().UTC() },
	}
}

// LoadFromFile reads pending/terminal invites from YAML at startup. A missing
// file leaves the store empty. A duplicate handle/lease, an empty required
// field, or a bad status fails the load — and with it, daemon startup.
func (s *Store) LoadFromFile(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.path = path

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read invites file %s: %w", path, err)
	}
	// invites.yml holds pending evt_ plaintext, so it must stay owner-only
	// (Issue writes it 0600). Refuse to load a secrets file that group/other
	// can access — looser perms mean a token may already be exposed. Fail
	// closed: a bad perm fails startup, like the validation errors below.
	if info, serr := os.Stat(path); serr != nil {
		return fmt.Errorf("stat invites file %s: %w", path, serr)
	} else if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("invites file %s has too-permissive mode %04o (must be 0600, owner-only)", path, perm)
	}
	var doc struct {
		Invites []Invite `yaml:"invites"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse invites file %s: %w", path, err)
	}
	for i := range doc.Invites {
		inv := doc.Invites[i]
		if inv.Handle == "" {
			return fmt.Errorf("invites file %s: entry %d missing handle", path, i)
		}
		if inv.LeaseID == "" {
			return fmt.Errorf("invites file %s: entry %d missing lease_id", path, i)
		}
		if inv.MemberID == "" || inv.Email == "" {
			return fmt.Errorf("invites file %s: entry %d missing member_id or email", path, i)
		}
		if !validInviteStatus(inv.Status) {
			return fmt.Errorf("invites file %s: entry %d has invalid status %q", path, i, inv.Status)
		}
		// A non-empty ExpiresAt must parse: isExpiredLocked treats an
		// unparseable timestamp as never-expires, which would keep a pending
		// invite (and its live token) alive forever. Fail closed on load.
		if inv.ExpiresAt != "" {
			if _, perr := time.Parse(time.RFC3339, inv.ExpiresAt); perr != nil {
				return fmt.Errorf("invites file %s: entry %d has unparseable expires_at %q: %w", path, i, inv.ExpiresAt, perr)
			}
		}
		if _, dup := s.byHandle[inv.Handle]; dup {
			return fmt.Errorf("invites file %s: duplicate handle '%s'", path, inv.Handle)
		}
		if _, dup := s.byLease[inv.LeaseID]; dup {
			return fmt.Errorf("invites file %s: duplicate lease_id '%s'", path, inv.LeaseID)
		}
		cp := inv
		s.byHandle[inv.Handle] = &cp
		s.byLease[inv.LeaseID] = &cp
	}
	return nil
}

// IssueParams carries everything needed to wrap one token. TokenValue is the
// already-minted plaintext (the caller mints it via the tokens store); this
// store only seals it, never generates it.
type IssueParams struct {
	MemberID     string
	Email        string
	Role         string
	TokenValue   string
	CreationPath string
	TTL          time.Duration
}

// Issue wraps TokenValue behind a fresh opaque handle and returns the
// secret-free clear bundle. The plaintext is sealed into the store only; it
// is never part of the return value.
//
// Issue is persist-before-return, mirroring Unwrap: the envelope is written to
// disk synchronously before the bundle is handed back, because "invited" is
// defined as "the invite envelope is durably on disk" (design-decisions §8.3),
// not merely "in memory" or "email sent". If the write fails the in-memory
// insert is rolled back and the error is returned with no bundle, so a failed
// Issue leaves no ghost envelope (the caller then revokes the minted token).
func (s *Store) Issue(p IssueParams) (*ClearBundle, error) {
	if p.MemberID == "" || p.Email == "" || p.Role == "" || p.TokenValue == "" {
		return nil, fmt.Errorf("invite: member_id, email, role and token_value are all required")
	}
	handle, err := randHex()
	if err != nil {
		return nil, err
	}
	lease, err := randHex()
	if err != nil {
		return nil, err
	}
	now := s.now()
	inv := &Invite{
		Handle:       handle,
		MemberID:     p.MemberID,
		Email:        p.Email,
		TokenValue:   p.TokenValue,
		Role:         p.Role,
		LeaseID:      lease,
		CreationPath: p.CreationPath,
		CreatedAt:    now.Format(time.RFC3339),
		ExpiresAt:    now.Add(p.TTL).Format(time.RFC3339),
		Status:       StatusPending,
	}
	s.mu.Lock()
	if _, dup := s.byHandle[handle]; dup {
		s.mu.Unlock()
		return nil, fmt.Errorf("invite: handle collision (retry)")
	}
	if _, dup := s.byLease[lease]; dup {
		s.mu.Unlock()
		return nil, fmt.Errorf("invite: lease collision (retry)")
	}
	s.byHandle[handle] = inv
	s.byLease[lease] = inv
	bundle := inv.clearBundle()
	s.mu.Unlock()

	// Persist-before-return: the envelope must be durable on disk before we
	// call it "invited". On a write failure, undo the in-memory insert so no
	// ghost envelope (holding a live token) survives, and surface the error.
	if err := s.persistNow(); err != nil {
		s.mu.Lock()
		delete(s.byHandle, handle)
		delete(s.byLease, lease)
		s.mu.Unlock()
		return nil, fmt.Errorf("invite: persist envelope before release: %w", err)
	}
	return bundle, nil
}

// Lookup returns the secret-free bundle for a pending, unexpired invite whose
// creation path matches. It never consumes and never exposes the token.
func (s *Store) Lookup(handle, creationPath string) (*ClearBundle, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	inv, ok := s.byHandle[handle]
	if !ok {
		return nil, ErrInviteNotFound{Ref: handle}
	}
	if inv.CreationPath != creationPath {
		return nil, ErrCreationPathMismatch{}
	}
	if err := s.statusGateLocked(inv); err != nil {
		return nil, err
	}
	return inv.clearBundle(), nil
}

// Unwrap consumes an invite exactly once and returns its token. The sequence
// is persist-before-return: under the lock it verifies pending + not expired,
// flips the status to consumed and clears the plaintext; then, outside the
// lock, it writes the consumed state to disk synchronously; only on a
// successful write does it return the token. If the write fails the in-memory
// state stays consumed (fail-closed: a lost invite beats a double-issued
// token) and the error is returned with no token.
func (s *Store) Unwrap(handle string) (token, memberID string, err error) {
	s.mu.Lock()
	inv, ok := s.byHandle[handle]
	if !ok {
		s.mu.Unlock()
		return "", "", ErrInviteNotFound{Ref: handle}
	}
	if gErr := s.statusGateLocked(inv); gErr != nil {
		// If a pending invite has aged out, flag it expired durably-ish via
		// the debounce, then report expiry.
		if _, isExpired := gErr.(ErrInviteExpired); isExpired && inv.Status == StatusPending {
			// Age-out during Unwrap: scrub the in-memory plaintext too (parity
			// with RevokePending and the consume path). writeSnapshot keeps any
			// expired token off disk regardless of which path ages it out.
			inv.Status = StatusExpired
			inv.TokenValue = ""
			s.mu.Unlock()
			s.schedulePersist()
			return "", "", gErr
		}
		s.mu.Unlock()
		return "", "", gErr
	}
	// Consume: lift the token into a local, clear it from the record, and mark
	// consumed — all still under the write lock so concurrent Unwraps see the
	// consumed state and lose.
	tok := inv.TokenValue
	mid := inv.MemberID
	inv.Status = StatusConsumed
	inv.TokenValue = ""
	s.mu.Unlock()

	if err := s.persistNow(); err != nil {
		return "", "", fmt.Errorf("invite: persist consumed state before release: %w", err)
	}
	return tok, mid, nil
}

// ReportCompromise flags a consumed invite (by lease id) as compromised. A
// pending invite is rejected (ErrNotConsumed) so an attacker cannot force
// re-issue by crying wolf on an unused invite (design-decisions DoS-A).
func (s *Store) ReportCompromise(leaseID string) error {
	s.mu.Lock()
	inv, ok := s.byLease[leaseID]
	if !ok {
		s.mu.Unlock()
		return ErrInviteNotFound{Ref: leaseID}
	}
	if inv.Status != StatusConsumed {
		s.mu.Unlock()
		return ErrNotConsumed{LeaseID: leaseID}
	}
	inv.Status = StatusCompromised
	s.mu.Unlock()
	s.schedulePersist()
	return nil
}

// RevokePending administratively voids a still-pending invite (the re-send
// path: void the old handle before issuing a fresh one). The sealed plaintext
// is cleared and the invite is marked expired so a later Unwrap is refused.
func (s *Store) RevokePending(handle string) error {
	s.mu.Lock()
	inv, ok := s.byHandle[handle]
	if !ok {
		s.mu.Unlock()
		return ErrInviteNotFound{Ref: handle}
	}
	if inv.Status != StatusPending {
		s.mu.Unlock()
		return fmt.Errorf("invite %q is not pending (status=%s); cannot revoke", handle, inv.Status)
	}
	inv.Status = StatusExpired
	inv.TokenValue = ""
	s.mu.Unlock()
	s.schedulePersist()
	return nil
}

// statusGateLocked returns the terminal-state or expiry error for an invite,
// or nil when the invite is pending and still within its TTL. Caller holds mu.
func (s *Store) statusGateLocked(inv *Invite) error {
	switch inv.Status {
	case StatusConsumed:
		return ErrInviteConsumed{Handle: inv.Handle}
	case StatusCompromised:
		return ErrInviteCompromised{Handle: inv.Handle}
	case StatusExpired:
		return ErrInviteExpired{Handle: inv.Handle}
	}
	if s.isExpiredLocked(inv) {
		return ErrInviteExpired{Handle: inv.Handle}
	}
	return nil
}

// isExpiredLocked reports whether now >= ExpiresAt. An empty/unparseable
// ExpiresAt is treated as never-expires. Caller holds mu.
func (s *Store) isExpiredLocked(inv *Invite) bool {
	if inv.ExpiresAt == "" {
		return false
	}
	exp, err := time.Parse(time.RFC3339, inv.ExpiresAt)
	if err != nil {
		return false
	}
	return !s.now().Before(exp)
}

// ── persistence ─────────────────────────────────────────────────────

// Shutdown flushes the latest state, then cancels persistence and waits for
// in-flight writes. The final flush is unconditional: a debounced mutation
// (e.g. RevokePending) may not be on disk yet, and the cancelled timer will
// not fire — writeSnapshot writes current in-memory state, so a redundant
// flush is harmless, whereas a skipped one could resurrect a revoked invite
// as pending (with its live token) after a restart.
//
// Shutdown's own flush runs synchronously in this goroutine before Wait, so
// it needs no persistWG registration. Every OTHER writer registers with
// beginPersist BEFORE Wait can start (persistClosed is set under the same
// persistMu), so after Wait returns no persist is running or can start:
// nothing writes after Shutdown returns.
func (s *Store) Shutdown() {
	s.persistMu.Lock()
	if s.persistTimer != nil {
		s.persistTimer.Stop()
		s.persistTimer = nil
	}
	s.persistClosed = true
	s.persistMu.Unlock()
	if err := s.writeSnapshot(); err != nil {
		fmt.Fprintf(os.Stderr, "invites: shutdown flush failed: %v\n", err)
	}
	s.persistWG.Wait()
}

// beginPersist checks persistClosed and registers one persist with persistWG,
// reporting whether the caller may write. The caller MUST hold persistMu, and
// on true MUST call s.persistWG.Done() when its write finishes. The check and
// the Add being ONE step under persistMu is the point: Shutdown sets
// persistClosed under the same mutex before it calls persistWG.Wait, so a
// writer either registers strictly before Wait starts (and Wait blocks until
// its Done) or observes closed and never writes. A closed-check followed by
// an Add outside the mutex is the WaitGroup misuse this replaces — the Add
// (from the debounce-timer goroutine) could race a Wait that had already seen
// a zero counter: the "final" flush was not final, and -race can abort.
func (s *Store) beginPersist() bool {
	if s.persistClosed {
		return false
	}
	s.persistWG.Add(1)
	return true
}

// Flush forces any pending debounced persist to run synchronously.
func (s *Store) Flush() {
	s.persistMu.Lock()
	writing := false
	if s.persistTimer != nil {
		if s.persistTimer.Stop() && s.beginPersist() {
			writing = true
		}
		s.persistTimer = nil
	}
	s.persistMu.Unlock()
	if writing {
		if err := s.writeSnapshot(); err != nil {
			fmt.Fprintf(os.Stderr, "invites: flush failed: %v\n", err)
		}
		s.persistWG.Done()
	}
	s.persistWG.Wait()
}

func (s *Store) schedulePersist() {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	if s.persistClosed || s.path == "" {
		return
	}
	if s.persistTimer != nil {
		s.persistTimer.Stop()
	}
	s.persistTimer = time.AfterFunc(persistDebounce, func() {
		s.persistMu.Lock()
		s.persistTimer = nil
		ok := s.beginPersist() // atomic closed-check + WG register (see beginPersist)
		s.persistMu.Unlock()
		if !ok {
			return
		}
		defer s.persistWG.Done()
		if err := s.writeSnapshot(); err != nil {
			fmt.Fprintf(os.Stderr, "invites: persist failed: %v\n", err)
		}
	})
}

// persistNow writes the current state synchronously, bypassing the debounce,
// and returns the write error. It cancels any pending debounce timer first so
// a later fire cannot clobber with stale timing. Used by Unwrap so the
// consumed state is durable before the token is released.
func (s *Store) persistNow() error {
	s.persistMu.Lock()
	if s.persistTimer != nil {
		s.persistTimer.Stop()
		s.persistTimer = nil
	}
	ok := s.beginPersist()
	s.persistMu.Unlock()
	if !ok {
		return nil
	}
	defer s.persistWG.Done()
	return s.writeSnapshot()
}

// writeSnapshot copies the store under RLock, then writes the file via atomic
// rename. The copy and the rename are both held under writeMu so concurrent
// persists are fully serialized: acquisition order equals read order equals
// rename order. Because invite state only advances (pending → consumed/
// terminal, never back), the writer that renames last also read the newest
// state, so disk always lands on the most-consumed snapshot — a slow older
// write can no longer overtake a newer one and revert a consumed invite to
// pending, which would let its live token be re-issued after a restart.
// persistWG registration is the CALLER's job (beginPersist/Done around the
// call) — an Add here would run on the debounce-timer goroutine after the
// closed-check, where it can race Shutdown's Wait (WaitGroup misuse).
// Shutdown's own final flush calls this unregistered, synchronously, before
// its Wait.
func (s *Store) writeSnapshot() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	s.mu.RLock()
	path := s.path
	if path == "" {
		s.mu.RUnlock()
		return nil
	}
	handles := make([]string, 0, len(s.byHandle))
	for h := range s.byHandle {
		handles = append(handles, h)
	}
	sort.Strings(handles)
	doc := struct {
		Invites []Invite `yaml:"invites"`
	}{Invites: make([]Invite, 0, len(handles))}
	for _, h := range handles {
		inv := *s.byHandle[h]
		// Never let an expired or terminal invite's sealed plaintext reach disk
		// — including a pending invite that aged out and was never Unwrapped
		// (the common expiry case: the invitee never clicks). This makes the
		// scrub path-independent; a still-live pending invite keeps its token so
		// it survives a restart.
		if inv.Status != StatusPending || s.isExpiredLocked(&inv) {
			inv.TokenValue = ""
		}
		doc.Invites = append(doc.Invites, inv)
	}
	s.mu.RUnlock()

	return atomicWriteYAML(path, doc)
}

// atomicWriteYAML writes YAML via a temp file + rename. The temp file is
// forced to 0600: invites.yml holds pending plaintext tokens, so it must be
// owner-only (stricter than the groups/tokens stores' files).
func atomicWriteYAML(path string, data any) error {
	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".persist-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	enc := yaml.NewEncoder(tmp)
	enc.SetIndent(2)
	if err := enc.Encode(data); err != nil {
		_ = enc.Close()
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := enc.Close(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	// fsync the temp file's bytes before the rename: the atomic rename only
	// guarantees the name swap, not that the contents reached the platter, so
	// a power loss after the rename could otherwise surface an empty/partial
	// file — and for invites.yml that means a consumed invite reverting to
	// pending, re-releasing its token.
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	// fsync the directory so the rename entry itself is durable across power loss.
	return fsyncDir(dir)
}

// fsyncDir flushes a directory so a rename into it survives power loss.
func fsyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return err
	}
	return d.Close()
}

// randHex returns 16 random bytes as a 32-char lowercase hex string.
func randHex() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
