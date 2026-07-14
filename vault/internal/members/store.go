package members

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

const persistDebounce = 100 * time.Millisecond

// Store is the in-memory member registry with debounced YAML persistence.
// The struct skeleton mirrors internal/groups.Store: an RWMutex over the
// indexes, an injectable clock, and a debounce timer guarded by persistMu.
type Store struct {
	mu      sync.RWMutex
	byID    map[string]*Member // keyed by immutable UUID
	byEmail map[string]*Member // keyed by unique email (person key)

	path string

	now func() time.Time

	persistMu     sync.Mutex
	persistTimer  *time.Timer
	persistWG     sync.WaitGroup
	persistClosed bool
}

func NewStore() *Store {
	return &Store{
		byID:    make(map[string]*Member),
		byEmail: make(map[string]*Member),
		now:     func() time.Time { return time.Now().UTC() },
	}
}

// LoadFromFile reads the member registry from YAML at startup. A missing
// file leaves the store empty (a fresh vault has no members). A duplicate
// id/email, a malformed UUID, a bad status, or a non-email address fails the
// load — and with it, daemon startup.
func (s *Store) LoadFromFile(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.path = path

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read members file %s: %w", path, err)
	}
	var doc struct {
		Members []Member `yaml:"members"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse members file %s: %w", path, err)
	}
	for i := range doc.Members {
		m := doc.Members[i]
		if m.ID == "" {
			return fmt.Errorf("members file %s: entry %d missing id", path, i)
		}
		if err := ValidateID(m.ID); err != nil {
			return fmt.Errorf("members file %s: entry %d: %w", path, i, err)
		}
		if err := validateMemberEmail(m.Email); err != nil {
			return fmt.Errorf("members file %s: entry %d: %w", path, i, err)
		}
		if !validStatus(m.Status) {
			return fmt.Errorf("members file %s: entry %d has invalid status %q", path, i, m.Status)
		}
		if _, dup := s.byID[m.ID]; dup {
			return fmt.Errorf("members file %s: duplicate member id '%s'", path, m.ID)
		}
		if _, dup := s.byEmail[m.Email]; dup {
			return fmt.Errorf("members file %s: %w", path, ErrDuplicateEmail{Email: m.Email})
		}
		cp := m
		s.byID[m.ID] = &cp
		s.byEmail[m.Email] = &cp
	}
	return nil
}

// Add registers a new member with status "registered" — the lifecycle entry
// state, before any invite envelope is issued. The email must be unique and
// pass the person-key check; the id is a fresh immutable UUIDv4. Advancing to
// "invited" is a separate step (MarkInvited) driven by invite issuance.
func (s *Store) Add(email, displayName string) (*Member, error) {
	if err := validateMemberEmail(email); err != nil {
		return nil, ErrInvalidEmail{Email: email}
	}
	s.mu.Lock()
	if _, dup := s.byEmail[email]; dup {
		s.mu.Unlock()
		return nil, ErrDuplicateEmail{Email: email}
	}
	id, err := newMemberID()
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	m := &Member{
		ID:          id,
		Email:       email,
		DisplayName: displayName,
		Status:      StatusRegistered,
		CreatedAt:   s.now().Format(time.RFC3339),
	}
	s.byID[id] = m
	s.byEmail[email] = m
	out := *m
	s.mu.Unlock()
	s.schedulePersist()
	return &out, nil
}

// Get returns a copy of the member with the given id.
func (s *Store) Get(id string) (*Member, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.byID[id]
	if !ok {
		return nil, ErrMemberNotFound{Ref: id}
	}
	out := *m
	return &out, nil
}

// StatusByEmail returns the status of the member whose email (the unique
// person key) matches, with ok=false when no registry row exists for it —
// e.g. the owner or a CLI-issued service token whose user is not a member.
// It is the narrow lookup the dataplane member-status gate uses on every
// token-validated request, hence a bare RLock read and no copy-out.
func (s *Store) StatusByEmail(email string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.byEmail[email]
	if !ok {
		return "", false
	}
	return m.Status, true
}

// LookupByEmail returns the immutable member id and status for the member
// whose email (the unique person key) matches, with ok=false when no registry
// row exists. It is the ONE registry hit the dataplane makes per
// token-validated request: the member-status gate consumes status and the
// groups-judge key resolution consumes id (token email → member UUID), so a
// bare RLock read and no copy-out, like StatusByEmail.
func (s *Store) LookupByEmail(email string) (id, status string, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.byEmail[email]
	if !ok {
		return "", "", false
	}
	return m.ID, m.Status, true
}

// GetByEmail returns a copy of the member with the given email.
func (s *Store) GetByEmail(email string) (*Member, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.byEmail[email]
	if !ok {
		return nil, ErrMemberNotFound{Ref: email}
	}
	out := *m
	return &out, nil
}

// List returns all members sorted by CreatedAt then ID (copy-out).
func (s *Store) List() []Member {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Member, 0, len(s.byID))
	for _, m := range s.byID {
		out = append(out, *m)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Update applies a partial (PATCH) change to a member's mutable attributes. A
// nil pointer leaves that field untouched. Email is NOT among the updatable
// fields — it is fixed at Add() time, because tokens are keyed by it and it is
// the join key to the member id (the group-membership key), so there is
// deliberately no way to express an email change here.
// All preconditions (status enum + transition) are checked before any mutation,
// so a rejected field leaves the record fully unchanged.
func (s *Store) Update(id string, displayName, status *string) (*Member, error) {
	if status != nil && !validStatus(*status) {
		return nil, ErrInvalidStatus{Status: *status}
	}
	s.mu.Lock()
	m, ok := s.byID[id]
	if !ok {
		s.mu.Unlock()
		return nil, ErrMemberNotFound{Ref: id}
	}
	// Pre-validate the status transition before mutating.
	if status != nil && !m.allowedStatusTransition(*status) {
		s.mu.Unlock()
		return nil, ErrInvalidStatus{Status: *status}
	}
	// All checks passed — apply.
	if displayName != nil {
		m.DisplayName = *displayName
	}
	if status != nil && *status != m.Status {
		// Restore-to-prior-status bookkeeping: entering disabled records the
		// prior status; leaving it (only reachable toward that recorded
		// status) clears the marker. A disabled→disabled no-op is excluded
		// above so it cannot overwrite the marker with "disabled".
		if *status == StatusDisabled {
			m.DisabledFrom = m.Status
		} else {
			m.DisabledFrom = ""
		}
		m.Status = *status
	}
	out := *m
	s.mu.Unlock()
	s.schedulePersist()
	return &out, nil
}

// Activate transitions an invited member to active — the invite-accept hook
// (a successful invites.Unwrap flags the member here). It is idempotent for
// an already-active member; a disabled member cannot be activated this way.
func (s *Store) Activate(id string) error {
	s.mu.Lock()
	m, ok := s.byID[id]
	if !ok {
		s.mu.Unlock()
		return ErrMemberNotFound{Ref: id}
	}
	if m.Status == StatusActive {
		s.mu.Unlock()
		return nil
	}
	if m.Status != StatusInvited {
		s.mu.Unlock()
		return ErrInvalidStatus{Status: StatusActive}
	}
	m.Status = StatusActive
	s.mu.Unlock()
	s.schedulePersist()
	return nil
}

// MarkInvited advances a registered member to invited — the invite-issue hook
// (the caller flips the member here once its invite envelope is durably on
// disk, so the member state only ever reflects a real, persisted invite). It
// is idempotent for an already-invited member; an active or disabled member
// cannot be (re-)invited this way and is rejected.
func (s *Store) MarkInvited(id string) error {
	s.mu.Lock()
	m, ok := s.byID[id]
	if !ok {
		s.mu.Unlock()
		return ErrMemberNotFound{Ref: id}
	}
	if m.Status == StatusInvited {
		s.mu.Unlock()
		return nil
	}
	if m.Status != StatusRegistered {
		s.mu.Unlock()
		return ErrInvalidStatus{Status: StatusInvited}
	}
	m.Status = StatusInvited
	s.mu.Unlock()
	s.schedulePersist()
	return nil
}

// Remove hard-deletes a member from both indexes. It exists for the atomic
// register+grant rollback: if the group grant fails, the just-created member
// must leave no trace (a soft-delete would strand a "disabled" ghost and keep
// the email reserved). A missing id is ErrMemberNotFound.
func (s *Store) Remove(id string) error {
	s.mu.Lock()
	m, ok := s.byID[id]
	if !ok {
		s.mu.Unlock()
		return ErrMemberNotFound{Ref: id}
	}
	delete(s.byID, id)
	delete(s.byEmail, m.Email)
	s.mu.Unlock()
	s.schedulePersist()
	return nil
}

// validateMemberEmail enforces the person-key contract, replicating the rule
// internal/groups.validateUserEmail applies to its membership key: non-empty,
// a single interior '@', no whitespace. Full RFC validation is not the
// vault's job.
func validateMemberEmail(email string) error {
	if strings.TrimSpace(email) == "" {
		return fmt.Errorf("email must not be empty")
	}
	at := strings.IndexByte(email, '@')
	if at <= 0 || at != strings.LastIndexByte(email, '@') || at == len(email)-1 {
		return fmt.Errorf("email %q must be an address with a single interior '@'", email)
	}
	if strings.ContainsAny(email, " \t\n") {
		return fmt.Errorf("email %q must not contain whitespace", email)
	}
	return nil
}

// ── persistence (mirrors internal/groups/store.go) ──────────────────

// Shutdown cancels any pending persist and waits for in-flight writes.
func (s *Store) Shutdown() {
	s.persistMu.Lock()
	s.persistClosed = true
	if s.persistTimer != nil {
		s.persistTimer.Stop()
		s.persistTimer = nil
	}
	s.persistMu.Unlock()
	s.persistWG.Wait()
}

// Flush forces any pending debounced persist to run synchronously.
func (s *Store) Flush() {
	s.persistMu.Lock()
	pending := false
	if s.persistTimer != nil {
		if s.persistTimer.Stop() {
			pending = true
		}
		s.persistTimer = nil
	}
	s.persistMu.Unlock()
	if pending {
		s.doPersist()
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
		closed := s.persistClosed
		s.persistMu.Unlock()
		if closed {
			return
		}
		s.doPersist()
	})
}

func (s *Store) doPersist() {
	s.persistWG.Add(1)
	defer s.persistWG.Done()

	s.mu.RLock()
	path := s.path
	ids := make([]string, 0, len(s.byID))
	for id := range s.byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	doc := struct {
		Members []Member `yaml:"members"`
	}{Members: make([]Member, 0, len(ids))}
	for _, id := range ids {
		doc.Members = append(doc.Members, *s.byID[id])
	}
	s.mu.RUnlock()

	if err := atomicWriteYAML(path, doc); err != nil {
		fmt.Fprintf(os.Stderr, "members: persist failed: %v\n", err)
	}
}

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
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, path)
}

// newMemberID returns a canonical UUIDv4 string from crypto/rand. Hand-rolled
// to keep the vault on stdlib-only direct dependencies (same as groups).
func newMemberID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// ValidateID enforces the member-id format contract: a canonical UUIDv4-style
// 8-4-4-4-12 lowercase-hex string (the shape newMemberID emits). It is a pure
// format check with no store state, so member deployments can inject it as
// the groups person-key validator at boot, before any store loads.
func ValidateID(id string) error {
	if !isCanonicalUUID(id) {
		return fmt.Errorf("member id %q is not a canonical UUID", id)
	}
	return nil
}

// isCanonicalUUID reports whether s is a canonical 8-4-4-4-12 lowercase-hex
// UUID string (the shape newMemberID emits).
func isCanonicalUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
				return false
			}
		}
	}
	return true
}
