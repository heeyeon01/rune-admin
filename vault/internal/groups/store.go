// Package groups owns the group tree, the memberships that bind users
// to it, and the single RBAC judge (plan §6-D3: effective role / scope
// computation lives here and nowhere else).
//
// Storage mirrors internal/tokens: YAML files loaded once at startup
// into an in-memory structure behind a sync.RWMutex, persisted with a
// 100ms debounce via atomic rename.
package groups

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

// MaxTreeDepth caps the group tree height (root = depth 1). The load-time
// cycle validation walks at most this many parent hops (plan §6-D2).
const MaxTreeDepth = 8

// Limits carries the judge's configurable knobs (plan §5: top_k caps
// migrate to the 4-role model — read inherits the old member cap,
// write and above inherit the old admin cap).
type Limits struct {
	TopKRead  int
	TopKWrite int
}

// DefaultLimits returns the plan §5 defaults.
func DefaultLimits() Limits { return Limits{TopKRead: 10, TopKWrite: 50} }

type Store struct {
	mu          sync.RWMutex
	groups      map[string]*Group                 // keyed by group ID
	byName      map[string]*Group                 // keyed by unique name
	children    map[string][]string               // parent ID -> child IDs
	memberships map[string]map[string]*Membership // user email -> group ID -> membership
	orgAdmins   map[string]bool                   // org admin (Owner) emails — grant authority (plan §5, §6-D8)
	limits      Limits

	// validatePerson is the pluggable person-key contract; nil means the
	// default (validateUserEmail). Read without locking — see
	// SetPersonKeyValidator for the boot-time-only contract.
	validatePerson PersonKeyValidator

	groupsPath      string
	membershipsPath string

	now func() time.Time

	persistMu     sync.Mutex
	persistTimer  *time.Timer
	persistWG     sync.WaitGroup
	persistClosed bool
}

func NewStore() *Store {
	return &Store{
		groups:      make(map[string]*Group),
		byName:      make(map[string]*Group),
		children:    make(map[string][]string),
		memberships: make(map[string]map[string]*Membership),
		orgAdmins:   make(map[string]bool),
		limits:      DefaultLimits(),
		now:         func() time.Time { return time.Now().UTC() },
	}
}

// PersonKeyValidator checks a person key (the membership / judge user
// key) before it enters the store. The store treats the key as opaque:
// core deployments keep the default email contract, member deployments
// inject a member-UUID validator instead.
type PersonKeyValidator func(key string) error

// SetPersonKeyValidator replaces the person-key contract; nil restores
// the default (validateUserEmail). It must be called at boot, before
// LoadFromFiles and before any Grant/judge traffic — the validator is
// read without locking, so swapping it concurrently with use is unsafe.
func (s *Store) SetPersonKeyValidator(v PersonKeyValidator) {
	s.validatePerson = v
}

// validatePersonKey routes every person-key check (load, Grant,
// CanGrant) through the injected validator, defaulting to the email
// contract.
func (s *Store) validatePersonKey(key string) error {
	if s.validatePerson != nil {
		return s.validatePerson(key)
	}
	return validateUserEmail(key)
}

// SetOrgAdmins declares the organization admin(s) — the Owner identity
// that alone may grant/revoke (plan §5 grant rule, §6-D8). The plan
// mandates exactly one org admin; a set is accepted so the caller can
// wire it from config, but semantically it is one. Emails are the person
// key (plan §0, D2). In this M1 scope org admins are used for judgment
// only (CanGrant); they are not group memberships.
func (s *Store) SetOrgAdmins(emails ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.orgAdmins = make(map[string]bool, len(emails))
	for _, e := range emails {
		if e != "" {
			s.orgAdmins[e] = true
		}
	}
}

// IsOrgAdmin reports whether user is the organization admin (Owner).
func (s *Store) IsOrgAdmin(user string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.orgAdmins[user]
}

// SetLimits overrides the judge knobs. Zero fields keep their defaults.
func (s *Store) SetLimits(l Limits) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l.TopKRead > 0 {
		s.limits.TopKRead = l.TopKRead
	}
	if l.TopKWrite > 0 {
		s.limits.TopKWrite = l.TopKWrite
	}
}

// LoadFromFiles reads groups and memberships from YAML at startup.
// Missing files leave the store empty (a fresh vault has no groups).
// A cyclic or over-deep tree, an unknown parent reference, or a
// duplicate id/name fails the load — and with it, daemon startup.
// One case is fail-soft: a membership row referencing an unknown group
// is DROPPED with a warning instead of failing the load — the
// groups/memberships persist pair is not crash-atomic (see doPersist),
// and dropping the row only ever reduces access (fail-closed).
func (s *Store) LoadFromFiles(groupsPath, membershipsPath string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.groupsPath = groupsPath
	s.membershipsPath = membershipsPath

	// Groups
	if data, err := os.ReadFile(groupsPath); err == nil {
		var doc struct {
			Groups []Group `yaml:"groups"`
		}
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return fmt.Errorf("parse groups file %s: %w", groupsPath, err)
		}
		for i := range doc.Groups {
			g := doc.Groups[i]
			if g.ID == "" || g.Name == "" {
				return fmt.Errorf("groups file %s: entry %d missing id or name", groupsPath, i)
			}
			if _, dup := s.groups[g.ID]; dup {
				return fmt.Errorf("groups file %s: duplicate group id '%s'", groupsPath, g.ID)
			}
			if _, dup := s.byName[g.Name]; dup {
				return fmt.Errorf("groups file %s: %w", groupsPath, ErrDuplicateName{Name: g.Name})
			}
			cp := g
			s.groups[g.ID] = &cp
			s.byName[g.Name] = &cp
		}
		for id, g := range s.groups {
			if g.ParentID == "" {
				continue
			}
			if _, ok := s.groups[g.ParentID]; !ok {
				return fmt.Errorf("groups file %s: group '%s' references unknown parent '%s'", groupsPath, id, g.ParentID)
			}
			s.children[g.ParentID] = append(s.children[g.ParentID], id)
		}
		// Cycle + depth validation: visited-set walk up every parent
		// chain, capped at MaxTreeDepth hops (plan §6-D2).
		for id := range s.groups {
			if _, err := s.depthLocked(id); err != nil {
				return fmt.Errorf("groups file %s: %w", groupsPath, err)
			}
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read groups file %s: %w", groupsPath, err)
	}

	// Memberships
	if data, err := os.ReadFile(membershipsPath); err == nil {
		var doc struct {
			Memberships []Membership `yaml:"memberships"`
		}
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return fmt.Errorf("parse memberships file %s: %w", membershipsPath, err)
		}
		for i := range doc.Memberships {
			m := doc.Memberships[i]
			if m.GroupID == "" {
				return fmt.Errorf("memberships file %s: entry %d missing group_id", membershipsPath, i)
			}
			if err := s.validatePersonKey(m.User); err != nil {
				return fmt.Errorf("memberships file %s: entry %d: %w", membershipsPath, i, err)
			}
			if !m.Role.Valid() {
				return fmt.Errorf("memberships file %s: entry %d has invalid role %q", membershipsPath, i, string(m.Role))
			}
			if _, ok := s.groups[m.GroupID]; !ok {
				// Dangling row — the pair is written as two separate renames
				// (see doPersist), so a crash between them (e.g. after a
				// revoke+delete inside one debounce window) can strand a
				// membership whose group is already gone. Dropping it is
				// access-reducing (fail-closed); failing the load would wedge
				// daemon startup on a state no operator command can repair.
				fmt.Fprintf(os.Stderr, "groups: memberships file %s: entry %d references unknown group '%s' — dropping membership for user '%s'\n",
					membershipsPath, i, m.GroupID, m.User)
				continue
			}
			if s.memberships[m.User] == nil {
				s.memberships[m.User] = make(map[string]*Membership)
			}
			if _, dup := s.memberships[m.User][m.GroupID]; dup {
				return fmt.Errorf("memberships file %s: duplicate membership (user '%s', group '%s')", membershipsPath, m.User, m.GroupID)
			}
			cp := m
			s.memberships[m.User][m.GroupID] = &cp
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read memberships file %s: %w", membershipsPath, err)
	}

	return nil
}

// depthLocked returns the absolute depth of the group (root = 1),
// walking the parent chain with a visited set and a MaxTreeDepth cap.
func (s *Store) depthLocked(id string) (int, error) {
	visited := make(map[string]bool, MaxTreeDepth)
	depth := 0
	cur := id
	for cur != "" {
		if visited[cur] || depth >= MaxTreeDepth {
			return 0, ErrCycle{GroupID: id}
		}
		visited[cur] = true
		depth++
		g, ok := s.groups[cur]
		if !ok {
			return 0, ErrGroupNotFound{Ref: cur}
		}
		cur = g.ParentID
	}
	return depth, nil
}

// resolveLocked maps a group reference (immutable ID first, then unique
// display name) to the group. Names are enforced unique at create/rename,
// so the fallback is unambiguous.
func (s *Store) resolveLocked(ref string) (*Group, error) {
	if g, ok := s.groups[ref]; ok {
		return g, nil
	}
	if g, ok := s.byName[ref]; ok {
		return g, nil
	}
	return nil, ErrGroupNotFound{Ref: ref}
}

// ResolveGroup returns the group for an ID-or-name reference.
func (s *Store) ResolveGroup(ref string) (Group, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	g, err := s.resolveLocked(ref)
	if err != nil {
		return Group{}, err
	}
	return *g, nil
}

// validateUserEmail is the DEFAULT person-key contract: the membership /
// token key is an email (plan §0, D2 — "사람 이름표 = 이메일"). Member
// deployments inject a member-UUID validator via SetPersonKeyValidator
// instead — the store treats the key as opaque either way. The check
// is deliberately lightweight (non-empty, a single interior '@', no
// spaces) — full RFC validation is not the vault's job.
func validateUserEmail(user string) error {
	if strings.TrimSpace(user) == "" {
		return fmt.Errorf("user must not be empty")
	}
	at := strings.IndexByte(user, '@')
	if at <= 0 || at != strings.LastIndexByte(user, '@') || at == len(user)-1 {
		return fmt.Errorf("user %q must be an email address (the membership key is an email)", user)
	}
	if strings.ContainsAny(user, " \t\n") {
		return fmt.Errorf("user %q must not contain whitespace", user)
	}
	return nil
}

func validateGroupName(name string) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("group name must not be empty")
	}
	if strings.ContainsAny(name, "/\n") {
		return fmt.Errorf("group name %q must not contain '/' or newlines", name)
	}
	return nil
}

// CreateGroup adds a group under parentRef ("" = root). The ID is a
// freshly generated immutable UUID — this is the opaque tag value.
func (s *Store) CreateGroup(name, parentRef string) (Group, error) {
	if err := validateGroupName(name); err != nil {
		return Group{}, err
	}
	s.mu.Lock()
	if _, dup := s.byName[name]; dup {
		s.mu.Unlock()
		return Group{}, ErrDuplicateName{Name: name}
	}
	parentID := ""
	if parentRef != "" {
		parent, err := s.resolveLocked(parentRef)
		if err != nil {
			s.mu.Unlock()
			return Group{}, err
		}
		parentID = parent.ID
		pd, err := s.depthLocked(parentID)
		if err != nil {
			s.mu.Unlock()
			return Group{}, err
		}
		if pd+1 > MaxTreeDepth {
			s.mu.Unlock()
			return Group{}, fmt.Errorf("cannot create group '%s': tree depth would exceed %d", name, MaxTreeDepth)
		}
	}
	id, err := newGroupID()
	if err != nil {
		s.mu.Unlock()
		return Group{}, err
	}
	g := &Group{
		ID:        id,
		Name:      name,
		ParentID:  parentID,
		CreatedAt: s.now().Format(time.RFC3339),
	}
	s.groups[id] = g
	s.byName[name] = g
	if parentID != "" {
		s.children[parentID] = append(s.children[parentID], id)
	}
	s.mu.Unlock()
	s.schedulePersist()
	return *g, nil
}

// RenameGroup changes the display name only. The tag (ID) is immutable,
// so stored records are untouched by design (plan §6-D5).
func (s *Store) RenameGroup(ref, newName string) (Group, error) {
	if err := validateGroupName(newName); err != nil {
		return Group{}, err
	}
	s.mu.Lock()
	g, err := s.resolveLocked(ref)
	if err != nil {
		s.mu.Unlock()
		return Group{}, err
	}
	if other, dup := s.byName[newName]; dup && other.ID != g.ID {
		s.mu.Unlock()
		return Group{}, ErrDuplicateName{Name: newName}
	}
	delete(s.byName, g.Name)
	g.Name = newName
	s.byName[newName] = g
	out := *g
	s.mu.Unlock()
	s.schedulePersist()
	return out, nil
}

// DeleteGroup removes a group after the triple guard (plan §6-D7):
// no child groups, no memberships, no sole-tag records. stats may be
// nil — that refuses deletion fail-closed (guard c cannot be verified).
func (s *Store) DeleteGroup(ref string, stats TagStatsProvider) (Group, error) {
	s.mu.RLock()
	g0, err := s.resolveLocked(ref)
	if err != nil {
		s.mu.RUnlock()
		return Group{}, err
	}
	id := g0.ID
	// Local guards first — don't make a remote call for a group that is
	// already blocked by children or members.
	err = s.deleteCheckMembershipTreeLocked(id)
	s.mu.RUnlock()
	if err != nil {
		return Group{}, err
	}

	// Guard (c) is a remote call — never run it under the store lock.
	if err := soleTagGuard(id, stats); err != nil {
		return Group{}, err
	}

	s.mu.Lock()
	g, ok := s.groups[id]
	if !ok {
		s.mu.Unlock()
		return Group{}, ErrGroupNotFound{Ref: ref}
	}
	// Re-check the local guards under the write lock (a grant/create may
	// have landed between the read and the write section).
	if err := s.deleteCheckMembershipTreeLocked(id); err != nil {
		s.mu.Unlock()
		return Group{}, err
	}
	delete(s.byName, g.Name)
	delete(s.groups, id)
	delete(s.children, id)
	if g.ParentID != "" {
		sibs := s.children[g.ParentID]
		for i, c := range sibs {
			if c == id {
				s.children[g.ParentID] = append(sibs[:i], sibs[i+1:]...)
				break
			}
		}
	}
	out := *g
	s.mu.Unlock()
	s.schedulePersist()
	return out, nil
}

// Grant records (user, group, role). An existing membership for the same
// (user, group) is replaced — role changes are re-grants. The judge's
// grant rule (CanGrant) is NOT enforced here: the local admin socket is
// an operator surface with full power + audit (plan §6-D8, layer 1);
// grantedBy carries the audit identity ("local-admin:<actor>").
func (s *Store) Grant(user, groupRef string, role Role, grantedBy string) (Membership, error) {
	if err := s.validatePersonKey(user); err != nil {
		return Membership{}, err
	}
	if !role.Valid() {
		return Membership{}, fmt.Errorf("invalid group role %q (expected read|write|edit)", string(role))
	}
	s.mu.Lock()
	g, err := s.resolveLocked(groupRef)
	if err != nil {
		s.mu.Unlock()
		return Membership{}, err
	}
	m := &Membership{
		User:      user,
		GroupID:   g.ID,
		Role:      role,
		GrantedBy: grantedBy,
		GrantedAt: s.now().Format(time.RFC3339),
	}
	if s.memberships[user] == nil {
		s.memberships[user] = make(map[string]*Membership)
	}
	s.memberships[user][g.ID] = m
	out := *m
	s.mu.Unlock()
	s.schedulePersist()
	return out, nil
}

// Revoke removes the (user, group) membership. Returns false when no
// such membership exists. Effect is immediate: scope is recomputed per
// request (plan §5), so the next request no longer sees the group.
func (s *Store) Revoke(user, groupRef string) (bool, error) {
	s.mu.Lock()
	g, err := s.resolveLocked(groupRef)
	if err != nil {
		s.mu.Unlock()
		return false, err
	}
	byGroup, ok := s.memberships[user]
	if !ok {
		s.mu.Unlock()
		return false, nil
	}
	if _, ok := byGroup[g.ID]; !ok {
		s.mu.Unlock()
		return false, nil
	}
	delete(byGroup, g.ID)
	if len(byGroup) == 0 {
		delete(s.memberships, user)
	}
	s.mu.Unlock()
	s.schedulePersist()
	return true, nil
}

// RemoveUser drops every membership of user (token-revocation cleanup
// hook, plan §6-D2 consistency note). Returns the number removed.
func (s *Store) RemoveUser(user string) int {
	s.mu.Lock()
	byGroup, ok := s.memberships[user]
	if !ok {
		s.mu.Unlock()
		return 0
	}
	n := len(byGroup)
	delete(s.memberships, user)
	s.mu.Unlock()
	if n > 0 {
		s.schedulePersist()
	}
	return n
}

// ListGroups returns the tree in DFS order (parents before children,
// siblings by name) with absolute depth (root = 1).
func (s *Store) ListGroups() []GroupInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()

	roots := make([]string, 0)
	for id, g := range s.groups {
		if g.ParentID == "" {
			roots = append(roots, id)
		}
	}
	s.sortByNameLocked(roots)

	out := make([]GroupInfo, 0, len(s.groups))
	var walk func(id string, depth int)
	walk = func(id string, depth int) {
		g := s.groups[id]
		out = append(out, GroupInfo{
			ID: g.ID, Name: g.Name, ParentID: g.ParentID,
			CreatedAt: g.CreatedAt, Depth: depth,
		})
		kids := append([]string(nil), s.children[id]...)
		s.sortByNameLocked(kids)
		for _, c := range kids {
			walk(c, depth+1)
		}
	}
	for _, r := range roots {
		walk(r, 1)
	}
	return out
}

func (s *Store) sortByNameLocked(ids []string) {
	sort.Slice(ids, func(i, j int) bool {
		return s.groups[ids[i]].Name < s.groups[ids[j]].Name
	})
}

// ListMemberships returns all memberships sorted by user, then group name.
func (s *Store) ListMemberships() []Membership {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Membership, 0)
	for _, byGroup := range s.memberships {
		for _, m := range byGroup {
			out = append(out, *m)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].User != out[j].User {
			return out[i].User < out[j].User
		}
		gi, gj := s.groups[out[i].GroupID], s.groups[out[j].GroupID]
		ni, nj := out[i].GroupID, out[j].GroupID
		if gi != nil {
			ni = gi.Name
		}
		if gj != nil {
			nj = gj.Name
		}
		return ni < nj
	})
	return out
}

// ── persistence (mirrors internal/tokens/store.go) ──────────────────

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
	if s.persistClosed {
		return
	}
	if s.groupsPath == "" || s.membershipsPath == "" {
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
	groupsPath := s.groupsPath
	membershipsPath := s.membershipsPath

	ids := make([]string, 0, len(s.groups))
	for id := range s.groups {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	groupsDoc := struct {
		Groups []Group `yaml:"groups"`
	}{Groups: make([]Group, 0, len(ids))}
	for _, id := range ids {
		groupsDoc.Groups = append(groupsDoc.Groups, *s.groups[id])
	}

	members := make([]Membership, 0)
	for _, byGroup := range s.memberships {
		for _, m := range byGroup {
			members = append(members, *m)
		}
	}
	sort.Slice(members, func(i, j int) bool {
		if members[i].User != members[j].User {
			return members[i].User < members[j].User
		}
		return members[i].GroupID < members[j].GroupID
	})
	membersDoc := struct {
		Memberships []Membership `yaml:"memberships"`
	}{Memberships: members}
	s.mu.RUnlock()

	// Each file is renamed atomically, but the PAIR is not: a crash between
	// the two renames leaves them out of sync. Contract: groups first, so
	// the stale side is always memberships — and LoadFromFiles drops (never
	// trusts) membership rows whose group is missing.
	if err := atomicWriteYAML(groupsPath, groupsDoc); err != nil {
		fmt.Fprintf(os.Stderr, "groups: persist groups failed: %v\n", err)
	}
	if err := atomicWriteYAML(membershipsPath, membersDoc); err != nil {
		fmt.Fprintf(os.Stderr, "groups: persist memberships failed: %v\n", err)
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

// newGroupID returns a canonical UUIDv4 string from crypto/rand.
// Hand-rolled to keep the vault on stdlib-only direct dependencies.
func newGroupID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
