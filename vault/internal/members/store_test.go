package members

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
}

func strptr(s string) *string { return &s }

func TestAddAssignsUUIDAndRegisteredStatus(t *testing.T) {
	s := NewStore()
	m, err := s.Add("alice@corp.com", "Alice")
	if err != nil {
		t.Fatal(err)
	}
	if !isCanonicalUUID(m.ID) {
		t.Errorf("id %q is not a canonical UUID", m.ID)
	}
	if m.Status != StatusRegistered {
		t.Errorf("status = %q, want %q", m.Status, StatusRegistered)
	}
	if m.DisplayName != "Alice" || m.Email != "alice@corp.com" {
		t.Errorf("member = %+v", m)
	}
	if _, err := time.Parse(time.RFC3339, m.CreatedAt); err != nil {
		t.Errorf("created_at %q is not RFC3339: %v", m.CreatedAt, err)
	}
	if got, err := s.Get(m.ID); err != nil || got.ID != m.ID {
		t.Errorf("Get(id) = (%+v, %v)", got, err)
	}
	if got, err := s.GetByEmail("alice@corp.com"); err != nil || got.ID != m.ID {
		t.Errorf("GetByEmail = (%+v, %v)", got, err)
	}
}

func TestAddDuplicateEmailRejected(t *testing.T) {
	s := NewStore()
	if _, err := s.Add("bob@corp.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	_, err := s.Add("bob@corp.com", "Bob Two")
	if !errors.As(err, new(ErrDuplicateEmail)) {
		t.Errorf("duplicate email = %v, want ErrDuplicateEmail", err)
	}
}

func TestAddInvalidEmailRejected(t *testing.T) {
	s := NewStore()
	bad := []string{
		"plainname",   // no '@'
		"a@b@corp.com", // two '@'
		"al ice@corp.com", // whitespace
		"@corp.com",   // empty local part
		"alice@",      // empty domain
		"",            // empty
	}
	for _, e := range bad {
		if _, err := s.Add(e, "x"); !errors.As(err, new(ErrInvalidEmail)) {
			t.Errorf("Add(%q) err = %v, want ErrInvalidEmail", e, err)
		}
	}
}

func TestUpdateEmailMovesIndexAndFreesOldAddress(t *testing.T) {
	s := NewStore()
	m, _ := s.Add("old@corp.com", "C")
	updated, err := s.Update(m.ID, strptr("new@corp.com"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if updated.ID != m.ID {
		t.Errorf("Update changed ID: %s -> %s", m.ID, updated.ID)
	}
	if updated.Email != "new@corp.com" {
		t.Errorf("email = %q, want new@corp.com", updated.Email)
	}
	if _, err := s.GetByEmail("old@corp.com"); !errors.As(err, new(ErrMemberNotFound)) {
		t.Errorf("old email still resolves: %v", err)
	}
	if got, err := s.GetByEmail("new@corp.com"); err != nil || got.ID != m.ID {
		t.Errorf("new email resolve = (%+v, %v)", got, err)
	}
	// The freed old address may be reused by a new member.
	if _, err := s.Add("old@corp.com", "D"); err != nil {
		t.Errorf("reusing freed email failed: %v", err)
	}
	// Updating onto an address held by another member is a conflict.
	if _, err := s.Update(m.ID, strptr("old@corp.com"), nil, nil); !errors.As(err, new(ErrDuplicateEmail)) {
		t.Errorf("update onto taken email = %v, want ErrDuplicateEmail", err)
	}
}

func TestUpdateStatusDisabledIsSoftDelete(t *testing.T) {
	s := NewStore()
	m, _ := s.Add("e@corp.com", "E")
	if _, err := s.Update(m.ID, nil, nil, strptr(StatusDisabled)); err != nil {
		t.Fatal(err)
	}
	// Row is retained: Get still returns it, with the disabled status.
	got, err := s.Get(m.ID)
	if err != nil {
		t.Fatalf("disabled member should still be gettable: %v", err)
	}
	if got.Status != StatusDisabled {
		t.Errorf("status = %q, want disabled", got.Status)
	}
	list := s.List()
	if len(list) != 1 || list[0].Status != StatusDisabled {
		t.Errorf("List = %+v, want one disabled member", list)
	}
	// Restore is allowed (disabled -> active).
	if _, err := s.Update(m.ID, nil, nil, strptr(StatusActive)); err != nil {
		t.Errorf("restore disabled->active failed: %v", err)
	}
}

func TestUpdateInvalidStatusRejected(t *testing.T) {
	s := NewStore()
	m, _ := s.Add("f@corp.com", "F")
	// Unknown enum value.
	if _, err := s.Update(m.ID, nil, nil, strptr("bogus")); !errors.As(err, new(ErrInvalidStatus)) {
		t.Errorf("bogus status = %v, want ErrInvalidStatus", err)
	}
	// Forward lifecycle hops are not reachable via Update (PATCH): a fresh
	// member is "registered", and registered->active is not allowed here.
	if _, err := s.Update(m.ID, nil, nil, strptr(StatusActive)); !errors.As(err, new(ErrInvalidStatus)) {
		t.Errorf("registered->active via Update = %v, want ErrInvalidStatus", err)
	}
	// MarkInvited performs registered->invited.
	if err := s.MarkInvited(m.ID); err != nil {
		t.Errorf("MarkInvited = %v", err)
	}
	// invited->active is still not reachable via Update — it is owned by Activate.
	if _, err := s.Update(m.ID, nil, nil, strptr(StatusActive)); !errors.As(err, new(ErrInvalidStatus)) {
		t.Errorf("invited->active via Update = %v, want ErrInvalidStatus", err)
	}
	// Activate performs the invited->active transition.
	if err := s.Activate(m.ID); err != nil {
		t.Errorf("Activate = %v", err)
	}
	if got, _ := s.Get(m.ID); got.Status != StatusActive {
		t.Errorf("status after Activate = %q, want active", got.Status)
	}
}

func TestMarkInvitedIsIdempotentAndGated(t *testing.T) {
	s := NewStore()
	m, _ := s.Add("mi@corp.com", "MI")
	if got, _ := s.Get(m.ID); got.Status != StatusRegistered {
		t.Fatalf("fresh member status = %q, want registered", got.Status)
	}
	if err := s.MarkInvited(m.ID); err != nil {
		t.Fatalf("MarkInvited = %v", err)
	}
	if got, _ := s.Get(m.ID); got.Status != StatusInvited {
		t.Errorf("status after MarkInvited = %q, want invited", got.Status)
	}
	// Idempotent for an already-invited member.
	if err := s.MarkInvited(m.ID); err != nil {
		t.Errorf("MarkInvited (idempotent) = %v", err)
	}
	// An active member cannot be re-invited.
	if err := s.Activate(m.ID); err != nil {
		t.Fatalf("Activate = %v", err)
	}
	if err := s.MarkInvited(m.ID); !errors.As(err, new(ErrInvalidStatus)) {
		t.Errorf("MarkInvited(active) = %v, want ErrInvalidStatus", err)
	}
	// A missing id is ErrMemberNotFound.
	if err := s.MarkInvited("no-such-id"); !errors.As(err, new(ErrMemberNotFound)) {
		t.Errorf("MarkInvited(missing) = %v, want ErrMemberNotFound", err)
	}
}

func TestRemoveHardDeletesAndFreesEmail(t *testing.T) {
	s := NewStore()
	m, _ := s.Add("rm@corp.com", "RM")
	if err := s.Remove(m.ID); err != nil {
		t.Fatalf("Remove = %v", err)
	}
	if _, err := s.Get(m.ID); !errors.As(err, new(ErrMemberNotFound)) {
		t.Errorf("Get after Remove = %v, want ErrMemberNotFound", err)
	}
	// The email is freed (hard delete, not soft): it may be reused.
	if _, err := s.Add("rm@corp.com", "RM2"); err != nil {
		t.Errorf("re-add freed email = %v, want nil", err)
	}
	if err := s.Remove("no-such-id"); !errors.As(err, new(ErrMemberNotFound)) {
		t.Errorf("Remove(missing) = %v, want ErrMemberNotFound", err)
	}
}

func TestPersistAndReloadRoundtrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "members.yml")

	s := NewStore()
	if err := s.LoadFromFile(path); err != nil {
		t.Fatal(err)
	}
	m1, _ := s.Add("g@corp.com", "G")
	m2, _ := s.Add("h@corp.com", "H")
	if _, err := s.Update(m2.ID, nil, nil, strptr(StatusDisabled)); err != nil {
		t.Fatal(err)
	}
	s.Flush()
	s.Shutdown()

	s2 := NewStore()
	if err := s2.LoadFromFile(path); err != nil {
		t.Fatalf("reload: %v", err)
	}
	got1, err := s2.Get(m1.ID)
	if err != nil || got1.Email != "g@corp.com" || got1.Status != StatusRegistered {
		t.Errorf("reloaded m1 = (%+v, %v)", got1, err)
	}
	got2, err := s2.Get(m2.ID)
	if err != nil || got2.Status != StatusDisabled {
		t.Errorf("reloaded m2 = (%+v, %v)", got2, err)
	}
	if got1.CreatedAt != m1.CreatedAt {
		t.Errorf("created_at not preserved: %q -> %q", m1.CreatedAt, got1.CreatedAt)
	}
}

func TestLoadMissingFileIsEmpty(t *testing.T) {
	s := NewStore()
	if err := s.LoadFromFile(filepath.Join(t.TempDir(), "members.yml")); err != nil {
		t.Fatalf("missing file should load empty: %v", err)
	}
	if len(s.List()) != 0 {
		t.Errorf("store should be empty, got %+v", s.List())
	}
}

func TestLoadRejectsDuplicateKeys(t *testing.T) {
	t.Run("duplicate id", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "m.yml")
		writeFile(t, p, `members:
  - id: 11111111-1111-4111-8111-111111111111
    email: a@corp.com
    status: invited
    created_at: "2026-07-08T00:00:00Z"
  - id: 11111111-1111-4111-8111-111111111111
    email: b@corp.com
    status: invited
    created_at: "2026-07-08T00:00:00Z"
`)
		if err := NewStore().LoadFromFile(p); err == nil {
			t.Error("duplicate id should fail load")
		}
	})

	t.Run("duplicate email", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "m.yml")
		writeFile(t, p, `members:
  - id: 11111111-1111-4111-8111-111111111111
    email: dup@corp.com
    status: invited
    created_at: "2026-07-08T00:00:00Z"
  - id: 22222222-2222-4222-8222-222222222222
    email: dup@corp.com
    status: active
    created_at: "2026-07-08T00:00:00Z"
`)
		err := NewStore().LoadFromFile(p)
		if !errors.As(err, new(ErrDuplicateEmail)) {
			t.Errorf("duplicate email load = %v, want ErrDuplicateEmail", err)
		}
	})

	t.Run("bad status", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "m.yml")
		writeFile(t, p, `members:
  - id: 11111111-1111-4111-8111-111111111111
    email: a@corp.com
    status: zombie
    created_at: "2026-07-08T00:00:00Z"
`)
		if err := NewStore().LoadFromFile(p); err == nil || !strings.Contains(err.Error(), "status") {
			t.Errorf("bad status load = %v, want status error", err)
		}
	})

	t.Run("non-uuid id", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "m.yml")
		writeFile(t, p, `members:
  - id: not-a-uuid
    email: a@corp.com
    status: invited
    created_at: "2026-07-08T00:00:00Z"
`)
		if err := NewStore().LoadFromFile(p); err == nil {
			t.Error("non-uuid id should fail load")
		}
	})
}
