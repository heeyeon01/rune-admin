package groups

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
}

func TestCreateGroupBasics(t *testing.T) {
	s := NewStore()
	g, err := s.CreateGroup("hq", "")
	if err != nil {
		t.Fatal(err)
	}
	if g.ID == "" || g.CreatedAt == "" {
		t.Errorf("group missing id/created_at: %+v", g)
	}
	if len(g.ID) != 36 || strings.Count(g.ID, "-") != 4 {
		t.Errorf("id %q is not a canonical UUID", g.ID)
	}
	if _, err := s.CreateGroup("hq", ""); !errors.As(err, new(ErrDuplicateName)) {
		t.Errorf("duplicate name = %v, want ErrDuplicateName", err)
	}
	if _, err := s.CreateGroup("", ""); err == nil {
		t.Error("empty name should be rejected")
	}
	if _, err := s.CreateGroup("a/b", ""); err == nil {
		t.Error("name with '/' should be rejected")
	}
	if _, err := s.CreateGroup("orphan", "no-such-parent"); !errors.As(err, new(ErrGroupNotFound)) {
		t.Error("unknown parent should be ErrGroupNotFound")
	}
	if byID, err := s.ResolveGroup(g.ID); err != nil || byID.ID != g.ID {
		t.Errorf("ResolveGroup(id) = (%+v, %v)", byID, err)
	}
	if byName, err := s.ResolveGroup("hq"); err != nil || byName.ID != g.ID {
		t.Errorf("ResolveGroup(name) = (%+v, %v)", byName, err)
	}
}

func TestCreateGroupDepthCap(t *testing.T) {
	s := NewStore()
	parent := ""
	for i := 1; i <= MaxTreeDepth; i++ {
		g, err := s.CreateGroup(fmt.Sprintf("g%d", i), parent)
		if err != nil {
			t.Fatalf("create depth %d: %v", i, err)
		}
		parent = g.ID
	}
	if _, err := s.CreateGroup("too-deep", parent); err == nil {
		t.Errorf("creating at depth %d should be rejected", MaxTreeDepth+1)
	}
}

func TestRenameKeepsImmutableID(t *testing.T) {
	s := NewStore()
	g, _ := s.CreateGroup("old-name", "")
	if _, err := s.CreateGroup("taken", ""); err != nil {
		t.Fatal(err)
	}
	renamed, err := s.RenameGroup("old-name", "new-name")
	if err != nil {
		t.Fatal(err)
	}
	if renamed.ID != g.ID {
		t.Errorf("rename changed ID: %s -> %s", g.ID, renamed.ID)
	}
	if _, err := s.ResolveGroup("old-name"); err == nil {
		t.Error("old name still resolves")
	}
	if got, err := s.ResolveGroup("new-name"); err != nil || got.ID != g.ID {
		t.Errorf("new name resolve = (%+v, %v)", got, err)
	}
	if _, err := s.RenameGroup("new-name", "taken"); !errors.As(err, new(ErrDuplicateName)) {
		t.Errorf("rename to taken name = %v, want ErrDuplicateName", err)
	}
	if _, err := s.RenameGroup("new-name", "new-name"); err != nil {
		t.Errorf("rename to same name = %v, want nil", err)
	}
}

func TestGrantRevokeAndAuditFields(t *testing.T) {
	s := NewStore()
	g, _ := s.CreateGroup("hq", "")

	m, err := s.Grant("alice@corp.com", g.ID, RoleWrite, "local-admin:heeyeon")
	if err != nil {
		t.Fatal(err)
	}
	if m.GrantedBy != "local-admin:heeyeon" || m.GrantedAt == "" {
		t.Errorf("audit fields missing: %+v", m)
	}

	// Re-grant replaces the role (upsert, still one membership row).
	if _, err := s.Grant("alice@corp.com", g.ID, RoleEdit, "local-admin:heeyeon"); err != nil {
		t.Fatal(err)
	}
	all := s.ListMemberships()
	if len(all) != 1 || all[0].Role != RoleEdit {
		t.Errorf("memberships after re-grant = %+v", all)
	}

	if _, err := s.Grant("alice@corp.com", g.ID, Role("boss"), "x"); err == nil {
		t.Error("invalid role should be rejected")
	}
	if _, err := s.Grant("not-an-email", g.ID, RoleRead, "x"); err == nil {
		t.Error("non-email user should be rejected (key is an email)")
	}
	if _, err := s.Grant("bob@corp.com", "no-group", RoleRead, "x"); !errors.As(err, new(ErrGroupNotFound)) {
		t.Error("grant on unknown group should be ErrGroupNotFound")
	}

	ok, err := s.Revoke("alice@corp.com", g.ID)
	if err != nil || !ok {
		t.Fatalf("Revoke = (%v, %v)", ok, err)
	}
	ok, err = s.Revoke("alice@corp.com", g.ID)
	if err != nil || ok {
		t.Errorf("second Revoke = (%v, %v), want (false, nil)", ok, err)
	}
}

func TestRemoveUser(t *testing.T) {
	s := NewStore()
	a, _ := s.CreateGroup("a", "")
	b, _ := s.CreateGroup("b", "")
	if _, err := s.Grant("u@corp.com", a.ID, RoleRead, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Grant("u@corp.com", b.ID, RoleWrite, "x"); err != nil {
		t.Fatal(err)
	}
	if n := s.RemoveUser("u@corp.com"); n != 2 {
		t.Errorf("RemoveUser = %d, want 2", n)
	}
	if n := s.RemoveUser("u@corp.com"); n != 0 {
		t.Errorf("RemoveUser again = %d, want 0", n)
	}
	if got := s.ListMemberships(); len(got) != 0 {
		t.Errorf("memberships after RemoveUser = %+v", got)
	}
}

func TestListGroupsTreeOrderAndDepth(t *testing.T) {
	s, hq, dev, search := testTree(t)
	infos := s.ListGroups()
	if len(infos) != 3 {
		t.Fatalf("ListGroups len = %d", len(infos))
	}
	want := []struct {
		id    string
		depth int
	}{{hq.ID, 1}, {dev.ID, 2}, {search.ID, 3}}
	for i, w := range want {
		if infos[i].ID != w.id || infos[i].Depth != w.depth {
			t.Errorf("ListGroups[%d] = %+v, want id=%s depth=%d", i, infos[i], w.id, w.depth)
		}
	}
}

func TestPersistAndReloadRoundtrip(t *testing.T) {
	dir := t.TempDir()
	gp := filepath.Join(dir, "groups.yml")
	mp := filepath.Join(dir, "memberships.yml")

	s := NewStore()
	if err := s.LoadFromFiles(gp, mp); err != nil {
		t.Fatal(err)
	}
	hq, _ := s.CreateGroup("hq", "")
	dev, _ := s.CreateGroup("dev-team", hq.ID)
	if _, err := s.Grant("jisoo@corp.com", hq.ID, RoleWrite, "local-admin:heeyeon"); err != nil {
		t.Fatal(err)
	}
	s.Flush()
	s.Shutdown()

	s2 := NewStore()
	if err := s2.LoadFromFiles(gp, mp); err != nil {
		t.Fatalf("reload: %v", err)
	}
	g, err := s2.ResolveGroup("dev-team")
	if err != nil || g.ID != dev.ID || g.ParentID != hq.ID {
		t.Errorf("reloaded dev-team = (%+v, %v)", g, err)
	}
	ms := s2.ListMemberships()
	if len(ms) != 1 || ms[0].User != "jisoo@corp.com" || ms[0].Role != RoleWrite || ms[0].GrantedBy != "local-admin:heeyeon" {
		t.Errorf("reloaded memberships = %+v", ms)
	}
	if r, ok := s2.EffectiveRole("jisoo@corp.com", dev.ID); !ok || r != RoleWrite {
		t.Errorf("EffectiveRole after reload = (%q, %v)", r, ok)
	}
}

func TestLoadMissingFilesIsEmpty(t *testing.T) {
	dir := t.TempDir()
	s := NewStore()
	if err := s.LoadFromFiles(filepath.Join(dir, "groups.yml"), filepath.Join(dir, "memberships.yml")); err != nil {
		t.Fatalf("missing files should load empty: %v", err)
	}
	if got := s.ListGroups(); len(got) != 0 {
		t.Errorf("groups = %+v, want empty", got)
	}
}

func TestLoadRejectsCycle(t *testing.T) {
	dir := t.TempDir()
	gp := filepath.Join(dir, "groups.yml")
	writeFile(t, gp, `groups:
  - id: aaaa
    name: a
    parent_id: bbbb
    created_at: "2026-07-06T00:00:00Z"
  - id: bbbb
    name: b
    parent_id: aaaa
    created_at: "2026-07-06T00:00:00Z"
`)
	if err := NewStore().LoadFromFiles(gp, filepath.Join(dir, "m.yml")); !errors.As(err, new(ErrCycle)) {
		t.Errorf("cyclic load = %v, want ErrCycle (startup must fail)", err)
	}
}

func TestLoadRejectsOverDeepChain(t *testing.T) {
	dir := t.TempDir()
	gp := filepath.Join(dir, "groups.yml")
	var b strings.Builder
	b.WriteString("groups:\n")
	for i := 1; i <= MaxTreeDepth+1; i++ {
		fmt.Fprintf(&b, "  - id: id%d\n    name: g%d\n    created_at: \"2026-07-06T00:00:00Z\"\n", i, i)
		if i > 1 {
			fmt.Fprintf(&b, "    parent_id: id%d\n", i-1)
		}
	}
	writeFile(t, gp, b.String())
	if err := NewStore().LoadFromFiles(gp, filepath.Join(dir, "m.yml")); !errors.As(err, new(ErrCycle)) {
		t.Errorf("over-deep load = %v, want ErrCycle", err)
	}
}

func TestLoadRejectsBadReferences(t *testing.T) {
	dir := t.TempDir()

	t.Run("duplicate id", func(t *testing.T) {
		gp := filepath.Join(dir, "gdup.yml")
		writeFile(t, gp, `groups:
  - id: aaaa
    name: a
    created_at: "2026-07-06T00:00:00Z"
  - id: aaaa
    name: b
    created_at: "2026-07-06T00:00:00Z"
`)
		if err := NewStore().LoadFromFiles(gp, filepath.Join(dir, "m.yml")); err == nil {
			t.Error("duplicate id should fail load")
		}
	})

	t.Run("invalid role", func(t *testing.T) {
		gp := filepath.Join(dir, "g4.yml")
		mp := filepath.Join(dir, "m4.yml")
		writeFile(t, gp, "groups:\n  - id: aaaa\n    name: a\n    created_at: \"2026-07-06T00:00:00Z\"\n")
		writeFile(t, mp, "memberships:\n  - user: u@corp.com\n    group_id: aaaa\n    role: superuser\n    granted_by: x\n    granted_at: \"2026-07-06T00:00:00Z\"\n")
		if err := NewStore().LoadFromFiles(gp, mp); err == nil {
			t.Error("invalid role should fail load")
		}
	})

	t.Run("non-email membership user", func(t *testing.T) {
		gp := filepath.Join(dir, "g5.yml")
		mp := filepath.Join(dir, "m5.yml")
		writeFile(t, gp, "groups:\n  - id: aaaa\n    name: a\n    created_at: \"2026-07-06T00:00:00Z\"\n")
		writeFile(t, mp, "memberships:\n  - user: plainname\n    group_id: aaaa\n    role: read\n    granted_by: x\n    granted_at: \"2026-07-06T00:00:00Z\"\n")
		if err := NewStore().LoadFromFiles(gp, mp); err == nil {
			t.Error("non-email membership user should fail load (key is an email)")
		}
	})
}

// TestLoadDropsDanglingMembership — crash-consistency tolerance for the
// two-file persist pair (see doPersist): a membership row referencing a
// group that no longer exists (crash between the groups and memberships
// renames after a delete) must be dropped — access-reducing, fail-closed —
// instead of failing the load and wedging daemon startup.
func TestLoadDropsDanglingMembership(t *testing.T) {
	dir := t.TempDir()
	gp := filepath.Join(dir, "groups.yml")
	mp := filepath.Join(dir, "memberships.yml")
	writeFile(t, gp, "groups:\n  - id: aaaa\n    name: a\n    created_at: \"2026-07-06T00:00:00Z\"\n")
	writeFile(t, mp, `memberships:
  - user: keep@corp.com
    group_id: aaaa
    role: read
    granted_by: x
    granted_at: "2026-07-06T00:00:00Z"
  - user: dangling@corp.com
    group_id: deleted-group
    role: edit
    granted_by: x
    granted_at: "2026-07-06T00:00:00Z"
`)
	s := NewStore()
	if err := s.LoadFromFiles(gp, mp); err != nil {
		t.Fatalf("load with dangling membership must succeed (operator boot wedge): %v", err)
	}
	ms := s.ListMemberships()
	if len(ms) != 1 || ms[0].User != "keep@corp.com" || ms[0].GroupID != "aaaa" {
		t.Errorf("memberships after load = %+v, want only keep@corp.com on aaaa", ms)
	}
	if got := s.RecallScope("dangling@corp.com"); len(got) != 0 {
		t.Errorf("dangling user's recall scope = %v, want empty (dropped, not granted)", got)
	}
}

func TestDeleteGroupUpdatesParentChildren(t *testing.T) {
	s, hq, dev, search := testTree(t)
	stats := &stubStats{m: map[string]TagStat{}}
	if _, err := s.DeleteGroup(search.ID, stats); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteGroup(dev.ID, stats); err != nil {
		t.Fatalf("delete dev after child removed: %v", err)
	}
	if _, err := s.DeleteGroup(hq.ID, stats); err != nil {
		t.Fatalf("delete hq after subtree removed: %v", err)
	}
	if got := s.ListGroups(); len(got) != 0 {
		t.Errorf("groups after full teardown = %+v", got)
	}
}

// fakeMemberKeyValidator stands in for the member-UUID validator that
// member deployments inject at boot. It is defined here on purpose —
// the groups package (and its tests) must not import members; the store
// only ever sees an opaque key plus a validator.
func fakeMemberKeyValidator(key string) error {
	if !strings.HasPrefix(key, "member-") {
		return fmt.Errorf("person key %q is not a member key", key)
	}
	return nil
}

// TestPersonKeyValidatorDefault pins the default contract in BOTH
// directions: an email passes and a member UUID fails, on Grant and on
// the CanGrant judge alike. Core deployments rely on this staying
// unchanged (the validator seam exists for the member-invite branch).
func TestPersonKeyValidatorDefault(t *testing.T) {
	const memberUUID = "6f1d0e3a-1b2c-4d5e-8f90-a1b2c3d4e5f6"
	s := NewStore()
	g, _ := s.CreateGroup("hq", "")
	if _, err := s.Grant("alice@corp.com", g.ID, RoleRead, "x"); err != nil {
		t.Errorf("default validator rejected an email: %v", err)
	}
	if _, err := s.Grant(memberUUID, g.ID, RoleRead, "x"); err == nil {
		t.Error("default validator accepted a member UUID (key must be an email)")
	}
	s.SetOrgAdmins("owner@corp.com")
	if err := s.CanGrant("owner@corp.com", "bob@corp.com", g.ID, RoleRead); err != nil {
		t.Errorf("CanGrant on an email target = %v, want nil", err)
	}
	if err := s.CanGrant("owner@corp.com", memberUUID, g.ID, RoleRead); err == nil {
		t.Error("CanGrant accepted a member UUID target under the default validator")
	}
}

// TestPersonKeyValidatorInjected — with an injected validator the store
// accepts exactly what the validator accepts and refuses what it
// refuses; SetPersonKeyValidator(nil) restores the email default.
func TestPersonKeyValidatorInjected(t *testing.T) {
	s := NewStore()
	s.SetPersonKeyValidator(fakeMemberKeyValidator)
	g, _ := s.CreateGroup("hq", "")
	if _, err := s.Grant("member-42", g.ID, RoleRead, "x"); err != nil {
		t.Errorf("injected validator rejected its own key: %v", err)
	}
	if _, err := s.Grant("alice@corp.com", g.ID, RoleRead, "x"); err == nil {
		t.Error("injected validator should refuse an email key")
	}
	s.SetOrgAdmins("owner@corp.com")
	if err := s.CanGrant("owner@corp.com", "member-42", g.ID, RoleRead); err != nil {
		t.Errorf("CanGrant with injected validator = %v, want nil", err)
	}
	if err := s.CanGrant("owner@corp.com", "bob@corp.com", g.ID, RoleRead); err == nil {
		t.Error("CanGrant should refuse an email target under the injected validator")
	}

	// nil restores the default contract, both directions again.
	s.SetPersonKeyValidator(nil)
	if _, err := s.Grant("alice@corp.com", g.ID, RoleWrite, "x"); err != nil {
		t.Errorf("default not restored — email rejected: %v", err)
	}
	if _, err := s.Grant("member-43", g.ID, RoleWrite, "x"); err == nil {
		t.Error("default not restored — member key still accepted")
	}
}

// TestLoadFromFilesUsesPersonKeyValidator — the load-time check runs
// through the same validator: a row the active validator refuses fails
// the load (daemon does not boot — greenfield-only, spec appendix B#10),
// a row it accepts loads.
func TestLoadFromFilesUsesPersonKeyValidator(t *testing.T) {
	dir := t.TempDir()
	gp := filepath.Join(dir, "groups.yml")
	writeFile(t, gp, "groups:\n  - id: aaaa\n    name: a\n    created_at: \"2026-07-06T00:00:00Z\"\n")
	memberRow := filepath.Join(dir, "m-member.yml")
	writeFile(t, memberRow, "memberships:\n  - user: member-42\n    group_id: aaaa\n    role: read\n    granted_by: x\n    granted_at: \"2026-07-06T00:00:00Z\"\n")
	emailRow := filepath.Join(dir, "m-email.yml")
	writeFile(t, emailRow, "memberships:\n  - user: alice@corp.com\n    group_id: aaaa\n    role: read\n    granted_by: x\n    granted_at: \"2026-07-06T00:00:00Z\"\n")

	// Default (email) contract: refuses the member-key row, loads the email row.
	if err := NewStore().LoadFromFiles(gp, memberRow); err == nil {
		t.Error("default validator should refuse a member-key row (load must fail)")
	}
	if err := NewStore().LoadFromFiles(gp, emailRow); err != nil {
		t.Errorf("default validator should load the email row: %v", err)
	}

	// Injected contract: mirror image.
	s := NewStore()
	s.SetPersonKeyValidator(fakeMemberKeyValidator)
	if err := s.LoadFromFiles(gp, memberRow); err != nil {
		t.Fatalf("injected validator should load the member-key row: %v", err)
	}
	if ms := s.ListMemberships(); len(ms) != 1 || ms[0].User != "member-42" {
		t.Errorf("memberships = %+v, want only member-42", ms)
	}
	s2 := NewStore()
	s2.SetPersonKeyValidator(fakeMemberKeyValidator)
	if err := s2.LoadFromFiles(gp, emailRow); err == nil {
		t.Error("injected validator should refuse an email row (load must fail)")
	}
}

func TestParseRole(t *testing.T) {
	for _, good := range []string{"read", "write", "edit"} {
		if _, err := ParseRole(good); err != nil {
			t.Errorf("ParseRole(%s) = %v", good, err)
		}
	}
	// "admin" is no longer a group role (single org-wide Owner instead).
	for _, bad := range []string{"", "admin", "Admin", "member", "owner"} {
		if _, err := ParseRole(bad); err == nil {
			t.Errorf("ParseRole(%q) should fail", bad)
		}
	}
	if !RoleEdit.AtLeast(RoleRead) || RoleRead.AtLeast(RoleWrite) {
		t.Error("role ordering broken")
	}
	if Role("bogus").AtLeast(RoleRead) {
		t.Error("unknown role must never be AtLeast anything")
	}
}
