package server

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/CryptoLabInc/rune-admin/vault/internal/groups"
	"github.com/CryptoLabInc/rune-admin/vault/internal/invites"
	"github.com/CryptoLabInc/rune-admin/vault/internal/members"
	"github.com/CryptoLabInc/rune-admin/vault/internal/tokens"
	pb "github.com/CryptoLabInc/rune-admin/vault/pkg/vaultpb"
)

// Tests for the RBAC/invite RPCs grafted onto the ciphertext vault
// (GetPermissions, LookupWrap, Unwrap). The harness reuses newTestVault from
// grpc_test.go and wires the group / invite / member stores via the setters,
// so the ciphertext engine is left nil — none of these RPCs touch it.

const testInviteToken = "evt_00000000000000000000000000000000"

// newRedemptionHarness wires a gRPC server with temp-file-backed member and
// invite stores (Issue/Unwrap persist synchronously, so the stores need real
// paths), and issues one invite for kim@example.com with the given TTL. It
// returns the issued clear bundle for the tests to redeem.
func newRedemptionHarness(t *testing.T, ttl time.Duration) (*VaultGRPC, *invites.Store, *members.Store, *invites.ClearBundle) {
	t.Helper()
	dir := t.TempDir()
	ms := members.NewStore()
	if err := ms.LoadFromFile(filepath.Join(dir, "members.yml")); err != nil {
		t.Fatal(err)
	}
	is := invites.NewStore()
	if err := is.LoadFromFile(filepath.Join(dir, "invites.yml")); err != nil {
		t.Fatal(err)
	}
	m, err := ms.Add("kim@example.com", "Kim")
	if err != nil {
		t.Fatal(err)
	}
	b, err := is.Issue(invites.IssueParams{
		MemberID:     m.ID,
		Email:        m.Email,
		Role:         "member",
		TokenValue:   testInviteToken,
		CreationPath: inviteCreationPath,
		TTL:          ttl,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ms.MarkInvited(m.ID); err != nil {
		t.Fatal(err)
	}
	v := newTestVault(t)
	v.SetMemberDirectory(ms)
	v.SetInviteRedemption(is, ms)
	return NewVaultGRPC(v), is, ms, b
}

func TestLookupWrapReturnsInviteInfoWithoutConsuming(t *testing.T) {
	srv, _, _, b := newRedemptionHarness(t, time.Hour)
	// Read-only: a second lookup must succeed identically.
	for i := 0; i < 2; i++ {
		resp, err := srv.LookupWrap(context.Background(), &pb.LookupWrapRequest{Handle: b.Handle})
		if err != nil {
			t.Fatalf("lookup %d: %v", i+1, err)
		}
		if resp.GetEmail() != "kim@example.com" || resp.GetRole() != "member" {
			t.Errorf("lookup %d: got (%q, %q)", i+1, resp.GetEmail(), resp.GetRole())
		}
		if resp.GetCreationPath() != inviteCreationPath {
			t.Errorf("lookup %d: creation_path = %q", i+1, resp.GetCreationPath())
		}
	}
}

func TestUnwrapReleasesTokenOnceAndActivates(t *testing.T) {
	srv, _, ms, b := newRedemptionHarness(t, time.Hour)
	resp, err := srv.Unwrap(context.Background(), &pb.UnwrapRequest{Handle: b.Handle})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetToken() != testInviteToken {
		t.Errorf("token = %q, want the sealed test token", resp.GetToken())
	}
	m, err := ms.Get(resp.GetMemberId())
	if err != nil {
		t.Fatal(err)
	}
	if m.Status != members.StatusActive {
		t.Errorf("member status = %q, want active", m.Status)
	}
	// The second redemption must fail loudly: "already used" is the
	// interception alarm (§8.3), not a silent NotFound.
	_, err = srv.Unwrap(context.Background(), &pb.UnwrapRequest{Handle: b.Handle})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("second unwrap code = %v, want FailedPrecondition", status.Code(err))
	}
	if !strings.Contains(err.Error(), "already been used") {
		t.Errorf("err = %v, want 'already been used'", err)
	}
}

func TestUnwrapExpiredInvite(t *testing.T) {
	srv, _, _, b := newRedemptionHarness(t, -time.Minute) // born expired
	_, err := srv.Unwrap(context.Background(), &pb.UnwrapRequest{Handle: b.Handle})
	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("code = %v, want FailedPrecondition", status.Code(err))
	}
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("err = %v, want 'expired'", err)
	}
}

func TestLookupWrapUnknownHandle(t *testing.T) {
	srv, _, _, _ := newRedemptionHarness(t, time.Hour)
	_, err := srv.LookupWrap(context.Background(), &pb.LookupWrapRequest{Handle: strings.Repeat("f", 32)})
	if status.Code(err) != codes.NotFound {
		t.Errorf("code = %v, want NotFound", status.Code(err))
	}
}

func TestUnwrapCompromisedInvite(t *testing.T) {
	srv, is, _, b := newRedemptionHarness(t, time.Hour)
	if _, err := srv.Unwrap(context.Background(), &pb.UnwrapRequest{Handle: b.Handle}); err != nil {
		t.Fatal(err)
	}
	if err := is.ReportCompromise(b.LeaseID); err != nil {
		t.Fatal(err)
	}
	_, err := srv.Unwrap(context.Background(), &pb.UnwrapRequest{Handle: b.Handle})
	if status.Code(err) != codes.PermissionDenied {
		t.Errorf("code = %v, want PermissionDenied", status.Code(err))
	}
}

func TestUnwrapDisabledMemberDoesNotConsume(t *testing.T) {
	srv, _, ms, b := newRedemptionHarness(t, time.Hour)
	m, err := ms.GetByEmail("kim@example.com")
	if err != nil {
		t.Fatal(err)
	}
	disabled := members.StatusDisabled
	if _, err := ms.Update(m.ID, nil, &disabled); err != nil {
		t.Fatal(err)
	}
	_, err = srv.Unwrap(context.Background(), &pb.UnwrapRequest{Handle: b.Handle})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("code = %v, want PermissionDenied", status.Code(err))
	}
	// The refusal must not burn the one-time code: restore, then redeem.
	invited := members.StatusInvited
	if _, err := ms.Update(m.ID, nil, &invited); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Unwrap(context.Background(), &pb.UnwrapRequest{Handle: b.Handle}); err != nil {
		t.Fatalf("unwrap after restore: %v", err)
	}
}

func TestRedemptionUnwiredIsUnimplemented(t *testing.T) {
	srv := NewVaultGRPC(newTestVault(t))
	_, err := srv.LookupWrap(context.Background(), &pb.LookupWrapRequest{Handle: strings.Repeat("a", 32)})
	if status.Code(err) != codes.Unimplemented {
		t.Errorf("lookup code = %v, want Unimplemented", status.Code(err))
	}
	_, err = srv.Unwrap(context.Background(), &pb.UnwrapRequest{Handle: strings.Repeat("a", 32)})
	if status.Code(err) != codes.Unimplemented {
		t.Errorf("unwrap code = %v, want Unimplemented", status.Code(err))
	}
}

// ── GetPermissions ────────────────────────────────────────────────

// Until the daemon wires the groups store, the permissions surface is off.
func TestGetPermissionsUnwiredIsUnimplemented(t *testing.T) {
	srv := NewVaultGRPC(newTestVault(t)) // groups store not wired
	_, err := srv.GetPermissions(context.Background(), &pb.GetPermissionsRequest{Token: tokens.DemoToken})
	if status.Code(err) != codes.Unimplemented {
		t.Errorf("code = %v, want Unimplemented", status.Code(err))
	}
}

func TestGetPermissionsInvalidToken(t *testing.T) {
	v := newTestVault(t)
	v.SetGroups(groups.NewStore())
	srv := NewVaultGRPC(v)
	_, err := srv.GetPermissions(context.Background(), &pb.GetPermissionsRequest{
		Token: "evt_ffffffffffffffffffffffffffffffff",
	})
	if status.Code(err) != codes.Unauthenticated {
		t.Errorf("code = %v, want Unauthenticated", status.Code(err))
	}
}

// A user in no group gets an empty (but successful) view keyed by their email —
// never an error that would oracle group existence.
func TestGetPermissionsEmptyForUngroupedUser(t *testing.T) {
	v := newTestVault(t)
	v.SetGroups(groups.NewStore())
	srv := NewVaultGRPC(v)
	resp, err := srv.GetPermissions(context.Background(), &pb.GetPermissionsRequest{Token: tokens.DemoToken})
	if err != nil {
		t.Fatalf("GetPermissions: %v", err)
	}
	if resp.GetError() != "" {
		t.Errorf("error = %q, want empty", resp.GetError())
	}
	if len(resp.GetMemberships()) != 0 {
		t.Errorf("memberships = %d, want 0 (demo user is in no group)", len(resp.GetMemberships()))
	}
	if resp.GetMe() == "" {
		t.Error("me is empty")
	}
}

// ── Insert capture gate (group judge) ─────────────────────────────

// With group RBAC wired, a caller who belongs to no writable group is denied
// capture by the judge — and the refusal lands BEFORE the engine is touched,
// so this exercises the step-3 Insert gate (resolveMemberAccess + CaptureTagSet
// + mapGroupsError) without a live runespace engine.
func TestInsertDeniedWhenCallerHasNoWriteGroup(t *testing.T) {
	v := newTestVault(t)
	v.SetGroups(groups.NewStore()) // empty store → demo user is in no group
	srv := NewVaultGRPC(v)
	_, err := srv.Insert(context.Background(), &pb.InsertRequest{
		Token:              tokens.DemoToken,
		Id:                 "11111111-1111-1111-1111-111111111111",
		RmpItem:            []byte{0x01},
		MmItem:             []byte{0x02},
		CentroidSetVersion: "v1",
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("code = %v, want PermissionDenied (no writable group)", status.Code(err))
	}
}
