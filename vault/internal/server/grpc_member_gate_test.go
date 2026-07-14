package server

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/CryptoLabInc/rune-admin/vault/internal/groups"
	"github.com/CryptoLabInc/rune-admin/vault/internal/members"
	"github.com/CryptoLabInc/rune-admin/vault/internal/tokens"
	pb "github.com/CryptoLabInc/rune-admin/vault/pkg/vaultpb"
)

// TestMemberStatusGateOnDataplane covers the defense-in-depth half of member
// disable: even a token that still VALIDATES (e.g. issued out-of-band via the
// CLI after the member was disabled) must be denied on the token-validated
// gRPC paths when its user resolves to a disabled member row. Active members
// and users with no registry row (the demo/owner token) pass the gate.
//
// Adaptation to A's model: A's engine is a concrete *crypto.Engine (no fake
// seam) and the dataplane handlers require a live engine. The disabled-member
// refusal lands at the RBAC gate BEFORE the engine is touched, so it is
// asserted directly (PermissionDenied). The "passes the gate" cases cannot be
// observed via an engine fake, so they are asserted as reaching the engine:
// with none wired the handler returns Internal "engine not available", which
// proves the member-status gate + write grant cleared and control fell through
// to the engine (rather than a PermissionDenied denial).
func TestMemberStatusGateOnDataplane(t *testing.T) {
	v := newTestVault(t)
	v.SetGroups(groups.NewStore()) // wire the judge (A's newTestVault leaves it nil)
	reg := members.NewStore()
	v.SetMemberDirectory(reg)
	// With a member registry wired, memberships are keyed by member UUID, so
	// the groups store carries the member-id contract, as at daemon boot.
	v.Groups().SetPersonKeyValidator(members.ValidateID)

	// A disabled member whose token was never revoked — exactly the gap the
	// gate closes (the admin PATCH path revokes; this token bypassed it).
	dis, err := reg.Add("dis@corp.com", "Dis")
	if err != nil {
		t.Fatal(err)
	}
	disabledStatus := members.StatusDisabled
	if _, err := reg.Update(dis.ID, nil, &disabledStatus); err != nil {
		t.Fatal(err)
	}
	tokDis, err := v.Tokens().AddToken("dis@corp.com", "member", nil)
	if err != nil {
		t.Fatal(err)
	}

	// An active member with a write grant, so Insert also clears the judge.
	act, err := reg.Add("act@corp.com", "Act")
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.MarkInvited(act.ID); err != nil {
		t.Fatal(err)
	}
	if err := reg.Activate(act.ID); err != nil {
		t.Fatal(err)
	}
	tokAct, err := v.Tokens().AddToken("act@corp.com", "member", nil)
	if err != nil {
		t.Fatal(err)
	}
	g, err := v.Groups().CreateGroup("eng", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Groups().Grant(act.ID, g.ID, groups.RoleWrite, "local-admin:test"); err != nil {
		t.Fatal(err)
	}

	srv := NewVaultGRPC(v)
	ctx := context.Background()

	// Disabled member: denied on Search and Insert, at the gate before any
	// engine work.
	if _, err := srv.Search(ctx, &pb.SearchRequest{Token: tokDis.Token, Vector: []float32{0.1, 0.2}, TopK: 5}); status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), "disabled") {
		t.Errorf("disabled member Search = %v, want PermissionDenied mentioning disabled", err)
	}
	if _, err := srv.Insert(ctx, &pb.InsertRequest{Token: tokDis.Token, Id: "d0000000-0000-4000-8000-000000000001"}); status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), "disabled") {
		t.Errorf("disabled member Insert = %v, want PermissionDenied mentioning disabled", err)
	}

	// Active member: passes the gate on both paths → falls through to the
	// (unwired) engine, which reports itself unavailable. Not a denial.
	if _, err := srv.Search(ctx, &pb.SearchRequest{Token: tokAct.Token, Vector: []float32{0.1, 0.2}, TopK: 5}); status.Code(err) != codes.Internal {
		t.Errorf("active member Search = %v, want Internal (gate passed, engine unavailable)", err)
	}
	if _, err := srv.Insert(ctx, &pb.InsertRequest{Token: tokAct.Token, Id: "a0000000-0000-4000-8000-000000000001"}); status.Code(err) != codes.Internal {
		t.Errorf("active member Insert = %v, want Internal (write grant cleared, engine unavailable)", err)
	}

	// A user with NO member-registry row (the demo/owner token) is not gated:
	// it clears the gate and reaches the engine like the active member.
	if _, err := srv.Search(ctx, &pb.SearchRequest{Token: tokens.DemoToken, Vector: []float32{0.1, 0.2}, TopK: 5}); status.Code(err) != codes.Internal {
		t.Errorf("no-registry-row Search = %v, want Internal (not gated, engine unavailable)", err)
	}
}
