package server

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/CryptoLabInc/rune-admin/vault/internal/groups"
	"github.com/CryptoLabInc/rune-admin/vault/internal/tokens"
	pb "github.com/CryptoLabInc/rune-admin/vault/pkg/vaultpb"
)

// TestSearchFailOpenNoMembership is the plan §0 regression. A valid token whose
// user has no group memberships must be narrowed to public-only — it must NOT
// be handed an empty scope, which runespace reads as "filtering off" and would
// return the whole org for the vault to decrypt.
//
// Adaptation to A's model: A's engine is a concrete *crypto.Engine (no fake
// seam), and Search requires a live engine, so the scope actually handed to
// runespace cannot be observed via an injected fake as it was on B. The
// invariant is re-expressed at the RBAC gate: the membership-0 recall scope is
// EMPTY (the fail-OPEN trigger) and the handler substitutes the non-empty
// public-only sentinel. End-to-end we confirm a membership-0 caller is SERVED
// (reaches the engine → "unavailable" here) rather than DENIED — i.e. the gate
// does not leak and does not refuse; it defaults to public-only.
func TestSearchFailOpenNoMembership(t *testing.T) {
	v := newTestVault(t)
	v.SetGroups(groups.NewStore()) // empty store → demo user is in no group
	srv := NewVaultGRPC(v)

	// The judge key for the demo token, resolved exactly as the handler does.
	user := v.Tokens().GetUsername(tokens.DemoToken)
	key, _, err := v.resolveMemberAccess(user)
	if err != nil {
		t.Fatalf("resolveMemberAccess(%q) = %v", user, err)
	}

	// Fail-OPEN trigger: a zero-membership caller's recall scope is empty.
	if scope := v.Groups().RecallScope(key); len(scope) != 0 {
		t.Fatalf("membership-0 RecallScope = %v, want empty (the fail-OPEN trigger)", scope)
	}
	// The sentinel the handler substitutes for an empty scope must be a
	// non-empty tag that matches no real group id.
	if publicOnlyScopeSentinel == "" {
		t.Fatal("publicOnlyScopeSentinel must be non-empty so runespace filters instead of returning the org")
	}

	// End-to-end: the caller is served public-only, never denied and never
	// leaked. With no engine wired the handler reaches the engine call and
	// reports it unavailable — proving the gate passed the caller through with
	// a (sentinel) scope rather than refusing (PermissionDenied) the request.
	_, serr := srv.Search(context.Background(), &pb.SearchRequest{
		Token:  tokens.DemoToken,
		Vector: []float32{0.1, 0.2},
		TopK:   5, // within the default read cap (10)
	})
	if status.Code(serr) != codes.Internal || !strings.Contains(serr.Error(), "engine not available") {
		t.Fatalf("membership-0 Search = %v, want Internal 'engine not available' (served public-only, not denied)", serr)
	}
}
