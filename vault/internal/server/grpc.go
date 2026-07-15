package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	runespace "github.com/CryptoLabInc/runespace-sdk"

	"github.com/CryptoLabInc/rune-admin/vault/internal/crypto"
	"github.com/CryptoLabInc/rune-admin/vault/internal/groups"
	"github.com/CryptoLabInc/rune-admin/vault/internal/invites"
	"github.com/CryptoLabInc/rune-admin/vault/internal/members"
	"github.com/CryptoLabInc/rune-admin/vault/internal/tokens"
	pb "github.com/CryptoLabInc/rune-admin/vault/pkg/vaultpb"
)

// MaxMessageSize bounds gRPC frames.
const MaxMessageSize = 256 * 1024 * 1024

// Vault is the runtime container shared by all RPC handlers and the admin UDS
// server. It owns the token store, the runespace engine (all FHE keys + the
// sole runespace client), and the audit logger. Construct via NewVault.
type Vault struct {
	cfg    *Config
	tokens *tokens.Store
	groups *groups.Store
	engine *crypto.Engine
	audit  *AuditLogger

	// memberDir backs the per-request email → member-UUID judge-key resolution
	// and the member-status gate. nil until the daemon wires it via
	// SetMemberDirectory; nil keeps the judge keyed by the token user.
	memberDir memberDirectory

	// inviteRedeem + memberAct back the pre-auth invite redemption RPCs
	// (LookupWrap/Unwrap). nil until the daemon wires them via
	// SetInviteRedemption; nil = the redemption surface answers Unimplemented.
	inviteRedeem inviteRedemption
	memberAct    memberActivator

	bundleParams crypto.KeysParams
}

// NewVault wires all subsystems together. Caller is responsible for Close.
func NewVault(cfg *Config, tokenStore *tokens.Store, engine *crypto.Engine, audit *AuditLogger) *Vault {
	return &Vault{
		cfg:    cfg,
		tokens: tokenStore,
		engine: engine,
		audit:  audit,
		bundleParams: crypto.KeysParams{
			Root:  cfg.Keys.Path,
			KeyID: defaultKeyID(cfg),
			Dim:   cfg.Keys.EmbeddingDim,
		},
	}
}

func defaultKeyID(_ *Config) string { return "vault-key" }

// Tokens exposes the token store for the admin UDS server.
func (v *Vault) Tokens() *tokens.Store { return v.tokens }

// Groups exposes the group RBAC store for the admin route table (group
// CRUD + grant/revoke + membership listing). Set by the daemon via
// SetGroups; the admin group routes are only exercised once it is wired.
func (v *Vault) Groups() *groups.Store { return v.groups }

// Config exposes the resolved config.
func (v *Vault) Config() *Config { return v.cfg }

// Close releases the runespace engine (gRPC conn + cgo key handles).
func (v *Vault) Close() error {
	if v.engine != nil {
		_ = v.engine.Close()
	}
	return nil
}

// SetGroups injects the group RBAC store. The daemon calls this with its
// *groups.Store; left nil, capture falls back to the legacy token-role gate
// and attaches no group filter tags (see Insert).
func (v *Vault) SetGroups(g *groups.Store) { v.groups = g }

// PurgeGroupTag best-effort sweeps a just-deleted group's filter tag off every
// item that still carries it. It runs AFTER the group is gone: a failure here
// is audited and reported in the response, never turned into a delete failure.
// Returns the human status string surfaced as the delete response's
// "tag_cleanup" field.
func (v *Vault) PurgeGroupTag(ctx context.Context, tag, actor string) string {
	status, detail := "success", ""
	if v.engine == nil {
		status, detail = "skipped", "tag cleanup skipped: no runespace engine attached"
	} else if changed, err := v.engine.RemoveGroupTag(ctx, tag); err != nil {
		status, detail = "failed", fmt.Sprintf("tag cleanup failed: %v", err)
	} else {
		detail = fmt.Sprintf("tag cleanup: removed from %d items", changed)
	}
	v.auditTagCleanup(actor, status, detail, tag)
	return detail
}

// auditTagCleanup records the post-delete tag sweep as its own audit event so a
// skipped/failed cleanup stays visible independent of the delete entry. target
// is the swept tag (the deleted group's immutable id).
func (v *Vault) auditTagCleanup(actor, status, detail, target string) {
	if v.audit == nil || !v.audit.Enabled() {
		return
	}
	entry := AuditEntry{
		Timestamp: nowUTCISO(),
		UserID:    localAdminActor(actor),
		Method:    "admin.group.tag_cleanup",
		Status:    status,
		SourceIP:  "admin-uds",
		Target:    target,
	}
	if status != "success" {
		entry.Error = &detail
	}
	v.audit.Log(entry)
}

// memberDirectory is the subset of *members.Store the dataplane needs: email →
// (member id, status) resolution for the judge key and the member-status gate.
type memberDirectory interface {
	LookupByEmail(email string) (id, status string, ok bool)
	Get(id string) (*members.Member, error)
}

// SetMemberDirectory injects the member registry. The daemon calls this with
// its *members.Store; left nil, no member-status gate runs and the judge stays
// keyed by the token user (there is no registry to consult).
func (v *Vault) SetMemberDirectory(d memberDirectory) { v.memberDir = d }

// inviteRedemption is the subset of *invites.Store the pre-auth redemption RPCs
// need: pre-validate a wrap (Lookup) and consume it once (Unwrap).
type inviteRedemption interface {
	Lookup(handle, creationPath string) (*invites.ClearBundle, error)
	Unwrap(handle string) (token, memberID string, err error)
}

// memberActivator advances a redeemed member invited→active (satisfied by
// *members.Store).
type memberActivator interface {
	Activate(id string) error
}

// SetInviteRedemption injects the invite wrap store and the member-activation
// hook backing LookupWrap/Unwrap. The daemon calls this with its *invites.Store
// and *members.Store; left nil, LookupWrap/Unwrap answer Unimplemented.
func (v *Vault) SetInviteRedemption(inv inviteRedemption, act memberActivator) {
	v.inviteRedeem = inv
	v.memberAct = act
}

// resolveMemberAccess fuses the dataplane member-status gate with judge-key
// resolution (email → member UUID). With no member directory it returns the
// token user verbatim, so deployments without the member subsystem keep
// today's behavior. A disabled member is refused; a token whose identity is
// shaped like a member id (not an email) is refused so it cannot spoof another
// member's key.
func (v *Vault) resolveMemberAccess(user string) (key string, hasRow bool, err error) {
	if v.memberDir == nil {
		return user, false, nil
	}
	id, st, ok := v.memberDir.LookupByEmail(user)
	if !ok {
		if members.ValidateID(user) == nil {
			return "", false, fmt.Errorf("permission denied: token identity must not be a member id")
		}
		return user, false, nil
	}
	if st == members.StatusDisabled {
		return "", true, fmt.Errorf("permission denied: member '%s' is disabled", user)
	}
	return id, true, nil
}

// mapGroupsError maps a groups-store error to the gRPC status code the judge's
// refusals should surface as.
func mapGroupsError(err error) codes.Code {
	switch {
	case errors.As(err, new(groups.ErrGroupNotFound)):
		return codes.NotFound
	case errors.As(err, new(groups.ErrNotAdmin)),
		errors.As(err, new(groups.ErrNoWriteGroup)),
		errors.As(err, new(groups.ErrNotDirectMember)),
		errors.As(err, new(groups.ErrInsufficientRole)):
		return codes.PermissionDenied
	case errors.As(err, new(groups.ErrHasChildren)),
		errors.As(err, new(groups.ErrHasMembers)),
		errors.As(err, new(groups.ErrSoleTagRecords)),
		errors.As(err, new(groups.ErrTagStatsUnavailable)):
		return codes.FailedPrecondition
	default:
		return codes.Internal
	}
}

// VaultGRPC is the gRPC service wrapper. Exposed for grpc.RegisterService.
type VaultGRPC struct {
	pb.UnimplementedVaultServiceServer
	v *Vault
}

func NewVaultGRPC(v *Vault) *VaultGRPC { return &VaultGRPC{v: v} }

// envelope is the sealed-metadata shape stored verbatim in runespace:
// {"a": "<agent_id>", "c": "<base64 AES-CTR ciphertext>"}. The agent_id lets
// any vault request derive the right per-agent DEK, so team memory captured by
// one agent can be recalled (and metadata-decrypted) by another.
type envelope struct {
	AgentID string `json:"a"`
	Cipher  string `json:"c"`
}

// ── GetAgentManifest (config only — no keys ever leave the vault) ──

func (s *VaultGRPC) GetAgentManifest(ctx context.Context, req *pb.GetAgentManifestRequest) (*pb.GetAgentManifestResponse, error) {
	start := time.Now()
	user := s.v.tokens.GetUsername(req.GetToken())
	if user == "" {
		user = "unknown"
	}
	resultCount := 0
	statusStr := "success"
	var errDetail *string
	defer func() {
		s.emit(ctx, "get_agent_manifest", user, nil, resultCount, statusStr, errDetail, time.Since(start))
	}()

	username, role, err := s.v.tokens.Validate(req.GetToken())
	if err != nil {
		st, msg := mapTokenError(err)
		statusStr, errDetail = errStatus(err)
		return &pb.GetAgentManifestResponse{Error: msg}, status.Error(st, msg)
	}
	user = username
	if err := role.CheckScope("get_public_key"); err != nil {
		statusStr = "denied"
		ed := err.Error()
		errDetail = &ed
		return &pb.GetAgentManifestResponse{Error: err.Error()}, status.Error(codes.PermissionDenied, err.Error())
	}

	bundle, err := s.v.buildBundle(ctx, req.GetToken())
	if err != nil {
		statusStr = "error"
		ed := err.Error()
		errDetail = &ed
		return &pb.GetAgentManifestResponse{Error: err.Error()}, status.Error(codes.Internal, err.Error())
	}
	js, err := json.Marshal(bundle)
	if err != nil {
		statusStr = "error"
		ed := err.Error()
		errDetail = &ed
		return &pb.GetAgentManifestResponse{Error: err.Error()}, status.Error(codes.Internal, err.Error())
	}
	resultCount = 1
	return &pb.GetAgentManifestResponse{ManifestJson: string(js)}, nil
}

// buildBundle assembles the agent manifest. The PUBLIC EncKey pair and the
// caller's derived agent_dek leave the vault here — by design: capture-side
// encryption/sealing happens on the developer machine. SecKey/EvalKey/
// team_secret are never included.
func (v *Vault) buildBundle(ctx context.Context, token string) (map[string]any, error) {
	rmpJSON, mmKey, err := crypto.ReadEncKeys(v.bundleParams)
	if err != nil {
		return nil, err
	}
	agentID := crypto.AgentIDFromToken(token)
	dek, err := crypto.DeriveAgentKey(v.cfg.Tokens.TeamSecret, agentID)
	if err != nil {
		return nil, err
	}
	bundle := map[string]any{
		"EncKey.json": string(rmpJSON),
		"mm_enc_key":  base64.StdEncoding.EncodeToString(mmKey),
		"agent_id":    agentID,
		"agent_dek":   base64.StdEncoding.EncodeToString(dek),
		"key_id":      v.bundleParams.KeyID,
		"dim":         v.cfg.Keys.EmbeddingDim,
		// Capability flag: this vault expects client-encrypted inserts.
		"insert": "pre_encrypted",
	}
	if v.cfg.Keys.IndexName != "" {
		bundle["index_name"] = v.cfg.Keys.IndexName
	}
	// Current centroid set version so the client can judge cache freshness
	// before pulling the (large) relay stream. Best-effort: an unreachable
	// engine leaves it empty and the client retries via GetCentroids.
	if v.engine != nil {
		if cs, err := v.engine.Centroids(ctx); err == nil {
			bundle["centroid_set_version"] = cs.Version
		}
	}
	return bundle, nil
}

// ── Insert (capture write) ────────────────────────────────────────

func (s *VaultGRPC) Insert(ctx context.Context, req *pb.InsertRequest) (*pb.InsertResponse, error) {
	start := time.Now()
	user := s.v.tokens.GetUsername(req.GetToken())
	if user == "" {
		user = "unknown"
	}
	resultCount := 0
	statusStr := "success"
	var errDetail *string
	defer func() {
		s.emit(ctx, "insert", user, nil, resultCount, statusStr, errDetail, time.Since(start))
	}()

	username, role, err := s.v.tokens.Validate(req.GetToken())
	if err != nil {
		st, msg := mapTokenError(err)
		statusStr, errDetail = errStatus(err)
		return &pb.InsertResponse{Error: msg}, status.Error(st, msg)
	}
	user = username

	// Capture write gate + group filter-tag selection. When the group RBAC
	// subsystem is wired (s.v.groups != nil), the judge is the SOLE capture
	// gate (plan §6-D3): it resolves the caller's person key and turns the
	// request's share_groups into the item's runespace filter tags — the token
	// role no longer gates capture. Until the daemon wires it (step-wise
	// graft), fall back to the legacy token-role scope so capture is never
	// left ungated.
	var tags []string
	if s.v.groups != nil {
		key, _, rerr := s.v.resolveMemberAccess(username)
		if rerr != nil {
			statusStr = "denied"
			ed := rerr.Error()
			errDetail = &ed
			return &pb.InsertResponse{Error: rerr.Error()}, status.Error(codes.PermissionDenied, rerr.Error())
		}
		selected, gerr := s.v.groups.CaptureTagSet(key, req.GetShareGroups())
		if gerr != nil {
			st := mapGroupsError(gerr)
			statusStr = "denied"
			ed := gerr.Error()
			errDetail = &ed
			return &pb.InsertResponse{Error: gerr.Error()}, status.Error(st, gerr.Error())
		}
		tags = selected
	} else if serr := role.CheckScope("decrypt_scores"); serr != nil {
		statusStr = "denied"
		ed := serr.Error()
		errDetail = &ed
		return &pb.InsertResponse{Error: serr.Error()}, status.Error(codes.PermissionDenied, serr.Error())
	}

	if s.v.engine == nil {
		statusStr = "error"
		msg := "runespace engine not available"
		errDetail = &msg
		return &pb.InsertResponse{Error: msg}, status.Error(codes.Internal, msg)
	}

	it := runespace.PreEncryptedItem{
		ID:                 req.GetId(),
		RMPBlob:            req.GetRmpItem(),
		MMBlob:             req.GetMmItem(),
		ClusterID:          req.GetClusterId(),
		CentroidSetVersion: req.GetCentroidSetVersion(),
		Metadata:           req.GetMetadata(),
	}
	if err := s.v.engine.ForwardInsert(ctx, it, tags...); err != nil {
		statusStr = "error"
		msg := err.Error()
		errDetail = &msg
		// §9.2 C3: the engine replaced its centroid set. The engine cache was
		// already invalidated (ForwardInsert); relay a stable, typed signal so
		// the client resyncs centroids and retries once with the same id. The
		// WRONG_CENTROID_VERSION prefix is the wire contract rune-mcp matches.
		if errors.Is(err, runespace.ErrCentroidVersionMismatch) {
			wire := "WRONG_CENTROID_VERSION: centroid set was replaced; resync centroids and retry"
			return &pb.InsertResponse{Error: wire}, status.Error(codes.FailedPrecondition, wire)
		}
		return &pb.InsertResponse{Error: msg}, status.Error(codes.Internal, msg)
	}
	resultCount = 1
	return &pb.InsertResponse{Id: it.ID}, nil
}

// publicOnlyScopeSentinel is the recall scope sent for a valid token with no
// group memberships: a non-UUID tag that matches no real group, so runespace
// returns only untagged (public) items instead of treating an empty scope as
// "filtering off" (which would leak every record for the vault to decrypt).
// Default-deny for private memories (plan §0).
//
// SAFE ONLY under the tag-space invariant: every value in a recall scope or a
// capture tag set is a group ID (a v4 UUID), never a group name. This sentinel
// is deliberately NOT a UUID, so it can never collide with a real scope entry —
// even a group literally named "__rune_no_access__" (name validation permits it)
// still tags with its random UUID id. The invariant is pinned by
// groups.TestTagSpaceIsGroupIDsNeverNames; if a code path ever leaks a name into
// the tag space, that test fails and this guard silently breaks.
const publicOnlyScopeSentinel = "__rune_no_access__"

// ── Search (recall + novelty) ─────────────────────────────────────

func (s *VaultGRPC) Search(ctx context.Context, req *pb.SearchRequest) (*pb.SearchResponse, error) {
	start := time.Now()
	topK := req.GetTopK()
	user := s.v.tokens.GetUsername(req.GetToken())
	if user == "" {
		user = "unknown"
	}
	resultCount := 0
	statusStr := "success"
	var errDetail *string
	defer func() {
		s.emit(ctx, "search", user, &topK, resultCount, statusStr, errDetail, time.Since(start))
	}()

	username, role, err := s.v.tokens.Validate(req.GetToken())
	if err != nil {
		st, msg := mapTokenError(err)
		statusStr, errDetail = errStatus(err)
		return &pb.SearchResponse{Error: msg}, status.Error(st, msg)
	}
	user = username

	// Recall scope + top_k cap. When group RBAC is wired the judge decides both
	// (plan §5/§6-D3): what the caller SEES is bounded by their recall scope —
	// their groups ∪ recursive descendants, recomputed per request so a revoke
	// takes effect at once. Until the daemon wires it, fall back to the legacy
	// token-role gate and restrict recall to public (untagged) items only.
	var scope []string
	if s.v.groups != nil {
		key, _, rerr := s.v.resolveMemberAccess(username)
		if rerr != nil {
			statusStr = "denied"
			ed := rerr.Error()
			errDetail = &ed
			return &pb.SearchResponse{Error: rerr.Error()}, status.Error(codes.PermissionDenied, rerr.Error())
		}
		if limit := s.v.groups.TopKLimit(key); int(topK) > limit {
			statusStr = "denied"
			msg := fmt.Sprintf("top_k %d exceeds limit %d for your role", topK, limit)
			errDetail = &msg
			return &pb.SearchResponse{Error: msg}, status.Error(codes.InvalidArgument, msg)
		}
		scope = s.v.groups.RecallScope(key)
	} else {
		if err := role.CheckScope("decrypt_scores"); err != nil {
			statusStr = "denied"
			ed := err.Error()
			errDetail = &ed
			return &pb.SearchResponse{Error: err.Error()}, status.Error(codes.PermissionDenied, err.Error())
		}
		if int(topK) > role.TopK {
			te := tokens.ErrTopKExceeded{Requested: int(topK), MaxTopK: role.TopK, RoleName: role.Name}
			statusStr = "denied"
			msg := te.Error()
			errDetail = &msg
			return &pb.SearchResponse{Error: msg}, status.Error(codes.InvalidArgument, msg)
		}
	}
	// fail-OPEN fix (plan §0): runespace treats an empty scope as "filtering
	// off" and would return every record for the vault to decrypt (org-wide
	// leak). Substitute a sentinel that matches no real group so only untagged
	// (public) items pass — default-deny. Covers a zero-membership caller and
	// the unwired legacy path alike.
	if len(scope) == 0 {
		scope = []string{publicOnlyScopeSentinel}
	}
	if s.v.engine == nil {
		statusStr = "error"
		msg := "runespace engine not available"
		errDetail = &msg
		return &pb.SearchResponse{Error: msg}, status.Error(codes.Internal, msg)
	}

	hits, err := s.v.engine.Search(ctx, req.GetVector(), int(topK), scope...)
	if err != nil {
		statusStr = "error"
		msg := err.Error()
		errDetail = &msg
		return &pb.SearchResponse{Error: msg}, status.Error(codes.Internal, msg)
	}
	out := make([]*pb.SearchHit, 0, len(hits))
	for _, h := range hits {
		out = append(out, &pb.SearchHit{Id: h.ID, Score: h.Score, Metadata: s.openMeta(h.Metadata)})
	}
	resultCount = len(out)
	return &pb.SearchResponse{Hits: out}, nil
}

// openMeta best-effort opens a sealed {a,c} envelope to plaintext JSON. On any
// failure it returns the stored string unchanged (plaintext/legacy tolerated).
func (s *VaultGRPC) openMeta(stored string) string {
	if stored == "" {
		return ""
	}
	var env envelope
	if err := json.Unmarshal([]byte(stored), &env); err != nil || env.Cipher == "" {
		return stored
	}
	dek, err := crypto.DeriveAgentKey(s.v.cfg.Tokens.TeamSecret, env.AgentID)
	if err != nil {
		return stored
	}
	pt, err := crypto.DecryptMetadata(env.Cipher, dek)
	if err != nil {
		return stored
	}
	// AES-CTR is unauthenticated: decrypting an envelope sealed under a
	// different team_secret "succeeds" and yields garbage bytes. Invalid
	// UTF-8 here would make the proto3 string unmarshalable and fail the
	// whole Search response at the gRPC layer, so fall back to the sealed
	// envelope instead. Proper fix is AEAD (AES-GCM) — see crypto/metadata.go.
	if !utf8.Valid(pt) {
		slog.Warn("vault: sealed metadata decrypted to non-UTF-8 bytes — returning envelope unopened (different team_secret or corrupted record)",
			"agent_id", env.AgentID)
		return stored
	}
	return string(pt)
}

// ── error mapping & audit helpers ────────────────────────────────

// mapTokenError maps tokens.ErrXxx → (gRPC code, user-facing message).
func mapTokenError(err error) (codes.Code, string) {
	var nf tokens.ErrTokenNotFound
	if errors.As(err, &nf) {
		return codes.Unauthenticated, err.Error()
	}
	var exp tokens.ErrTokenExpired
	if errors.As(err, &exp) {
		return codes.Unauthenticated, err.Error()
	}
	var rl tokens.ErrRateLimit
	if errors.As(err, &rl) {
		return codes.ResourceExhausted, err.Error()
	}
	var sc tokens.ErrScope
	if errors.As(err, &sc) {
		return codes.PermissionDenied, err.Error()
	}
	var tk tokens.ErrTopKExceeded
	if errors.As(err, &tk) {
		return codes.InvalidArgument, err.Error()
	}
	return codes.Unauthenticated, err.Error()
}

// errStatus tags an error for the audit log.
func errStatus(err error) (string, *string) {
	msg := err.Error()
	switch {
	case errors.As(err, new(tokens.ErrTokenNotFound)),
		errors.As(err, new(tokens.ErrTokenExpired)),
		errors.As(err, new(tokens.ErrRateLimit)),
		errors.As(err, new(tokens.ErrScope)),
		errors.As(err, new(tokens.ErrTopKExceeded)):
		return "denied", &msg
	}
	return "error", &msg
}

func (s *VaultGRPC) emit(ctx context.Context, method, user string, topK *int32, resultCount int, statusStr string, errDetail *string, duration time.Duration) {
	if s.v.audit == nil || !s.v.audit.Enabled() {
		return
	}
	p, _ := peer.FromContext(ctx)
	s.v.audit.Log(AuditEntry{
		Timestamp:   nowUTCISO(),
		UserID:      user,
		Method:      method,
		TopK:        topK,
		ResultCount: resultCount,
		Status:      statusStr,
		SourceIP:    ExtractSourceIP(p),
		LatencyMs:   float64(duration.Microseconds()) / 1000.0,
		Error:       errDetail,
	})
}

// ── GetCentroids (relay) ─────────────────────────────────────────

// centroidBatchSize bounds one relay frame: 64 centroids × dim 1024 × 4B ≈
// 256KB per message, comfortably under the gRPC frame cap.
const centroidBatchSize = 64

// GetCentroids relays the engine's IVF centroid set to rune-mcp so it can
// push the set down to runed. Same wire shape as runespace's GetCentroids:
// one header frame, then id-ordered batches.
func (s *VaultGRPC) GetCentroids(req *pb.GetCentroidsRequest, stream pb.VaultService_GetCentroidsServer) error {
	ctx := stream.Context()
	start := time.Now()
	user := s.v.tokens.GetUsername(req.GetToken())
	if user == "" {
		user = "unknown"
	}
	resultCount := 0
	statusStr := "success"
	var errDetail *string
	defer func() {
		s.emit(ctx, "get_centroids", user, nil, resultCount, statusStr, errDetail, time.Since(start))
	}()

	username, role, err := s.v.tokens.Validate(req.GetToken())
	if err != nil {
		st, msg := mapTokenError(err)
		statusStr, errDetail = errStatus(err)
		return status.Error(st, msg)
	}
	user = username
	if err := role.CheckScope("get_public_key"); err != nil {
		statusStr = "denied"
		ed := err.Error()
		errDetail = &ed
		return status.Error(codes.PermissionDenied, err.Error())
	}
	if s.v.engine == nil {
		statusStr = "error"
		msg := "runespace engine not available"
		errDetail = &msg
		return status.Error(codes.Internal, msg)
	}

	cs, err := s.v.engine.Centroids(ctx)
	if err != nil {
		statusStr = "error"
		msg := err.Error()
		errDetail = &msg
		return status.Error(codes.Internal, msg)
	}
	if err := stream.Send(&pb.CentroidChunk{Payload: &pb.CentroidChunk_Header{Header: &pb.CentroidSetHeader{
		Version: cs.Version,
		Dim:     uint32(cs.Dim),
		Nlist:   uint32(len(cs.Vectors)),
		Preset:  cs.Preset,
	}}}); err != nil {
		statusStr = "error"
		msg := err.Error()
		errDetail = &msg
		return err
	}
	for lo := 0; lo < len(cs.Vectors); lo += centroidBatchSize {
		hi := min(lo+centroidBatchSize, len(cs.Vectors))
		batch := make([]*pb.Centroid, 0, hi-lo)
		for i := lo; i < hi; i++ {
			batch = append(batch, &pb.Centroid{Id: uint32(i), Vec: cs.Vectors[i]})
		}
		if err := stream.Send(&pb.CentroidChunk{Payload: &pb.CentroidChunk_Batch{Batch: &pb.CentroidBatch{Centroids: batch}}}); err != nil {
			statusStr = "error"
			msg := err.Error()
			errDetail = &msg
			return err
		}
	}
	resultCount = len(cs.Vectors)
	return nil
}

// ── GetPermissions (auth query — requirements 4, 8, 12) ───────────

func (s *VaultGRPC) GetPermissions(ctx context.Context, req *pb.GetPermissionsRequest) (*pb.GetPermissionsResponse, error) {
	start := time.Now()
	user := s.v.tokens.GetUsername(req.GetToken())
	if user == "" {
		user = "unknown"
	}
	resultCount := 0
	statusStr := "success"
	var errDetail *string
	defer func() {
		s.emit(ctx, "get_permissions", user, nil, resultCount, statusStr, errDetail, time.Since(start))
	}()

	// Graft guard: until the daemon wires the groups store (SetGroups), the
	// RBAC surface is off. Answer Unimplemented rather than nil-panic.
	if s.v.groups == nil {
		msg := "group RBAC is not enabled on this vault"
		statusStr = "error"
		errDetail = &msg
		return &pb.GetPermissionsResponse{Error: msg}, status.Error(codes.Unimplemented, msg)
	}

	username, _, err := s.v.tokens.Validate(req.GetToken())
	if err != nil {
		st, msg := mapTokenError(err)
		statusStr, errDetail = errStatus(err)
		return &pb.GetPermissionsResponse{Error: msg}, status.Error(st, msg)
	}
	user = username
	key, hasRow, err := s.v.resolveMemberAccess(username)
	if err != nil {
		statusStr = "denied"
		ed := err.Error()
		errDetail = &ed
		return &pb.GetPermissionsResponse{Error: err.Error()}, status.Error(codes.PermissionDenied, err.Error())
	}

	// The tree/memberships come from the judge keyed by the resolved person
	// key (member UUID when registered); Me below stays the EMAIL — the human
	// identity from the token.
	view, err := s.v.groups.Permissions(key, req.GetRootGroup())
	if err != nil {
		// An unknown root_group is NOT an error — the judge folds it into an
		// empty tree, identical to an unreachable group, so the response can
		// never oracle group existence. Anything surfacing here is an internal
		// tree-invariant failure.
		statusStr = "error"
		ed := err.Error()
		errDetail = &ed
		return &pb.GetPermissionsResponse{Error: err.Error()}, status.Error(codes.Internal, err.Error())
	}

	resp := &pb.GetPermissionsResponse{Me: user}
	for _, m := range view.Memberships {
		resp.Memberships = append(resp.Memberships, &pb.MembershipEntry{
			GroupId: m.GroupID, GroupName: m.GroupName, Role: string(m.Role),
		})
	}
	for _, n := range view.Tree {
		resp.Tree = append(resp.Tree, &pb.TreeNode{
			GroupId: n.GroupID, Name: n.Name, ParentId: n.ParentID,
			Depth: int32(n.Depth), EffectiveRole: string(n.EffectiveRole),
		})
	}

	// member_roles is the org-wide listing — organization admin only (plan
	// §6-D8, D11): a non-admin request is denied with a reason, never a silent
	// empty list. Admin power = (token email is a configured org admin) AND
	// (that email has a registered member row, when a registry is wired).
	if req.GetIncludeMemberRoles() {
		if !s.v.groups.IsOrgAdmin(user) {
			statusStr = "denied"
			msg := fmt.Sprintf("permission denied: include_member_roles requires the organization admin (Owner); '%s' is not", user)
			errDetail = &msg
			return &pb.GetPermissionsResponse{Error: msg}, status.Error(codes.PermissionDenied, msg)
		}
		if s.v.memberDir != nil && !hasRow {
			statusStr = "denied"
			msg := fmt.Sprintf("permission denied: include_member_roles requires the organization admin to be a registered member; '%s' has no member row", user)
			errDetail = &msg
			return &pb.GetPermissionsResponse{Error: msg}, status.Error(codes.PermissionDenied, msg)
		}
		// Membership keys are member UUIDs — map each back to the member email
		// for display; a key with no member row is shown as-is.
		for _, mr := range s.v.groups.MemberRoles() {
			display := mr.User
			if s.v.memberDir != nil {
				if m, err := s.v.memberDir.Get(mr.User); err == nil {
					display = m.Email
				}
			}
			resp.MemberRoles = append(resp.MemberRoles, &pb.MemberRole{
				User: display, GroupId: mr.GroupID, GroupName: mr.GroupName, Role: string(mr.Role),
			})
		}
	}

	resultCount = len(resp.Tree)
	return resp, nil
}

// ── LookupWrap / Unwrap (invite redemption — pre-auth) ────────────
//
// The only two RPCs callable WITHOUT a token: the invite code (handle) is the
// credential (design-decisions §8.3/§8.4, model P — rune-mcp redeems the code
// itself, so the released token only ever travels vault → client over TLS).

// LookupWrap pre-validates an invite code and returns who/what it is for.
// Read-only: it never consumes the code and never returns the token.
func (s *VaultGRPC) LookupWrap(ctx context.Context, req *pb.LookupWrapRequest) (*pb.LookupWrapResponse, error) {
	start := time.Now()
	user := "unknown"
	resultCount := 0
	statusStr := "success"
	var errDetail *string
	defer func() {
		s.emit(ctx, "lookup_wrap", user, nil, resultCount, statusStr, errDetail, time.Since(start))
	}()

	if s.v.inviteRedeem == nil {
		msg := "invite redemption is not enabled on this vault"
		statusStr = "error"
		errDetail = &msg
		return &pb.LookupWrapResponse{Error: msg}, status.Error(codes.Unimplemented, msg)
	}
	b, err := s.v.inviteRedeem.Lookup(req.GetHandle(), inviteCreationPath)
	if err != nil {
		code, msg := mapInviteError(err)
		statusStr, errDetail = inviteErrStatus(code, msg)
		return &pb.LookupWrapResponse{Error: msg}, status.Error(code, msg)
	}
	user = b.Email
	resultCount = 1
	return &pb.LookupWrapResponse{
		Email:        b.Email,
		Role:         b.Role,
		ExpiresAt:    b.ExpiresAt,
		CreationPath: b.CreationPath,
	}, nil
}

// Unwrap exchanges a pending invite code for its sealed token, exactly once,
// and activates the member in the same call. A disabled member's invite is
// refused BEFORE the one-time code is burned (so it stays redeemable after a
// restore); the consumed state is durably on disk before the token is released
// (invites.Store.Unwrap, persist-before-return); an activation failure returns
// Internal WITHOUT the token.
func (s *VaultGRPC) Unwrap(ctx context.Context, req *pb.UnwrapRequest) (*pb.UnwrapResponse, error) {
	start := time.Now()
	user := "unknown"
	resultCount := 0
	statusStr := "success"
	var errDetail *string
	defer func() {
		s.emit(ctx, "unwrap", user, nil, resultCount, statusStr, errDetail, time.Since(start))
	}()

	if s.v.inviteRedeem == nil || s.v.memberAct == nil {
		msg := "invite redemption is not enabled on this vault"
		statusStr = "error"
		errDetail = &msg
		return &pb.UnwrapResponse{Error: msg}, status.Error(codes.Unimplemented, msg)
	}
	b, err := s.v.inviteRedeem.Lookup(req.GetHandle(), inviteCreationPath)
	if err != nil {
		code, msg := mapInviteError(err)
		statusStr, errDetail = inviteErrStatus(code, msg)
		return &pb.UnwrapResponse{Error: msg}, status.Error(code, msg)
	}
	user = b.Email
	if s.v.memberDir != nil {
		if _, st, ok := s.v.memberDir.LookupByEmail(b.Email); ok && st == members.StatusDisabled {
			msg := fmt.Sprintf("member '%s' is disabled; invite not consumed", b.Email)
			statusStr = "denied"
			errDetail = &msg
			return &pb.UnwrapResponse{Error: msg}, status.Error(codes.PermissionDenied, msg)
		}
	}
	token, memberID, err := s.v.inviteRedeem.Unwrap(req.GetHandle())
	if err != nil {
		code, msg := mapInviteError(err)
		statusStr, errDetail = inviteErrStatus(code, msg)
		return &pb.UnwrapResponse{Error: msg}, status.Error(code, msg)
	}
	if err := s.v.memberAct.Activate(memberID); err != nil {
		msg := fmt.Sprintf("invite consumed but member could not be activated: %v", err)
		statusStr = "error"
		errDetail = &msg
		return &pb.UnwrapResponse{Error: msg}, status.Error(codes.Internal, msg)
	}
	resultCount = 1
	return &pb.UnwrapResponse{Token: token, MemberId: memberID}, nil
}

// inviteCreationPath is the wrap-path binding stamped on invites minted by the
// admin member-invite surface. LookupWrap/Unwrap pass it to the invite store so
// a wrap minted by any other surface is rejected (§8.3), and the rune-mcp
// redeemer checks the same constant. Must stay in sync with the admin issuer
// and the MCP's baked expected value.
const inviteCreationPath = "admin.member.invite"

// mapInviteError maps invites.ErrXxx → (gRPC code, message) for the pre-auth
// redemption RPCs. "Already used" is FailedPrecondition, not NotFound, on
// purpose: a consumed code presented by someone who never used it is the
// interception alarm (§8.3). A creation-path mismatch maps to NotFound so this
// surface does not disclose wraps minted by any other path.
func mapInviteError(err error) (codes.Code, string) {
	switch {
	case errors.As(err, new(invites.ErrInviteConsumed)),
		errors.As(err, new(invites.ErrInviteExpired)):
		return codes.FailedPrecondition, err.Error()
	case errors.As(err, new(invites.ErrInviteCompromised)):
		return codes.PermissionDenied, err.Error()
	case errors.As(err, new(invites.ErrInviteNotFound)),
		errors.As(err, new(invites.ErrCreationPathMismatch)):
		return codes.NotFound, err.Error()
	}
	return codes.Internal, err.Error()
}

// inviteErrStatus tags a mapped invite error for the audit log: gate refusals
// are "denied", store/internal failures are "error".
func inviteErrStatus(code codes.Code, msg string) (string, *string) {
	if code == codes.Internal {
		return "error", &msg
	}
	return "denied", &msg
}
