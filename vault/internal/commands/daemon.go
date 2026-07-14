package commands

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"

	"github.com/CryptoLabInc/rune-admin/vault/internal/crypto"
	"github.com/CryptoLabInc/rune-admin/vault/internal/groups"
	"github.com/CryptoLabInc/rune-admin/vault/internal/invites"
	"github.com/CryptoLabInc/rune-admin/vault/internal/members"
	"github.com/CryptoLabInc/rune-admin/vault/internal/server"
	"github.com/CryptoLabInc/rune-admin/vault/internal/tokens"
)

func newDaemonCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:    "daemon",
		Short:  "Manage the runevault daemon process",
		Hidden: true,
	}
	cmd.AddCommand(newDaemonStartCmd())
	return cmd
}

func newDaemonStartCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "start",
		Short: "Start the daemon in the foreground",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runDaemonStart(cmd.Context())
		},
	}
}

func runDaemonStart(ctx context.Context) error {
	cfg, err := server.LoadConfig(globals.configPath)
	if err != nil {
		return err
	}
	if globals.adminSocket != "" {
		cfg.Server.Admin.Socket = globals.adminSocket
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	store := tokens.NewStore()
	if err := store.LoadFromFiles(cfg.Tokens.RolesFile, cfg.Tokens.TokensFile); err != nil {
		return err
	}
	defer store.Shutdown()

	keyParams := crypto.KeysParams{
		Root:  cfg.Keys.Path,
		KeyID: "vault-key",
		Dim:   cfg.Keys.EmbeddingDim,
	}
	if err := crypto.EnsureKeys(keyParams); err != nil {
		return fmt.Errorf("daemon: ensure keys: %w", err)
	}
	// Open the full key set, dial runespace, and register the eval key.
	eng, err := crypto.OpenEngine(ctx, crypto.EngineParams{
		Keys:     keyParams,
		Endpoint: cfg.Envector.Endpoint,
		Token:    cfg.Envector.APIKey,
		Insecure: true, // integration test: runespace served plaintext on localhost
	})
	if err != nil {
		return fmt.Errorf("daemon: open runespace engine: %w", err)
	}
	defer eng.Close()

	audit, err := server.NewAuditLogger(cfg.Audit)
	if err != nil {
		return err
	}
	defer audit.Close()

	// Group RBAC + member/invite stores (plan §6-D2, §8.3): load-once with the
	// same debounced-persist pattern as tokens; missing files start empty. A
	// cyclic group tree or a malformed/duplicate-keyed file fails startup on
	// purpose.
	groupStore := groups.NewStore()
	// Preserve the store's built-in DefaultLimits (plan §5: read 10 / write 50)
	// when config omits a value — a zero TopKRead would otherwise reject every
	// recall (TopKLimit returns 0 → topK ≥ 1 always exceeds it).
	lim := groups.DefaultLimits()
	if cfg.Groups.TopKRead > 0 {
		lim.TopKRead = cfg.Groups.TopKRead
	}
	if cfg.Groups.TopKWrite > 0 {
		lim.TopKWrite = cfg.Groups.TopKWrite
	}
	groupStore.SetLimits(lim)
	groupStore.SetOrgAdmins(cfg.Groups.OrgAdmins...)
	// Memberships are keyed by the immutable member UUID, not the email:
	// inject the id-format contract before the store loads so a legacy
	// email-keyed memberships.yml refuses to boot.
	groupStore.SetPersonKeyValidator(members.ValidateID)
	groupsPath, membershipsPath := cfg.GroupsFiles()
	if err := groupStore.LoadFromFiles(groupsPath, membershipsPath); err != nil {
		return fmt.Errorf("daemon: load groups: %w", err)
	}
	defer groupStore.Shutdown()

	memberStore := members.NewStore()
	inviteStore := invites.NewStore()
	membersPath, invitesPath := cfg.MembersFiles()
	if err := memberStore.LoadFromFile(membersPath); err != nil {
		return fmt.Errorf("daemon: load members: %w", err)
	}
	defer memberStore.Shutdown()
	if err := inviteStore.LoadFromFile(invitesPath); err != nil {
		return fmt.Errorf("daemon: load invites: %w", err)
	}
	defer inviteStore.Shutdown()

	// Invite delivery (design-decisions §8.3): the log mailer appends one JSON
	// record per invite; inviteConn is the connection info embedded in the mail
	// (endpoint + CA pin) so the invitee can dial the vault to redeem.
	mailer := server.NewLogMailer(cfg.MailLogFile())
	inviteConn := server.InviteConnInfo{
		VaultEndpoint: cfg.Members.VaultEndpoint,
		CAPemURL:      cfg.Members.CAPemURL,
		CAPemSHA256:   cfg.Members.CAPemSHA256,
	}

	v := server.NewVault(cfg, store, eng, audit)
	defer v.Close()
	// Flip the capture dataplane from the legacy token-role gate to the group
	// judge, and turn on the permissions / invite-redemption RPCs (all nil
	// until now → legacy fallback / Unimplemented).
	v.SetGroups(groupStore)
	v.SetMemberDirectory(memberStore)
	v.SetInviteRedemption(inviteStore, memberStore)

	slog.Info("vault: starting daemon",
		"pid", os.Getpid(),
		"config", cfg.Source,
		"grpc_addr", fmt.Sprintf("%s:%d", cfg.Server.GRPC.Host, cfg.Server.GRPC.Port),
		"admin_socket", cfg.Server.Admin.Socket)

	// Mount the member-admin routes (register/invite) alongside the token/
	// role/group routes so the human-invite flow is served over the admin
	// socket. UseEngineTagStats is intentionally NOT called: the GetTagStats
	// sole-tag delete-guard seam is excluded per team decision (2026-07-14).
	adminFactory := server.NewMemberAdminFactory(memberStore, inviteStore, mailer, inviteConn, cfg.InviteTTL())
	return server.Serve(ctx, v, adminFactory)
}
