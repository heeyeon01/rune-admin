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

	// Group RBAC store (plan §6-D2): same load-once + debounced-persist
	// pattern as tokens. A cyclic tree fails startup on purpose.
	groupStore := groups.NewStore()
	groupStore.SetLimits(groups.Limits{
		TopKRead:  cfg.Groups.TopKRead,
		TopKWrite: cfg.Groups.TopKWrite,
	})
	// Organization admin(s) — the Owner identity that gates grant/revoke and
	// the org-wide member-roles listing (plan §5, §6-D8).
	groupStore.SetOrgAdmins(cfg.Groups.OrgAdmins...)
	// Member deployments key group memberships by the immutable member UUID,
	// not the email: inject the member-id contract before the store loads or
	// serves, so a legacy email-keyed memberships.yml refuses to boot
	// (greenfield-only, spec appendix B#10). ValidateID is a pure format
	// check — no ordering dependency on the member-store load below.
	groupStore.SetPersonKeyValidator(members.ValidateID)
	groupsPath, membershipsPath := cfg.GroupsFiles()
	if err := groupStore.LoadFromFiles(groupsPath, membershipsPath); err != nil {
		return fmt.Errorf("daemon: load groups: %w", err)
	}
	defer groupStore.Shutdown()

	// Member registry + one-time invite wrap store (design-decisions §6.6/§8.3):
	// same load-once + debounced-persist pattern as groups/tokens. A malformed
	// or duplicate-keyed file fails startup on purpose.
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
	mailer := server.NewLogMailer(cfg.MailLogFile())
	inviteConn := server.InviteConnInfo{
		VaultEndpoint: cfg.Members.VaultEndpoint,
		CAPemURL:      cfg.Members.CAPemURL,
		CAPemSHA256:   cfg.Members.CAPemSHA256,
	}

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

	v := server.NewVault(cfg, store, groupStore, eng, audit)
	defer v.Close()
	// Wire the group-delete sole-tag guard to the live engine (plan §6-D7).
	// Absent this the guard stays fail-closed (refuses deletion).
	v.UseEngineTagStats()
	// Wire the dataplane member-status gate + judge-key resolver to the member
	// registry: a token whose user is a DISABLED member is denied on the gRPC
	// surface even if the token itself still validates (defense in depth for
	// member disable), and a registered user's token email resolves to the
	// member UUID the groups judge is keyed by.
	v.SetMemberDirectory(memberStore)
	// Wire the pre-auth invite redemption RPCs (LookupWrap/Unwrap — §8.3/§8.4
	// model P) to the invite wrap store and the member registry.
	v.SetInviteRedemption(inviteStore, memberStore)

	slog.Info("vault: starting daemon",
		"pid", os.Getpid(),
		"config", cfg.Source,
		"grpc_addr", fmt.Sprintf("%s:%d", cfg.Server.GRPC.Host, cfg.Server.GRPC.Port),
		"admin_socket", cfg.Server.Admin.Socket)

	adminFactory := server.NewMemberAdminFactory(memberStore, inviteStore, mailer, inviteConn, cfg.InviteTTL())
	return server.Serve(ctx, v, adminFactory)
}
