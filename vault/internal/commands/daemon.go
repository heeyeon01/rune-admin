package commands

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"

	"github.com/CryptoLabInc/rune-admin/vault/internal/crypto"
	"github.com/CryptoLabInc/rune-admin/vault/internal/groups"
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
	groupsPath, membershipsPath := cfg.GroupsFiles()
	if err := groupStore.LoadFromFiles(groupsPath, membershipsPath); err != nil {
		return fmt.Errorf("daemon: load groups: %w", err)
	}
	defer groupStore.Shutdown()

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

	slog.Info("vault: starting daemon",
		"pid", os.Getpid(),
		"config", cfg.Source,
		"grpc_addr", fmt.Sprintf("%s:%d", cfg.Server.GRPC.Host, cfg.Server.GRPC.Port),
		"admin_socket", cfg.Server.Admin.Socket)

	return server.Serve(ctx, v, server.AdminFromConfig)
}
