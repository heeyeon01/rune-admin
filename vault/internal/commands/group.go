package commands

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/spf13/cobra"
)

// newGroupCmd wires `runevault group ...` — the operator surface for the
// group RBAC store (plan §6-D8 layer 1: full power + audit; the §5 grant
// judge applies to authenticated identities, not to this local socket).
// Every mutation takes --actor, recorded as "local-admin:<actor>".
func newGroupCmd() *cobra.Command {
	var actor string
	cmd := &cobra.Command{
		Use:   "group",
		Short: "Manage RBAC groups and memberships",
	}
	cmd.PersistentFlags().StringVar(&actor, "actor", "unknown",
		"Operator name recorded in the audit trail (granted_by: local-admin:<actor>)")
	cmd.AddCommand(
		newGroupCreateCmd(&actor),
		newGroupRenameCmd(&actor),
		newGroupDeleteCmd(&actor),
		newGroupGrantCmd(&actor),
		newGroupRevokeCmd(&actor),
		newGroupListCmd(),
	)
	return cmd
}

type groupResult struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	ParentID  string `json:"parent_id"`
	CreatedAt string `json:"created_at"`
	Depth     int    `json:"depth"`
}

func groupPath(ref string) string { return "/groups/" + url.PathEscape(ref) }

func newGroupCreateCmd(actor *string) *cobra.Command {
	var name, parent string
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create a group (optionally under a parent)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ac, err := resolveAdminClient()
			if err != nil {
				return err
			}
			body := map[string]any{"name": name, "parent": parent, "actor": *actor}
			var result groupResult
			if err := ac.Do("POST", "/groups", body, &result); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Group '%s' created.\n", result.Name)
			fmt.Fprintf(out, "  ID: %s (immutable — this is the record tag value)\n", result.ID)
			if result.ParentID != "" {
				fmt.Fprintf(out, "  Parent: %s\n", result.ParentID)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "Group name (unique)")
	cmd.Flags().StringVar(&parent, "parent", "", "Parent group (ID or name; empty = root)")
	_ = cmd.MarkFlagRequired("name")
	return cmd
}

func newGroupRenameCmd(actor *string) *cobra.Command {
	var group, newName string
	cmd := &cobra.Command{
		Use:   "rename",
		Short: "Rename a group (the ID/tag never changes, records are unaffected)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ac, err := resolveAdminClient()
			if err != nil {
				return err
			}
			body := map[string]any{"name": newName, "actor": *actor}
			var result groupResult
			if err := ac.Do("PUT", groupPath(group), body, &result); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Group renamed to '%s' (ID %s unchanged).\n", result.Name, result.ID)
			return nil
		},
	}
	cmd.Flags().StringVar(&group, "group", "", "Group to rename (ID or name)")
	cmd.Flags().StringVar(&newName, "name", "", "New group name")
	_ = cmd.MarkFlagRequired("group")
	_ = cmd.MarkFlagRequired("name")
	return cmd
}

func newGroupDeleteCmd(actor *string) *cobra.Command {
	var group string
	cmd := &cobra.Command{
		Use:   "delete",
		Short: "Delete an empty group (no subgroups, no members, no sole-tag records)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ac, err := resolveAdminClient()
			if err != nil {
				return err
			}
			var result struct {
				Message string `json:"message"`
			}
			path := groupPath(group) + "?actor=" + url.QueryEscape(*actor)
			if err := ac.Do("DELETE", path, nil, &result); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), result.Message)
			return nil
		},
	}
	cmd.Flags().StringVar(&group, "group", "", "Group to delete (ID or name)")
	_ = cmd.MarkFlagRequired("group")
	return cmd
}

func newGroupGrantCmd(actor *string) *cobra.Command {
	var user, group, role string
	cmd := &cobra.Command{
		Use:   "grant",
		Short: "Grant a user (by email) a role on a group (read|write|edit)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ac, err := resolveAdminClient()
			if err != nil {
				return err
			}
			body := map[string]any{"user": user, "role": role, "actor": *actor}
			var result struct {
				User      string `json:"user"`
				GroupID   string `json:"group_id"`
				Role      string `json:"role"`
				GrantedBy string `json:"granted_by"`
			}
			if err := ac.Do("POST", groupPath(group)+"/grant", body, &result); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Granted '%s' role '%s' on group '%s'.\n", result.User, result.Role, group)
			fmt.Fprintf(out, "  Recorded granted_by: %s\n", result.GrantedBy)
			return nil
		},
	}
	cmd.Flags().StringVar(&user, "user", "", "Username")
	cmd.Flags().StringVar(&group, "group", "", "Group (ID or name)")
	cmd.Flags().StringVar(&role, "role", "", "Role: read|write|edit")
	_ = cmd.MarkFlagRequired("user")
	_ = cmd.MarkFlagRequired("group")
	_ = cmd.MarkFlagRequired("role")
	return cmd
}

func newGroupRevokeCmd(actor *string) *cobra.Command {
	var user, group string
	cmd := &cobra.Command{
		Use:   "revoke",
		Short: "Revoke a user's membership on a group",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ac, err := resolveAdminClient()
			if err != nil {
				return err
			}
			body := map[string]any{"user": user, "actor": *actor}
			var result struct {
				Message string `json:"message"`
			}
			if err := ac.Do("POST", groupPath(group)+"/revoke", body, &result); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), result.Message)
			return nil
		},
	}
	cmd.Flags().StringVar(&user, "user", "", "Username")
	cmd.Flags().StringVar(&group, "group", "", "Group (ID or name)")
	_ = cmd.MarkFlagRequired("user")
	_ = cmd.MarkFlagRequired("group")
	return cmd
}

func newGroupListCmd() *cobra.Command {
	var withMembers bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the group tree (and memberships with --members)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ac, err := resolveAdminClient()
			if err != nil {
				return err
			}
			var groupsResp struct {
				Groups []groupResult `json:"groups"`
			}
			if err := ac.Do("GET", "/groups", nil, &groupsResp); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if len(groupsResp.Groups) == 0 {
				fmt.Fprintln(out, "No groups defined.")
			} else {
				fmt.Fprintf(out, "%-40s %-38s %5s\n", "GROUP", "ID", "DEPTH")
				for _, g := range groupsResp.Groups {
					indent := strings.Repeat("  ", g.Depth-1)
					fmt.Fprintf(out, "%-40s %-38s %5d\n", indent+g.Name, g.ID, g.Depth)
				}
			}
			if !withMembers {
				return nil
			}
			var memResp struct {
				Memberships []struct {
					User      string `json:"user"`
					GroupID   string `json:"group_id"`
					Role      string `json:"role"`
					GrantedBy string `json:"granted_by"`
					GrantedAt string `json:"granted_at"`
				} `json:"memberships"`
			}
			if err := ac.Do("GET", "/memberships", nil, &memResp); err != nil {
				return err
			}
			fmt.Fprintln(out)
			if len(memResp.Memberships) == 0 {
				fmt.Fprintln(out, "No memberships.")
				return nil
			}
			fmt.Fprintf(out, "%-16s %-38s %-6s %-24s %s\n", "USER", "GROUP_ID", "ROLE", "GRANTED_BY", "GRANTED_AT")
			for _, m := range memResp.Memberships {
				fmt.Fprintf(out, "%-16s %-38s %-6s %-24s %s\n", m.User, m.GroupID, m.Role, m.GrantedBy, m.GrantedAt)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&withMembers, "members", false, "Also list memberships")
	return cmd
}
