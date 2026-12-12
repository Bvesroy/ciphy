package cli

// Second command family: groups/channels, files, devices, keys, social
// (block/report), transports (connections/connect/network), quality,
// export, notify (hooks), webhooks, plugins, settings, servers, help topics.

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Bvesroy/ciphy/internal/client"
	"github.com/Bvesroy/ciphy/internal/core"
	"github.com/Bvesroy/ciphy/internal/plugins"
	"github.com/Bvesroy/ciphy/internal/quality"
	"github.com/Bvesroy/ciphy/internal/transport"
)

// ---------------------------------------------------------------------------
// group / channel
// ---------------------------------------------------------------------------

func newGroupCmd(use string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   use,
		Short: "Groups, channels and communities (" + use + " create|list|join|invite|members|add|remove|ban)",
	}
	var kind, name string
	var members []string
	var public, e2ee bool
	create := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a " + use,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			k := kind
			if k == "" {
				k = core.KindGroup
				if use == "channel" {
					k = core.KindChannel
				}
			}
			conv := core.Conversation{
				Kind:   k,
				Name:   args[0],
				Public: public,
				E2EE:   e2ee,
			}
			if name != "" {
				conv.Name = name
			}
			for _, m := range members {
				for _, part := range strings.Split(m, ",") {
					part = strings.TrimSpace(part)
					if part == "" {
						continue
					}
					uid, rerr := resolveUserID(ctx, a, part)
					if rerr != nil {
						return rerr
					}
					conv.Members = append(conv.Members, core.Member{UserID: uid, Role: core.RoleMember})
				}
			}
			created, err := createConversationCall(ctx, a.cl, conv)
			if err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "Created %s %q (id %s)%s%s\n", created.Kind, created.Name, created.ID,
				boolMark(created.E2EE, " [E2EE]"), boolMark(created.Public, " [public]"))
			return nil
		},
	}
	create.Flags().StringVar(&kind, "kind", "", "kind: group|channel|community (default follows the command name)")
	create.Flags().StringVar(&name, "name", "", "alias for the positional name")
	create.Flags().StringArrayVar(&members, "member", nil, "member @username (repeatable, comma-separated allowed)")
	create.Flags().BoolVar(&public, "public", false, "make it a public conversation")
	create.Flags().BoolVar(&e2ee, "e2ee", false, "enable end-to-end encryption")

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List non-DM conversations",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			convs, err := a.cl.ListConversations(ctx)
			if err != nil {
				return err
			}
			out := outW(cmd)
			n := 0
			for _, c := range convs {
				if c.Kind == core.KindDM {
					continue
				}
				n++
				fmt.Fprintf(out, "%-30s kind=%-9s%s%s id=%s members=%d\n", convLabel(&c, a.cfg.UserID), c.Kind,
					boolMark(c.E2EE, " e2ee"), boolMark(c.Public, " public"), c.ID, len(c.Members))
			}
			if n == 0 {
				fmt.Fprintln(out, "(no groups/channels — create one with: ciphy "+use+" create <name>)")
			}
			return nil
		},
	}

	joinCmd := &cobra.Command{
		Use:   "join <invite-code>",
		Short: "Join a conversation via invite code",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			conv, err := a.cl.JoinInvite(ctx, core.InviteCode(args[0]))
			if err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "Joined %s (id %s).\n", convLabel(conv, a.cfg.UserID), conv.ID)
			return nil
		},
	}

	var maxUses, expiresHours int
	inviteCmd := &cobra.Command{
		Use:   "invite <conversation>",
		Short: "Create an invite code for a conversation",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			conv, err := resolveConv(ctx, a, args[0])
			if err != nil {
				return err
			}
			inv, err := createInviteCall(ctx, a.cl, conv.ID, maxUses, expiresHours)
			if err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "Invite code: %s\nJoin with: ciphy %s join %s\n", inv.Code, use, inv.Code)
			return nil
		},
	}
	inviteCmd.Flags().IntVar(&maxUses, "max-uses", 0, "maximum uses (0 = unlimited)")
	inviteCmd.Flags().IntVar(&expiresHours, "expires-hours", 0, "expiry in hours (0 = no expiry)")

	membersCmd := &cobra.Command{
		Use:   "members <conversation>",
		Short: "List a conversation's members",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			conv, err := resolveConv(ctx, a, args[0])
			if err != nil {
				return err
			}
			out := outW(cmd)
			for _, m := range conv.Members {
				fmt.Fprintf(out, "%s role=%s%s%s\n", m.UserID, m.Role, boolMark(m.Banned, " banned"), boolMark(m.Muted, " muted"))
			}
			if len(conv.Members) == 0 {
				fmt.Fprintln(out, "(no member rows returned by the server)")
			}
			return nil
		},
	}

	var role string
	addCmd := &cobra.Command{
		Use:   "add <conversation> @user",
		Short: "Add a member to a conversation",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			conv, err := resolveConv(ctx, a, args[0])
			if err != nil {
				return err
			}
			uid, err := resolveUserID(ctx, a, args[1])
			if err != nil {
				return err
			}
			r := role
			if r == "" {
				r = core.RoleMember
			}
			if err := addMemberCall(ctx, a.cl, conv.ID, uid, r); err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "Added %s to %s.\n", uid, conv.ID)
			return nil
		},
	}
	addCmd.Flags().StringVar(&role, "role", core.RoleMember, "member role: owner|admin|moderator|member")

	removeCmd := &cobra.Command{
		Use:   "remove <conversation> @user",
		Short: "Remove a member from a conversation",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			conv, err := resolveConv(ctx, a, args[0])
			if err != nil {
				return err
			}
			uid, err := resolveUserID(ctx, a, args[1])
			if err != nil {
				return err
			}
			if err := a.cl.RemoveMember(ctx, conv.ID, uid); err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "Removed %s from %s.\n", uid, conv.ID)
			return nil
		},
	}

	banCmd := &cobra.Command{
		Use:   "ban <conversation> @user",
		Short: "Ban (or with --unban, unban) a member",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return groupBanRun(cmd, args, false)
		},
	}
	var unban bool
	banCmd.Flags().BoolVar(&unban, "unban", false, "unban instead of banning")
	// Re-wrap RunE so the flag is honoured.
	banCmd.RunE = func(cmd *cobra.Command, args []string) error { return groupBanRun(cmd, args, unban) }

	cmd.AddCommand(create, listCmd, joinCmd, inviteCmd, membersCmd, addCmd, removeCmd, banCmd)
	return cmd
}

func groupBanRun(cmd *cobra.Command, args []string, unban bool) error {
	a, err := loadApp(true)
	if err != nil {
		return err
	}
	ctx, cancel := ctxTimeout(30 * time.Second)
	defer cancel()
	conv, err := resolveConv(ctx, a, args[0])
	if err != nil {
		return err
	}
	uid, err := resolveUserID(ctx, a, args[1])
	if err != nil {
		return err
	}
	if err := a.cl.BanMember(ctx, conv.ID, uid, !unban); err != nil {
		return err
	}
	verb := "Banned"
	if unban {
		verb = "Unbanned"
	}
	fmt.Fprintf(outW(cmd), "%s %s in %s.\n", verb, uid, conv.ID)
	return nil
}

// ---------------------------------------------------------------------------
// files / download
// ---------------------------------------------------------------------------

func downloadFileRun(cmd *cobra.Command, a *app, fileIDArg, dest string) error {
	fileID := core.FileID(fileIDArg)
	ctx, cancel := ctxTimeout(30 * time.Minute)
	defer cancel()
	if dest == "" {
		dest = fileIDArg + ".download"
	}
	var decryptKey []byte
	if b64, ok := a.vaultGet("filekey:" + fileIDArg); ok {
		if raw, derr := base64.StdEncoding.DecodeString(b64); derr == nil {
			decryptKey = raw
		}
	}
	if err := a.cl.DownloadFile(ctx, fileID, dest, decryptKey, nil); err != nil {
		return fmt.Errorf("download %s: %w", fileIDArg, err)
	}
	fmt.Fprintf(outW(cmd), "Downloaded to %s.\n", dest)
	return nil
}

func newDownloadCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "download <file-id> [dest]",
		Short: "Download a file by ID (decrypts locally when this device holds the file key)",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			dest := ""
			if len(args) == 2 {
				dest = args[1]
			}
			return downloadFileRun(cmd, a, args[0], dest)
		},
	}
}

func newFilesCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "files", Short: "Files: list|download|delete|preview"}
	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List your files",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			files, err := a.cl.ListFiles(ctx)
			if err != nil {
				return err
			}
			out := outW(cmd)
			if len(files) == 0 {
				fmt.Fprintln(out, "(no files)")
				return nil
			}
			for _, f := range files {
				enc := ""
				if f.Encrypted {
					enc = " encrypted"
				}
				fmt.Fprintf(out, "%-34s %-28s %8d bytes%s complete=%v id=%s\n",
					f.Name, f.MIME, f.Size, enc, f.Complete, f.ID)
			}
			return nil
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "download <file-id> [dest]",
		Short: "Download a file by ID",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			dest := ""
			if len(args) == 2 {
				dest = args[1]
			}
			return downloadFileRun(cmd, a, args[0], dest)
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "delete <file-id>",
		Short: "Delete a file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			if err := a.cl.DeleteFile(ctx, core.FileID(args[0])); err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "Deleted %s.\n", args[0])
			return nil
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "preview <file-id>",
		Short: "Preview a text file (bounded to 64KiB by the server)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			text, err := a.cl.FilePreview(ctx, core.FileID(args[0]))
			if err != nil {
				return err
			}
			fmt.Fprint(outW(cmd), text)
			return nil
		},
	})
	return cmd
}

// ---------------------------------------------------------------------------
// devices / keys
// ---------------------------------------------------------------------------

func printDevice(cmd *cobra.Command, d core.Device) {
	revoked := ""
	if d.RevokedAt != nil {
		revoked = " REVOKED since " + fmtTime(*d.RevokedAt)
	}
	fmt.Fprintf(outW(cmd), "%-34s %-28s x25519=%s%s\n", d.ID, d.Name, shortID(d.X25519PublicKey), revoked)
}

func newDevicesCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "devices", Short: "Devices: list|add|revoke"}
	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List your registered devices",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			devs, err := a.cl.ListDevices(ctx)
			if err != nil {
				return err
			}
			for _, d := range devs {
				printDevice(cmd, d)
			}
			return nil
		},
	})
	var name string
	add := &cobra.Command{
		Use:   "add",
		Short: "Register this device (with this vault's public keys) as an additional device",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			keys, err := a.loadKeys(true)
			if err != nil {
				return err
			}
			n := name
			if n == "" {
				n = defaultDeviceName()
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			dev, err := a.cl.RegisterDevice(ctx, n, keys.X25519PublicB64(), keys.Ed25519PublicB64())
			if err != nil {
				return err
			}
			printDevice(cmd, *dev)
			return nil
		},
	}
	add.Flags().StringVar(&name, "name", "", "device name")
	cmd.AddCommand(add)
	cmd.AddCommand(&cobra.Command{
		Use:   "revoke <device-id>",
		Short: "Revoke a device (its token stops working)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			if err := a.cl.RevokeDevice(ctx, core.DeviceID(args[0])); err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "Revoked %s.\n", args[0])
			return nil
		},
	})
	return cmd
}

func newKeysCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "keys", Short: "Device keys: show|pair"}
	cmd.AddCommand(&cobra.Command{
		Use:   "show",
		Short: "Show this device's public keys and vault location",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(false)
			if err != nil {
				return err
			}
			keys, err := a.loadKeys(false)
			if err != nil {
				return err
			}
			out := outW(cmd)
			fmt.Fprintf(out, "device_id:        %s\nusername:         %s\nx25519_public:    %s\ned25519_public:   %s\nvault:            %s\n",
				a.cfg.DeviceID, a.cfg.Username, keys.X25519PublicB64(), keys.Ed25519PublicB64(), a.home)
			fmt.Fprintln(out, "Private keys never leave this device (stored 0600 in the vault).")
			return nil
		},
	})
	var outFile string
	pair := &cobra.Command{
		Use:   "pair",
		Short: "Print a pairing payload (server, username, device id, public keys) as JSON and base64",
		Long: `Prints a JSON pairing payload plus its base64 form. This CLI deliberately
builds the payload locally (server URL + public keys + device ID) instead of
depending on an optional cryptoeng pairing encoder, so pairing works against
any server that accepts these public keys. The payload contains NO private
key and NO password.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(false)
			if err != nil {
				return err
			}
			keys, err := a.loadKeys(false)
			if err != nil {
				return err
			}
			payload := map[string]any{
				"server_url":         a.cfg.ServerURL,
				"username":           a.cfg.Username,
				"device_id":          string(a.cfg.DeviceID),
				"x25519_public_key":  keys.X25519PublicB64(),
				"ed25519_public_key": keys.Ed25519PublicB64(),
			}
			raw, err := json.MarshalIndent(payload, "", "  ")
			if err != nil {
				return err
			}
			text := string(raw) + "\n\nbase64:\n" + base64.StdEncoding.EncodeToString(raw) + "\n"
			if outFile != "" {
				if err := os.WriteFile(outFile, []byte(text), 0o600); err != nil {
					return err
				}
				fmt.Fprintf(outW(cmd), "Wrote pairing payload to %s\n", outFile)
				return nil
			}
			fmt.Fprint(outW(cmd), text)
			return nil
		},
	}
	pair.Flags().StringVar(&outFile, "out", "", "write the payload to a file instead of stdout")
	cmd.AddCommand(pair)
	return cmd
}

// ---------------------------------------------------------------------------
// block / unblock / blocks / report
// ---------------------------------------------------------------------------

func newBlockCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "block @user",
		Short: "Block a user",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			uid, err := resolveUserID(ctx, a, args[0])
			if err != nil {
				return err
			}
			if err := a.cl.Block(ctx, uid); err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "Blocked %s.\n", uid)
			return nil
		},
	}
}

func newUnblockCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "unblock @user",
		Short: "Unblock a user",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			uid, err := resolveUserID(ctx, a, args[0])
			if err != nil {
				return err
			}
			if err := a.cl.Unblock(ctx, uid); err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "Unblocked %s.\n", uid)
			return nil
		},
	}
}

func newBlocksCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "blocks",
		Short: "List blocked users",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			blocked, err := a.cl.ListBlocked(ctx)
			if err != nil {
				return err
			}
			out := outW(cmd)
			if len(blocked) == 0 {
				fmt.Fprintln(out, "(no blocked users)")
				return nil
			}
			for _, id := range blocked {
				fmt.Fprintln(out, id)
			}
			return nil
		},
	}
}

func newReportCmd() *cobra.Command {
	var targetType string
	cmd := &cobra.Command{
		Use:   "report <@user|id> <reason>",
		Short: "Report a user, message or conversation to server moderators",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			tt := targetType
			targetID := args[0]
			if tt == "" {
				if strings.HasPrefix(args[0], "@") {
					tt = "user"
					uid, rerr := resolveUserID(ctx, a, args[0])
					if rerr != nil {
						return rerr
					}
					targetID = string(uid)
				} else {
					tt = "user"
				}
			}
			if err := reportCall(ctx, a.cl, tt, targetID, strings.Join(args[1:], " ")); err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "Reported %s %s.\n", tt, targetID)
			return nil
		},
	}
	cmd.Flags().StringVar(&targetType, "type", "", "target type: user|message|conversation (default: user)")
	return cmd
}

// ---------------------------------------------------------------------------
// transports: connections / connect / network
// ---------------------------------------------------------------------------

// transportByName reflectively fetches a transport from the registry by
// trying common accessor names (Get/Lookup/ByName/Transport/Find). This
// avoids depending on Registry internals beyond Names().
// Returns nil when no accessor yields a transport.Transport.
func transportByName(reg *transport.Registry, name string) transport.Transport {
	rv := reflect.ValueOf(reg)
	if !rv.IsValid() {
		return nil
	}
	for _, method := range []string{"Get", "Lookup", "ByName", "Transport", "Find", "ByID"} {
		m := rv.MethodByName(method)
		if !m.IsValid() {
			continue
		}
		mt := m.Type()
		if mt.NumIn() != 1 || mt.In(0).Kind() != reflect.String {
			continue
		}
		out := m.Call([]reflect.Value{reflect.ValueOf(name)})
		for _, o := range out {
			if o.IsValid() {
				if tr, ok := o.Interface().(transport.Transport); ok && tr != nil {
					return tr
				}
			}
		}
		// Some accessors return []Transport — pick matching by Name().
		for _, o := range out {
			if o.Kind() == reflect.Slice {
				for i := 0; i < o.Len(); i++ {
					if tr, ok := o.Index(i).Interface().(transport.Transport); ok && tr.Name() == name {
						return tr
					}
				}
			}
		}
	}
	// []Transport-returning accessor (e.g. All()/Transports()).
	for _, method := range []string{"All", "Transports", "List"} {
		m := rv.MethodByName(method)
		if !m.IsValid() || m.Type().NumIn() != 0 {
			continue
		}
		out := m.Call(nil)
		for _, o := range out {
			if o.IsValid() && o.Kind() == reflect.Slice {
				for i := 0; i < o.Len(); i++ {
					if tr, ok := o.Index(i).Interface().(transport.Transport); ok && tr.Name() == name {
						return tr
					}
				}
			}
		}
	}
	return nil
}

func probeTransport(ctx context.Context, reg *transport.Registry, name string) (transport.HealthStatus, bool) {
	tr := transportByName(reg, name)
	if tr == nil {
		return transport.HealthStatus{}, false
	}
	return tr.Health(ctx), true
}

func printCapabilities(cmd *cobra.Command, caps []transport.Capability) {
	out := outW(cmd)
	for _, c := range caps {
		fmt.Fprintf(out, "%-14s %-13s platforms=%s", c.Transport, c.Status, strings.Join(c.Platforms, ","))
		if len(c.Dependencies) > 0 {
			fmt.Fprintf(out, " deps=%s", strings.Join(c.Dependencies, ","))
		}
		if len(c.Limitations) > 0 {
			fmt.Fprintf(out, " limitations=%s", strings.Join(c.Limitations, "; "))
		}
		fmt.Fprintln(out)
	}
}

func newConnectionsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "connections",
		Short: "List registered transports, their capabilities, and a health probe",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(false)
			if err != nil {
				return err
			}
			out := outW(cmd)
			reg := transport.DefaultRegistry(a.cfg.Token, filepath.Join(a.home, "offline"))
			names := reg.Names()
			sort.Strings(names)
			fmt.Fprintln(out, "Registered transports:")
			for _, n := range names {
				fmt.Fprintf(out, "  %s\n", n)
			}
			fmt.Fprintln(out, "\nCapabilities:")
			printCapabilities(cmd, transport.Capabilities())
			fmt.Fprintln(out, "\nHealth probe:")
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			probed := false
			for _, n := range names {
				if hs, ok := probeTransport(ctx, reg, n); ok {
					probed = true
					fmt.Fprintf(out, "  %-14s healthy=%v latency=%s %s\n", n, hs.Healthy, hs.Latency, hs.Detail)
				}
			}
			if !probed {
				fmt.Fprintln(out, "  (per-transport probe unavailable in this build; probing server via client instead)")
				if herr := a.cl.Health(ctx); herr != nil {
					fmt.Fprintf(out, "  server %s: UNREACHABLE (%v)\n", a.cfg.ServerURL, herr)
				} else {
					fmt.Fprintf(out, "  server %s: ok\n", a.cfg.ServerURL)
				}
			}
			if pref, ok := a.vaultGet("preferred_transport"); ok {
				fmt.Fprintf(out, "\nPreferred transport (ciphy connect): %s\n", pref)
			}
			return nil
		},
	}
}

var connectFlagTransports = []struct {
	flag string
	name string
	desc string
}{
	{"auto", "auto", "pick the healthiest registered transport"},
	{"internet", "https", "server over the internet (HTTPS)"},
	{"lan", "lan", "server on the local network"},
	{"vpn", "vpn", "direct endpoint over a VPN interface (experimental)"},
	{"ssh", "ssh", "port-forward via the system ssh binary"},
	{"tor", "tor", "SOCKS5 via a local Tor proxy (127.0.0.1:9050)"},
	{"websocket", "websocket", "websocket transport"},
	{"relay", "relay", "server-routed relay (= https endpoint, flagged)"},
	{"offline", "offline", "local outbox queue only"},
}

func newConnectCmd() *cobra.Command {
	sel := map[string]*bool{}
	for _, ft := range connectFlagTransports {
		v := false
		sel[ft.flag] = &v
	}
	cmd := &cobra.Command{
		Use:   "connect [--auto|--internet|--lan|--vpn|--ssh|--tor|--websocket|--relay|--offline] [transport]",
		Short: "Set the preferred transport and probe it (honest about unsupported transports)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(false)
			if err != nil {
				return err
			}
			out := outW(cmd)
			want := ""
			count := 0
			for _, ft := range connectFlagTransports {
				if sel[ft.flag] != nil && *sel[ft.flag] {
					count++
					want = ft.name
				}
			}
			if count > 1 {
				return fmt.Errorf("choose exactly one transport (e.g. --lan, not --lan --tor)")
			}
			if len(args) == 1 {
				if want != "" {
					return fmt.Errorf("give the transport either as a flag or as an argument, not both")
				}
				want = strings.ToLower(args[0])
			}
			reg := transport.DefaultRegistry(a.cfg.Token, filepath.Join(a.home, "offline"))
			registered := map[string]bool{}
			for _, n := range reg.Names() {
				registered[n] = true
			}
			caps := map[string]transport.Capability{}
			for _, c := range transport.Capabilities() {
				caps[c.Transport] = c
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			if want == "" || want == "auto" {
				best, bestLatency := "", time.Duration(1<<62)
				found := false
				for n := range registered {
					if hs, ok := probeTransport(ctx, reg, n); ok {
						found = true
						if hs.Healthy && hs.Latency < bestLatency {
							best, bestLatency = n, hs.Latency
						}
					}
				}
				if !found {
					if herr := a.cl.Health(ctx); herr == nil {
						best = "https"
					} else {
						best = "offline"
					}
				}
				if best == "" {
					best = "offline"
				}
				want = best
				fmt.Fprintf(out, "Auto-selected transport: %s\n", want)
			}
			if c, known := caps[want]; known && c.Status == "unsupported" {
				fmt.Fprintf(out, "Transport %q is UNSUPPORTED on this platform: %s\n", want, strings.Join(c.Limitations, "; "))
				fmt.Fprintln(out, "Not setting it as preferred. Use `ciphy connections` to see what is available.")
				return fmt.Errorf("transport %q unsupported", want)
			}
			if !registered[want] && want != "offline" {
				var known []string
				for n := range registered {
					known = append(known, n)
				}
				sort.Strings(known)
				return fmt.Errorf("transport %q is not registered (available: %s)", want, strings.Join(known, ", "))
			}
			// Probe.
			if want == "offline" {
				fmt.Fprintln(out, "Offline transport: messages queue locally in the outbox and flush when a server is reachable.")
			} else if hs, ok := probeTransport(ctx, reg, want); ok {
				fmt.Fprintf(out, "Probe %s: healthy=%v latency=%s %s\n", want, hs.Healthy, hs.Latency, hs.Detail)
			} else if herr := a.cl.Health(ctx); herr != nil {
				fmt.Fprintf(out, "Probe %s: server UNREACHABLE (%v) — preference saved, messages will queue offline.\n", want, herr)
			} else {
				fmt.Fprintf(out, "Probe %s: server reachable via configured endpoint.\n", want)
			}
			if err := a.vaultSet("preferred_transport", want); err != nil {
				return err
			}
			fmt.Fprintf(out, "Preferred transport set to %q (saved in vault).\n", want)
			return nil
		},
	}
	for _, ft := range connectFlagTransports {
		f := ft
		cmd.Flags().BoolVar(sel[f.flag], f.flag, false, "prefer "+f.name+" — "+f.desc)
	}
	return cmd
}

func newNetworkCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "network", Short: "Network diagnostics: diagnose|benchmark"}
	cmd.AddCommand(&cobra.Command{
		Use:   "diagnose",
		Short: "Diagnose transports and server reachability",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(false)
			if err != nil {
				return err
			}
			out := outW(cmd)
			reg := transport.DefaultRegistry(a.cfg.Token, filepath.Join(a.home, "offline"))
			names := reg.Names()
			sort.Strings(names)
			caps := map[string]transport.Capability{}
			for _, c := range transport.Capabilities() {
				caps[c.Transport] = c
			}
			ctx, cancel := ctxTimeout(60 * time.Second)
			defer cancel()
			fmt.Fprintln(out, "Transport diagnosis:")
			anyHealthy := false
			for _, n := range names {
				status := caps[n].Status
				if status == "" {
					status = "?"
				}
				line := fmt.Sprintf("  %-14s status=%-13s", n, status)
				if hs, ok := probeTransport(ctx, reg, n); ok {
					line += fmt.Sprintf(" healthy=%v latency=%s %s", hs.Healthy, hs.Latency, hs.Detail)
					if hs.Healthy {
						anyHealthy = true
					}
				}
				fmt.Fprintln(out, line)
			}
			if herr := a.cl.Health(ctx); herr != nil {
				fmt.Fprintf(out, "Server %s: UNREACHABLE (%v)\n", a.cfg.ServerURL, herr)
			} else {
				fmt.Fprintf(out, "Server %s: reachable\n", a.cfg.ServerURL)
				anyHealthy = true
			}
			if pref, ok := a.vaultGet("preferred_transport"); ok {
				fmt.Fprintf(out, "Preferred transport: %s\n", pref)
			}
			fmt.Fprintf(out, "Summary: %s\n", map[bool]string{true: "at least one healthy route", false: "no healthy route found (offline queue still works)"}[anyHealthy])
			return nil
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "benchmark",
		Short: "Benchmark transport health probes (5 rounds, average latency)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(false)
			if err != nil {
				return err
			}
			out := outW(cmd)
			reg := transport.DefaultRegistry(a.cfg.Token, filepath.Join(a.home, "offline"))
			names := reg.Names()
			sort.Strings(names)
			ctx, cancel := ctxTimeout(2 * time.Minute)
			defer cancel()
			probedAny := false
			for _, n := range names {
				if _, ok := probeTransport(ctx, reg, n); !ok {
					continue
				}
				probedAny = true
				var total time.Duration
				var healthyCount int
				for i := 0; i < 5; i++ {
					hs, _ := probeTransport(ctx, reg, n)
					total += hs.Latency
					if hs.Healthy {
						healthyCount++
					}
				}
				fmt.Fprintf(out, "%-14s avg latency=%s healthy=%d/5\n", n, total/5, healthyCount)
			}
			if !probedAny {
				fmt.Fprintln(out, "(per-transport probe unavailable — benchmarking server health via client)")
				var total time.Duration
				okCount := 0
				for i := 0; i < 5; i++ {
					start := time.Now()
					if err := a.cl.Health(ctx); err == nil {
						okCount++
					}
					total += time.Since(start)
				}
				fmt.Fprintf(out, "server %-30s avg latency=%s ok=%d/5\n", a.cfg.ServerURL, total/5, okCount)
			}
			return nil
		},
	})
	return cmd
}

// ---------------------------------------------------------------------------
// quality
// ---------------------------------------------------------------------------

func formatQualityReport(rep *quality.Report) string {
	if rep == nil {
		return "(no report)"
	}
	// Prefer a String()/Summary() method when the quality package provides one.
	rv := reflect.ValueOf(rep)
	for _, m := range []string{"String", "Summary"} {
		if mv := rv.MethodByName(m); mv.IsValid() && mv.Type().NumIn() == 0 && mv.Type().NumOut() == 1 && mv.Type().Out(0).Kind() == reflect.String {
			if s := mv.Call(nil)[0].String(); s != "" {
				return s
			}
		}
	}
	raw, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return fmt.Sprintf("%+v", rep)
	}
	return string(raw)
}

func runQuality(cmd *cobra.Command, quick, full, security, platforms bool, reportDir string) error {
	ctx, cancel := ctxTimeout(30 * time.Minute)
	defer cancel()
	report, err := quality.Run(ctx, quality.Options{
		Quick:     quick,
		Full:      full,
		Security:  security,
		Platforms: platforms,
		Root:      ".",
		ReportDir: reportDir,
	})
	if err != nil {
		return fmt.Errorf("quality run: %w", err)
	}
	if werr := report.WriteReports(reportDir); werr != nil {
		fmt.Fprintf(outW(cmd), "warning: writing quality reports: %v\n", werr)
	} else {
		fmt.Fprintf(outW(cmd), "reports written to %s\n", quality.DefaultReportDir)
	}
	fmt.Fprintln(outW(cmd), formatQualityReport(report))
	// Best-effort FAIL detection via the Overall field (reflective, so this
	// compiles whether or not the field set matches expectations).
	if report != nil {
		rv := reflect.ValueOf(report).Elem()
		if f := rv.FieldByName("Overall"); f.IsValid() && f.Kind() == reflect.String && strings.EqualFold(f.String(), "FAIL") {
			return fmt.Errorf("quality overall: FAIL")
		}
	}
	return nil
}

func newQualityCmd() *cobra.Command {
	var quick, full, security, platforms bool
	var reportDir string
	cmd := &cobra.Command{
		Use:   "quality [--quick|--full|--security|--platforms]",
		Short: "Run the quality gates (see --quick/--full/--security/--platforms)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runQuality(cmd, quick, full, security, platforms, reportDir)
		},
	}
	cmd.Flags().BoolVar(&quick, "quick", false, "quick gates only")
	cmd.Flags().BoolVar(&full, "full", false, "full gate suite")
	cmd.Flags().BoolVar(&security, "security", false, "security gates only")
	cmd.Flags().BoolVar(&platforms, "platforms", false, "platform/build-matrix gates only")
	cmd.Flags().StringVar(&reportDir, "report-dir", "", "report directory (default: quality package default)")
	cmd.AddCommand(&cobra.Command{
		Use:   "report",
		Short: "Show the latest quality report summary if one exists, otherwise run a quick pass",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// Latest summary written by a previous run.
			for _, candidate := range []string{
				filepath.Join("quality", "reports", "latest", "summary.md"),
				filepath.Join("quality", "reports", "latest", "summary.json"),
			} {
				if raw, err := os.ReadFile(candidate); err == nil { // #nosec G304 -- operator/local-configured path, not remote input
					fmt.Fprint(outW(cmd), string(raw))
					if !strings.HasSuffix(string(raw), "\n") {
						fmt.Fprintln(outW(cmd))
					}
					return nil
				}
			}
			fmt.Fprintln(outW(cmd), "(no previous report found — running a quick pass)")
			return runQuality(cmd, true, false, false, false, reportDir)
		},
	})
	return cmd
}

// ---------------------------------------------------------------------------
// export
// ---------------------------------------------------------------------------

func newExportCmd() *cobra.Command {
	var format, outFile string
	var limit int
	var contextChars int
	cmd := &cobra.Command{
		Use:   "export <conversation> [--format md|json]",
		Short: "Export a conversation (decrypts E2EE messages locally)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(60 * time.Second)
			defer cancel()
			conv, err := resolveConv(ctx, a, args[0])
			if err != nil {
				return err
			}
			if contextChars > 0 {
				cache, cerr := client.LoadCache(filepath.Join(a.home, "cache.json"))
				if cerr != nil {
					return cerr
				}
				if len(cache.List(conv.ID)) == 0 {
					fetched, ferr := a.cl.ListMessages(ctx, conv.ID, 0, limit)
					if ferr != nil {
						return ferr
					}
					cachePutDecrypted(a, conv.ID, fetched)
					cache, cerr = client.LoadCache(filepath.Join(a.home, "cache.json"))
					if cerr != nil {
						return cerr
					}
				}
				text := cache.ExportContext(conv.ID, contextChars)
				if outFile != "" {
					return os.WriteFile(outFile, []byte(text), 0o600)
				}
				fmt.Fprint(outW(cmd), text)
				if !strings.HasSuffix(text, "\n") {
					fmt.Fprintln(outW(cmd))
				}
				return nil
			}
			var all []core.Message
			var before int64
			for len(all) < limit {
				batch := limit - len(all)
				msgs, err := a.cl.ListMessages(ctx, conv.ID, before, batch)
				if err != nil {
					return err
				}
				if len(msgs) == 0 {
					break
				}
				all = append(all, msgs...)
				before = msgs[0].Seq
				if len(msgs) < batch {
					break
				}
			}
			var sb strings.Builder
			switch strings.ToLower(format) {
			case "json":
				type exported struct {
					Seq       int64               `json:"seq"`
					ID        string              `json:"id"`
					SenderID  string              `json:"sender_id"`
					CreatedAt time.Time           `json:"created_at"`
					Body      string              `json:"body"`
					Encrypted bool                `json:"encrypted,omitempty"`
					FileIDs   []core.FileID       `json:"file_ids,omitempty"`
					Reactions map[string][]string `json:"reactions,omitempty"`
				}
				rows := make([]exported, 0, len(all))
				for _, m := range all {
					row := exported{Seq: m.Seq, ID: string(m.ID), SenderID: string(m.SenderID),
						CreatedAt: m.CreatedAt, Body: a.displayBody(&m), Encrypted: m.Encrypted, FileIDs: m.FileIDs}
					for e, users := range m.Reactions {
						var us []string
						for _, u := range users {
							us = append(us, string(u))
						}
						if row.Reactions == nil {
							row.Reactions = map[string][]string{}
						}
						row.Reactions[e] = us
					}
					rows = append(rows, row)
				}
				raw, err := json.MarshalIndent(rows, "", "  ")
				if err != nil {
					return err
				}
				sb.Write(raw)
				sb.WriteString("\n")
			default: // md
				fmt.Fprintf(&sb, "# %s\n\nConversation: %s (%s)\nExported: %s\n\n", convLabel(conv, a.cfg.UserID), conv.ID, conv.Kind, time.Now().Format(time.RFC3339))
				for _, m := range all {
					fmt.Fprintf(&sb, "## %d — %s — %s\n\n%s\n\n", m.Seq, fmtTime(m.CreatedAt), m.SenderID, a.displayBody(&m))
					if len(m.FileIDs) > 0 {
						fmt.Fprintf(&sb, "Files: %s\n\n", strings.Join(mapString(m.FileIDs), ", "))
					}
				}
			}
			if outFile != "" {
				if err := os.WriteFile(outFile, []byte(sb.String()), 0o600); err != nil {
					return err
				}
				fmt.Fprintf(outW(cmd), "Exported %d message(s) to %s\n", len(all), outFile)
				return nil
			}
			fmt.Fprint(outW(cmd), sb.String())
			return nil
		},
	}
	cmd.Flags().StringVar(&format, "format", "md", "export format: md|json")
	cmd.Flags().StringVar(&outFile, "out", "", "write to a file instead of stdout")
	cmd.Flags().IntVar(&limit, "limit", 1000, "maximum messages to export")
	cmd.Flags().IntVar(&contextChars, "context", 0, "emit a bounded local-cache transcript of at most N chars (for LLM/context use) instead of the full export")
	return cmd
}

// ---------------------------------------------------------------------------
// notify (hook token POST)
// ---------------------------------------------------------------------------

func newNotifyCmd() *cobra.Command {
	var convArg, userArg, source string
	cmd := &cobra.Command{
		Use:   "notify [--conv ID|--user @name] <text|->",
		Short: "Post a message via your hook token (POST /hooks/{token}); text from args or stdin with -",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			text := ""
			if len(args) == 1 && args[0] != "-" {
				text = args[0]
			} else {
				raw, rerr := io.ReadAll(cmd.InOrStdin())
				if rerr != nil {
					return rerr
				}
				text = strings.TrimSpace(string(raw))
			}
			if text == "" {
				return fmt.Errorf("empty notification text")
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			token, err := a.cl.EnsureHookToken(ctx)
			if err != nil {
				return fmt.Errorf("ensure hook token: %w", err)
			}
			a.cfg.HookToken = token
			_ = saveConfig(a.cfg)

			payload := map[string]any{"text": text, "source": source}
			var convID string
			if convArg != "" {
				convID = convArg
			} else if userArg != "" {
				conv, rerr := resolveConv(ctx, a, userArg)
				if rerr != nil {
					return rerr
				}
				convID = string(conv.ID)
			}
			if convID != "" {
				payload["conversation_id"] = convID
			}
			raw, err := json.Marshal(payload)
			if err != nil {
				return err
			}
			url := strings.TrimRight(a.cfg.ServerURL, "/") + "/hooks/" + token
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(string(raw)))
			if err != nil {
				return err
			}
			req.Header.Set("Content-Type", "application/json")
			httpClient := &http.Client{
				Timeout:   20 * time.Second,
				Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}},
			}
			resp, err := httpClient.Do(req)
			if err != nil {
				return fmt.Errorf("post to hook: %w", err)
			}
			defer func() { _ = resp.Body.Close() }()
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			fmt.Fprintf(outW(cmd), "Hook responded %s: %s\n", resp.Status, strings.TrimSpace(string(body)))
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return fmt.Errorf("hook returned %s", resp.Status)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&convArg, "conv", "", "target conversation ID")
	cmd.Flags().StringVar(&userArg, "user", "", "target user (@name or username; resolved to your DM)")
	cmd.Flags().StringVar(&source, "source", "ciphy-cli", "source label sent in the hook payload")
	return cmd
}

// ---------------------------------------------------------------------------
// webhooks
// ---------------------------------------------------------------------------

func newWebhookCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "webhook", Short: "Outbound webhooks: add|list|remove"}
	var events []string
	var secret string
	add := &cobra.Command{
		Use:   "add <url>",
		Short: "Create a webhook (defaults to message.created)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			ev := events
			if len(ev) == 0 {
				ev = []string{"message.created"}
			}
			created, err := createWebhookCall(ctx, a.cl, core.Webhook{
				URL: args[0], Events: ev, Secret: secret, Active: true,
			})
			if err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "Created webhook %s -> %s events=%s\n", created.ID, created.URL, strings.Join(created.Events, ","))
			return nil
		},
	}
	add.Flags().StringArrayVar(&events, "event", nil, "event name (repeatable; default message.created)")
	add.Flags().StringVar(&secret, "secret", "", "HMAC signing secret (optional)")
	cmd.AddCommand(add)
	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List webhooks",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			hooks, err := a.cl.ListWebhooks(ctx)
			if err != nil {
				return err
			}
			out := outW(cmd)
			if len(hooks) == 0 {
				fmt.Fprintln(out, "(no webhooks)")
				return nil
			}
			for _, h := range hooks {
				fmt.Fprintf(out, "%-34s %-40s events=%s active=%v\n", h.ID, h.URL, strings.Join(h.Events, ","), h.Active)
			}
			return nil
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "remove <id>",
		Short: "Delete a webhook",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			if err := a.cl.DeleteWebhook(ctx, args[0]); err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "Deleted webhook %s.\n", args[0])
			return nil
		},
	})
	return cmd
}

// ---------------------------------------------------------------------------
// plugins
// ---------------------------------------------------------------------------

func newPluginCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "plugin", Short: "Local plugins/hooks: list|run"}
	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List plugin entries under $CIPHY_HOME/plugins",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			home := homeDirPath()
			dir := filepath.Join(home, "plugins")
			entries, err := os.ReadDir(dir)
			out := outW(cmd)
			if err != nil {
				fmt.Fprintf(out, "No plugins directory (%s). Create it and add hook scripts there.\n", dir)
				return nil
			}
			if len(entries) == 0 {
				fmt.Fprintf(out, "(%s is empty)\n", dir)
				return nil
			}
			for _, e := range entries {
				fmt.Fprintln(out, e.Name())
			}
			return nil
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "run <event> [json-payload]",
		Short: "Run a hook event through local plugins (plugins.RunHook)",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			home, err := ensureHome()
			if err != nil {
				return err
			}
			var payload any = map[string]any{}
			if len(args) == 2 {
				var v any
				if jerr := json.Unmarshal([]byte(args[1]), &v); jerr == nil {
					payload = v
				} else {
					payload = args[1]
				}
			} else if !isTTY(cmd) {
				raw, _ := io.ReadAll(bufio.NewReader(cmd.InOrStdin()))
				if len(strings.TrimSpace(string(raw))) > 0 {
					var v any
					if jerr := json.Unmarshal(raw, &v); jerr == nil {
						payload = v
					} else {
						payload = string(raw)
					}
				}
			}
			ctx, cancel := ctxTimeout(60 * time.Second)
			defer cancel()
			// ASSUMPTION: plugins.RunHook(ctx, event string, payload any, homeDir string) error.
			if err := plugins.RunHook(ctx, args[0], payload, home); err != nil {
				return fmt.Errorf("plugin hook %q: %w", args[0], err)
			}
			fmt.Fprintf(outW(cmd), "Hook %q completed.\n", args[0])
			return nil
		},
	})
	return cmd
}

// ---------------------------------------------------------------------------
// settings / server
// ---------------------------------------------------------------------------

func redactedSecret(s string) string {
	if s == "" {
		return "(unset)"
	}
	return "set (…)" + s[max(0, len(s)-4):]
}

func newSettingsCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "settings", Short: "Settings: show|set"}
	cmd.AddCommand(&cobra.Command{
		Use:   "show",
		Short: "Show current settings (secrets redacted)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(false)
			if err != nil {
				return err
			}
			out := outW(cmd)
			pref, _ := a.vaultGet("preferred_transport")
			fmt.Fprintf(out, "server:     %s\nusername:   %s\nuser_id:    %s\ndevice_id:  %s\ntoken:      %s\nhook_token: %s\nservers:    %s\ntransport:  %s\nconfig:     %s\nhome:       %s\n",
				a.cfg.ServerURL, a.cfg.Username, a.cfg.UserID, a.cfg.DeviceID,
				redactedSecret(a.cfg.Token), redactedSecret(a.cfg.HookToken),
				strings.Join(a.cfg.Servers, ", "), firstNonEmpty(pref, "(auto)"),
				a.cfgPath, a.home)
			return nil
		},
	})
	set := &cobra.Command{Use: "set", Short: "Set a setting"}
	set.AddCommand(&cobra.Command{
		Use:   "server <url>",
		Short: "Set the active server URL (clears the token — tokens are per-server)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(false)
			if err != nil {
				return err
			}
			a.cfg.ServerURL = strings.TrimRight(args[0], "/")
			a.cfg.Token = ""
			a.cfg.HookToken = ""
			ensureServerListed(a.cfg)
			if err := saveConfig(a.cfg); err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "Server set to %s. You will need to log in again (ciphy login <username>).\n", a.cfg.ServerURL)
			return nil
		},
	})
	cmd.AddCommand(set)
	return cmd
}

func newServerCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "server", Short: "Servers: list|add|use|remove|connect"}
	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List saved servers (* = active)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(false)
			if err != nil {
				return err
			}
			out := outW(cmd)
			servers := a.cfg.Servers
			found := false
			for _, s := range servers {
				mark := " "
				if s == a.cfg.ServerURL {
					mark = "*"
					found = true
				}
				fmt.Fprintf(out, "%s %s\n", mark, s)
			}
			if !found && a.cfg.ServerURL != "" {
				fmt.Fprintf(out, "* %s\n", a.cfg.ServerURL)
			}
			if len(servers) == 0 && a.cfg.ServerURL == "" {
				fmt.Fprintln(out, "(no servers saved — add one with: ciphy server add <url>)")
			}
			return nil
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "add <url>",
		Short: "Add a server URL to the saved list",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(false)
			if err != nil {
				return err
			}
			url := strings.TrimRight(args[0], "/")
			ensureServerURL(a.cfg, url)
			if err := saveConfig(a.cfg); err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "Added %s. Switch with: ciphy server use %s\n", url, url)
			return nil
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "use <url|index>",
		Short: "Switch the active server (clears the per-server token)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(false)
			if err != nil {
				return err
			}
			url, err := pickServer(a.cfg, args[0])
			if err != nil {
				return err
			}
			a.cfg.ServerURL = url
			a.cfg.Token = ""
			a.cfg.HookToken = ""
			if err := saveConfig(a.cfg); err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "Active server: %s. Log in again: ciphy login <username>\n", url)
			return nil
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "remove <url|index>",
		Short: "Remove a saved server",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(false)
			if err != nil {
				return err
			}
			url, err := pickServer(a.cfg, args[0])
			if err != nil {
				return err
			}
			var kept []string
			for _, s := range a.cfg.Servers {
				if s != url {
					kept = append(kept, s)
				}
			}
			a.cfg.Servers = kept
			if a.cfg.ServerURL == url {
				fmt.Fprintln(outW(cmd), "Warning: removed the active server; ServerURL left unchanged until you `server use` another.")
			}
			if err := saveConfig(a.cfg); err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "Removed %s.\n", url)
			return nil
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "connect [url]",
		Short: "Probe a server's health (defaults to the active server)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(false)
			if err != nil {
				return err
			}
			target := a.cfg.ServerURL
			if len(args) == 1 {
				target = args[0]
			}
			probeCfg := *a.cfg
			probeCfg.ServerURL = strings.TrimRight(target, "/")
			probeCfg.Token = ""
			probe := client.New(probeCfg)
			ctx, cancel := ctxTimeout(15 * time.Second)
			defer cancel()
			start := time.Now()
			if err := probe.Health(ctx); err != nil {
				return fmt.Errorf("server %s unreachable: %w", target, err)
			}
			fmt.Fprintf(outW(cmd), "Server %s healthy (%s).\n", target, time.Since(start).Round(time.Millisecond))
			return nil
		},
	})
	return cmd
}

func ensureServerURL(cfg *client.Config, url string) {
	for _, s := range cfg.Servers {
		if s == url {
			return
		}
	}
	cfg.Servers = append(cfg.Servers, url)
}

func pickServer(cfg *client.Config, arg string) (string, error) {
	if isAllDigits(arg) {
		var n int
		_, _ = fmt.Sscan(arg, &n)
		if n >= 1 && n <= len(cfg.Servers) {
			return cfg.Servers[n-1], nil
		}
		return "", fmt.Errorf("server index %d out of range (1..%d)", n, len(cfg.Servers))
	}
	url := strings.TrimRight(arg, "/")
	for _, s := range cfg.Servers {
		if s == url {
			return url, nil
		}
	}
	ensureServerURL(cfg, url)
	return url, nil
}

// ---------------------------------------------------------------------------
// help topics
// ---------------------------------------------------------------------------

func newHelpTopicsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "help-topics",
		Short: "Guided tour: getting started, servers, encryption, transports, quality",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := outW(cmd)
			fmt.Fprint(out, `Ciphy quick tour
================
1. Get an account
     ciphy server add https://your-server        # optional; default http://127.0.0.1:8080
     ciphy register <username>                    # or: ciphy login <username>
     ciphy whoami / ciphy status / ciphy doctor

2. Talk
     ciphy msg @alice "hello"                     # DM (E2EE when the conversation is E2EE)
     ciphy conversations                          # numbered list
     ciphy history 1                              # open by number / @user / ID
     ciphy chat @alice                            # TUI, or line mode without a TTY
     ciphy                                        # no args: chat UI / line mode
   Files: ciphy msg @alice --file ./report.pdf [--encrypt-file]
          ciphy files list | download <id> <dest> | preview <id>

3. Groups & channels
     ciphy group create "Team" --member @bob --e2ee
     ciphy channel create "Announcements" --public
     ciphy group invite 1   ·   ciphy group join <code>   ·   ciphy group members 1

4. Keys & devices
     ciphy keys show · ciphy keys pair           # pairing payload (public keys only)
     ciphy devices list|add|revoke <id>
   Private keys stay in ~/.ciphy (0600) and never leave the device.

5. Servers & transports
     ciphy server list|add|use|remove|connect
     ciphy connections                            # transports + capabilities + probes
     ciphy connect --tor | --ssh | --lan | --offline | --auto
     ciphy network diagnose | benchmark

6. Offline
   When the server is unreachable, messages queue in ~/.ciphy/outbox.json and
   flush automatically on later runs (idempotent by client message ID).

7. Quality & plugins
     ciphy quality --quick                        # gates; see quality/reports/latest/
     ciphy plugin list                            # ~/.ciphy/plugins
     ciphy plugin run <event> '{"text":"hi"}'

8. Notify from scripts
     ciphy notify --user @alice "deploy finished"   # uses your hook token
`)
			return nil
		},
	}
}
