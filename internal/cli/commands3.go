package cli

import (
	"archive/tar"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Bvesroy/ciphy/internal/client"
	"github.com/Bvesroy/ciphy/internal/core"
	"github.com/Bvesroy/ciphy/internal/cryptoeng"
)

func newPinsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "pins <conversation>",
		Short: "List pinned messages in a conversation (index, @user, or ID)",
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
			msgs, err := a.cl.ListPinnedMessages(ctx, conv.ID, 50)
			if err != nil {
				return err
			}
			if len(msgs) == 0 {
				fmt.Fprintln(outW(cmd), "(no pinned messages)")
				return nil
			}
			printMessages(cmd, a, msgs)
			return nil
		},
	}
}

func newScheduledCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "scheduled", Short: "Scheduled messages: list|cancel <message-id>"}
	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List your not-yet-due scheduled messages",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			msgs, err := a.cl.ListScheduled(ctx)
			if err != nil {
				return err
			}
			if len(msgs) == 0 {
				fmt.Fprintln(outW(cmd), "(no scheduled messages)")
				return nil
			}
			for _, m := range msgs {
				when := ""
				if m.ScheduledFor != nil {
					when = m.ScheduledFor.Format("2006-01-02T15:04:05Z07:00")
				}
				fmt.Fprintf(outW(cmd), "%s due %s conv=%s body=%q\n", m.ID, when, m.ConversationID, a.displayBody(&m))
			}
			return nil
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "cancel <message-id>",
		Short: "Cancel a scheduled message (delivers it immediately)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			m, err := a.cl.CancelScheduled(ctx, core.MessageID(args[0]))
			if err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "Schedule cancelled for %s (seq %d, now visible)\n", m.ID, m.Seq)
			return nil
		},
	})
	return cmd
}

// --- paste (terminal output / snippet sharing) ---------------------------

const maxPasteBytes = 10 << 20

func newPasteCmd() *cobra.Command {
	var to string
	var expireHours int
	cmd := &cobra.Command{
		Use:   "paste --to <@user|index|id> [file]",
		Short: "Share a file or stdin as an attachment message (terminal output, logs, snippets)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if to == "" {
				return fmt.Errorf("--to is required (e.g. --to @bob)")
			}
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(10 * time.Minute)
			defer cancel()
			conv, err := resolveConv(ctx, a, to)
			if err != nil {
				return err
			}
			var data []byte
			name := "paste.txt"
			if len(args) == 1 {
				data, err = readBoundedFile(args[0], maxPasteBytes)
				name = filepath.Base(args[0])
			} else {
				data, err = io.ReadAll(io.LimitReader(cmd.InOrStdin(), maxPasteBytes+1))
				if err == nil && len(data) > maxPasteBytes {
					err = fmt.Errorf("paste input exceeds %d bytes", maxPasteBytes)
				}
			}
			if err != nil {
				return err
			}
			if len(data) == 0 {
				return fmt.Errorf("nothing to paste (empty input)")
			}
			tmpDir, terr := ciphyTempDir()
			if terr != nil {
				return terr
			}
			tmp, err := os.CreateTemp(tmpDir, "ciphy-paste-*")
			if err != nil {
				return err
			}
			tmpPath := tmp.Name()
			defer func() { _ = os.Remove(tmpPath) }()
			if _, err := tmp.Write(data); err != nil {
				_ = tmp.Close()
				return err
			}
			if err := tmp.Close(); err != nil {
				return err
			}
			// Upload under the original basename via a same-named temp dir file.
			typedPath := filepath.Join(filepath.Dir(tmpPath), name)
			if err := os.Rename(tmpPath, typedPath); err != nil {
				return err
			}
			defer func() { _ = os.Remove(typedPath) }()
			meta, err := a.cl.UploadFileWithExpiry(ctx, conv.ID, typedPath, nil, nil, expireHours)
			if err != nil {
				return fmt.Errorf("upload paste: %w", err)
			}
			sent, err := a.cl.SendText(ctx, conv.ID, "📋 paste: "+meta.Name, client.SendOptions{FileIDs: []core.FileID{meta.ID}})
			if err != nil {
				return fmt.Errorf("send paste message: %w", err)
			}
			fmt.Fprintf(outW(cmd), "Pasted %d bytes as file %s (message %s, seq %d)\n", len(data), meta.ID, sent.ID, sent.Seq)
			return nil
		},
	}
	cmd.Flags().StringVar(&to, "to", "", "target conversation (@user, index, or ID)")
	cmd.Flags().IntVar(&expireHours, "expire-hours", 0, "paste expires after N hours (0 = no expiry)")
	return cmd
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-specified local path (backup/paste/voice file)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > int(maxBytes) {
		return nil, fmt.Errorf("file %s exceeds %d bytes", path, maxBytes)
	}
	return data, nil
}

// --- local cache population (E2EE local search) ---------------------------

func cachePutDecrypted(a *app, convID core.ConversationID, msgs []core.Message) {
	if a == nil || a.home == "" || len(msgs) == 0 {
		return
	}
	copies := make([]core.Message, 0, len(msgs))
	for i := range msgs {
		if msgs[i].DeletedAt != nil {
			continue
		}
		cp := msgs[i]
		cp.Body = a.displayBody(&cp)
		cp.Encrypted = false
		cp.WrappedKeys = nil
		copies = append(copies, cp)
	}
	if len(copies) == 0 {
		return
	}
	cache, err := client.LoadCache(filepath.Join(a.home, "cache.json"))
	if err != nil {
		return
	}
	_ = cache.Put(convID, copies) // best-effort local cache
}

func newSearchLocalCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "search-local <query>",
		Short: "Search your local message cache (works for E2EE; populated by history/chat)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			cache, err := client.LoadCache(filepath.Join(a.home, "cache.json"))
			if err != nil {
				return err
			}
			hits := cache.SearchAll(args[0])
			if len(hits) == 0 {
				fmt.Fprintln(outW(cmd), "(no local matches — run `ciphy history <conv>` first to populate the cache)")
				return nil
			}
			printMessages(cmd, a, hits)
			return nil
		},
	}
}

// --- backup / restore -------------------------------------------------------

var backupFileNames = map[string]bool{
	"config.json": true, "outbox.json": true, "cache.json": true,
}

func isBackupFile(name string) bool {
	return backupFileNames[name] || strings.HasSuffix(name, ".secret") || name == "keys.json"
}

func backupHome(home, dest string) error {
	entries, err := os.ReadDir(home)
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- operator-specified local path (backup/paste/voice file)
	if err != nil {
		return err
	}
	defer func() { _ = out.Close() }()
	gz := gzip.NewWriter(out)
	tw := tar.NewWriter(gz)
	count := 0
	for _, e := range entries {
		if e.IsDir() || !isBackupFile(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return err
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		hdr.Name = e.Name()
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		f, err := os.Open(filepath.Join(home, e.Name())) // #nosec G304 -- e.Name() is a ReadDir base name under the user's Ciphy home
		if err != nil {
			return err
		}
		_, cerr := io.Copy(tw, f)
		_ = f.Close()
		if cerr != nil {
			return cerr
		}
		count++
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	if count == 0 {
		return fmt.Errorf("no backup files found in %s (config.json / vault secrets expected)", home)
	}
	return nil
}

func restoreHome(archivePath, home string, force bool) error {
	f, err := os.Open(archivePath) // #nosec G304 -- operator-specified local path (backup/paste/voice file)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("open backup archive: %w", err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	var totalRestored int64
	if err := os.MkdirAll(home, 0o750); err != nil {
		return err
	}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		base := filepath.Base(hdr.Name)
		if base != hdr.Name || base == "." || base == ".." {
			return fmt.Errorf("unsafe entry %q in backup archive", hdr.Name)
		}
		if !isBackupFile(base) {
			continue
		}
		dest := filepath.Join(home, base)
		if _, err := os.Stat(dest); err == nil && !force {
			return fmt.Errorf("%s already exists (use --force to overwrite)", dest)
		}
		if hdr.Size < 0 || hdr.Size > 512<<20 {
			return fmt.Errorf("backup entry %q declares implausible size %d", hdr.Name, hdr.Size)
		}
		totalRestored += hdr.Size
		if totalRestored > 1024<<20 {
			return fmt.Errorf("backup archive exceeds 1 GiB total restored size; refusing (possible decompression bomb)")
		}
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- operator-specified local path (backup/paste/voice file)
		if err != nil {
			return err
		}
		_, cerr := io.CopyN(out, tr, hdr.Size) // #nosec G110 -- per-entry size capped above and total restored bytes capped at 1 GiB
		_ = out.Close()
		if cerr != nil {
			return cerr
		}
	}
	return nil
}

func newBackupCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "backup", Short: "Backup/restore your local Ciphy home (config + keys + outbox)"}
	cmd.AddCommand(&cobra.Command{
		Use:   "create <dest.tar.gz>",
		Short: "Write a backup archive of config, device keys (vault), outbox and cache",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(false)
			if err != nil {
				return err
			}
			if err := backupHome(a.home, args[0]); err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "Backup written to %s (contains device keys — store it encrypted)\n", args[0])
			return nil
		},
	})
	var force bool
	restoreCmd := &cobra.Command{
		Use:   "restore <archive.tar.gz>",
		Short: "Restore a backup archive into your Ciphy home",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(false)
			if err != nil {
				return err
			}
			if err := restoreHome(args[0], a.home, force); err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "Restored backup into %s\n", a.home)
			return nil
		},
	}
	restoreCmd.Flags().BoolVar(&force, "force", false, "overwrite existing files")
	cmd.AddCommand(restoreCmd)
	return cmd
}

// --- who / admin / webhook-test -------------------------------------------

func newWhoCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "who",
		Short: "Who is online (presence list)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			rows, err := a.cl.ListPresence(ctx)
			if err != nil {
				return err
			}
			out := outW(cmd)
			if len(rows) == 0 {
				fmt.Fprintln(out, "(no presence known)")
				return nil
			}
			for _, pr := range rows {
				name := string(pr.UserID)
				if u, uerr := a.cl.GetUser(ctx, pr.UserID); uerr == nil && u != nil {
					name = "@" + u.User.Username
				}
				fmt.Fprintf(out, "%-24s %-8s last_seen=%s\n", name, pr.Status, fmtTime(pr.LastSeen))
			}
			return nil
		},
	}
}

func newAdminCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "admin", Short: "Server administration (admin role required)"}
	cmd.AddCommand(&cobra.Command{
		Use:   "audit",
		Short: "List recent audit events",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			events, err := a.cl.AdminListAudit(ctx, 50)
			if err != nil {
				return err
			}
			for _, e := range events {
				fmt.Fprintf(outW(cmd), "%s %s actor=%s target=%s %s\n", fmtTime(e.CreatedAt), e.Action, e.ActorID, e.Target, e.Details)
			}
			return nil
		},
	})
	var reportStatus string
	reportsCmd := &cobra.Command{
		Use:   "reports",
		Short: "List moderation reports",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			reports, err := a.cl.AdminListReports(ctx, reportStatus)
			if err != nil {
				return err
			}
			for _, r := range reports {
				fmt.Fprintf(outW(cmd), "%s [%s] %s=%s by %s: %s\n", r.ID, r.Status, r.TargetType, r.TargetID, r.ReporterID, r.Reason)
			}
			return nil
		},
	}
	reportsCmd.Flags().StringVar(&reportStatus, "status", "", "filter by status (open|resolved|dismissed)")
	cmd.AddCommand(reportsCmd)
	cmd.AddCommand(&cobra.Command{
		Use:   "resolve <report-id> <resolved|dismissed|open>",
		Short: "Set a moderation report's status",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			if err := a.cl.AdminResolveReport(ctx, args[0], args[1]); err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "Report %s -> %s\n", args[0], args[1])
			return nil
		},
	})
	var enable bool
	disableCmd := &cobra.Command{
		Use:   "disable <user-id>",
		Short: "Disable (or with --enable, re-enable) a user account",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			uid, uerr := resolveUserID(ctx, a, args[0])
			target := core.UserID(args[0])
			if uerr == nil {
				target = uid
			}
			if err := a.cl.AdminSetUserDisabled(ctx, target, !enable); err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "User %s disabled=%v\n", target, !enable)
			return nil
		},
	}
	disableCmd.Flags().BoolVar(&enable, "enable", false, "re-enable instead of disable")
	cmd.AddCommand(disableCmd)
	return cmd
}

func newWebhookTestCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "webhook-test <webhook-id>",
		Short: "Ask the server to deliver a synthetic webhook.test event to your webhook",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			if err := a.cl.TestWebhook(ctx, args[0]); err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "webhook.test dispatched to %s (delivery is async)\n", args[0])
			return nil
		},
	}
}

// --- voice notes (external recorder) ---------------------------------------

// voiceRecorderArgs resolves how to record a voice note to destPath.
// CIPHY_VOICE_CMD wins (space-split argv, "{file}" replaced by destPath);
// otherwise ffmpeg is used with a platform-appropriate input. No recorder
// available is an explicit error — voice notes are never faked.
func voiceRecorderArgs(destPath string, seconds int) ([]string, error) {
	if tmpl := strings.TrimSpace(os.Getenv("CIPHY_VOICE_CMD")); tmpl != "" {
		fields := strings.Fields(tmpl)
		for i := range fields {
			fields[i] = strings.ReplaceAll(fields[i], "{file}", destPath)
			fields[i] = strings.ReplaceAll(fields[i], "{seconds}", fmt.Sprint(seconds))
		}
		return fields, nil
	}
	if _, err := exec.LookPath("ffmpeg"); err == nil {
		input := "default"
		if runtime.GOOS == "darwin" {
			input = ":0"
			return []string{"ffmpeg", "-y", "-f", "avfoundation", "-i", input, "-t", fmt.Sprint(seconds), destPath}, nil
		}
		return []string{"ffmpeg", "-y", "-f", "pulse", "-i", input, "-t", fmt.Sprint(seconds), destPath}, nil
	}
	return nil, fmt.Errorf("no voice recorder found: install ffmpeg or set CIPHY_VOICE_CMD (e.g. 'sox -d {file}' or Termux:API termux-microphone-record)")
}

func newVoiceCmd() *cobra.Command {
	var to string
	var seconds int
	cmd := &cobra.Command{
		Use:   "voice --to <@user|index|id> [--seconds N]",
		Short: "Record a voice note with an external recorder and attach it",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if to == "" {
				return fmt.Errorf("--to is required (e.g. --to @bob)")
			}
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(10 * time.Minute)
			defer cancel()
			conv, err := resolveConv(ctx, a, to)
			if err != nil {
				return err
			}
			tmpDir, terr := ciphyTempDir()
			if terr != nil {
				return terr
			}
			tmp, err := os.CreateTemp(tmpDir, "ciphy-voice-*.wav")
			if err != nil {
				return err
			}
			recPath := tmp.Name()
			_ = tmp.Close()
			defer func() { _ = os.Remove(recPath) }()
			argv, err := voiceRecorderArgs(recPath, seconds)
			if err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "Recording %ds to %s (Ctrl-C to stop early if the recorder supports it)...\n", seconds, convLabel(conv, a.cfg.UserID))
			rec := exec.CommandContext(ctx, argv[0], argv[1:]...) // #nosec G204 -- argv from voiceRecorderArgs: env-configured recorder or fixed ffmpeg invocation; no shell
			rec.Stdout = outW(cmd)
			rec.Stderr = outW(cmd)
			rec.Stdin = cmd.InOrStdin()
			if err := rec.Run(); err != nil {
				return fmt.Errorf("recorder %q failed: %w", argv[0], err)
			}
			st, err := os.Stat(recPath) // #nosec G304 -- operator-specified local path (backup/paste/voice file)
			if err != nil || st.Size() == 0 {
				return fmt.Errorf("recorder produced no audio at %s", recPath)
			}
			meta, err := a.cl.UploadFile(ctx, conv.ID, recPath, nil, nil)
			if err != nil {
				return fmt.Errorf("upload voice note: %w", err)
			}
			sent, err := a.cl.SendText(ctx, conv.ID, "🎤 voice note", client.SendOptions{FileIDs: []core.FileID{meta.ID}})
			if err != nil {
				return fmt.Errorf("send voice note: %w", err)
			}
			fmt.Fprintf(outW(cmd), "Voice note sent (message %s, seq %d, file %s)\n", sent.ID, sent.Seq, meta.ID)
			return nil
		},
	}
	cmd.Flags().StringVar(&to, "to", "", "target conversation (@user, index, or ID)")
	cmd.Flags().IntVar(&seconds, "seconds", 30, "maximum recording length in seconds")
	return cmd
}

func newReadAllCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "read-all",
		Short: "Mark every conversation read up to its latest message",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(60 * time.Second)
			defer cancel()
			convs, err := a.cl.ListConversations(ctx)
			if err != nil {
				return err
			}
			marked := 0
			for i := range convs {
				latest, lerr := a.cl.ListMessages(ctx, convs[i].ID, 0, 1)
				if lerr != nil || len(latest) == 0 {
					continue
				}
				var maxSeq int64
				for _, m := range latest {
					if m.Seq > maxSeq {
						maxSeq = m.Seq
					}
				}
				if maxSeq == 0 {
					continue
				}
				if rerr := a.cl.MarkRead(ctx, convs[i].ID, maxSeq); rerr == nil {
					marked++
				}
			}
			fmt.Fprintf(outW(cmd), "Marked %d conversation(s) read.\n", marked)
			return nil
		},
	}
}

// --- code rooms (password-code encrypted rooms) ---------------------------

func readRoomCode(cmd *cobra.Command, confirm bool) (string, error) {
	for attempt := 0; attempt < 3; attempt++ {
		code, err := readPasswordPrompt(cmd, "", "Room code: ")
		if err != nil {
			return "", err
		}
		if code == "" {
			continue
		}
		if !confirm {
			return code, nil
		}
		code2, err := readPasswordPrompt(cmd, "", "Confirm room code: ")
		if err != nil {
			return "", err
		}
		if code == code2 {
			return code, nil
		}
		fmt.Fprintln(outW(cmd), "Codes did not match — please try again.")
	}
	return "", fmt.Errorf("room codes did not match")
}

func newRoomCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "room", Short: "Password-code encrypted rooms: create|join"}
	var createCode string
	var members []string
	createCmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a code-password encrypted room (share the room ID + code to invite others)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			code := createCode
			if code == "" {
				c, cerr := readRoomCode(cmd, true)
				if cerr != nil {
					return cerr
				}
				code = c
			}
			if len(code) < 6 {
				return fmt.Errorf("room code must be at least 6 characters (12+ recommended passphrase)")
			}
			salt, err := cryptoeng.NewRoomSalt()
			if err != nil {
				return err
			}
			verifier, err := cryptoeng.RoomCodeVerifier(code, salt)
			if err != nil {
				return err
			}
			key, err := cryptoeng.DeriveRoomKey(code, salt)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			var memberIDs []core.UserID
			for _, m := range members {
				uid, uerr := resolveUserID(ctx, a, m)
				if uerr != nil {
					return uerr
				}
				memberIDs = append(memberIDs, uid)
			}
			conv, err := a.cl.CreateCodeRoom(ctx, args[0], salt, verifier, memberIDs)
			if err != nil {
				return err
			}
			_ = a.vaultSet("roomkey:"+string(conv.ID), base64.StdEncoding.EncodeToString(key))
			fmt.Fprintf(outW(cmd), "Code room %q created (id %s).\nShare the room ID and the code separately — anyone with the code can join and decrypt.\n", args[0], conv.ID)
			return nil
		},
	}
	createCmd.Flags().StringVar(&createCode, "code", "", "room code/passphrase (prompted when omitted)")
	createCmd.Flags().StringArrayVar(&members, "member", nil, "initial member @username (repeatable)")
	cmd.AddCommand(createCmd)

	var joinCode string
	joinCmd := &cobra.Command{
		Use:   "join <room-id>",
		Short: "Join a code room by entering its room code",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			convID := core.ConversationID(args[0])
			info, err := a.cl.GetCodeInfo(ctx, convID)
			if err != nil {
				return err
			}
			code := joinCode
			if code == "" {
				c, cerr := readRoomCode(cmd, false)
				if cerr != nil {
					return cerr
				}
				code = c
			}
			verifier, err := cryptoeng.RoomCodeVerifier(code, info.CodeSalt)
			if err != nil {
				return err
			}
			conv, err := a.cl.JoinCodeRoom(ctx, convID, verifier)
			if err != nil {
				return err
			}
			key, err := cryptoeng.DeriveRoomKey(code, info.CodeSalt)
			if err != nil {
				return err
			}
			_ = a.vaultSet("roomkey:"+string(conv.ID), base64.StdEncoding.EncodeToString(key))
			fmt.Fprintf(outW(cmd), "Joined room %s (%s). Messages are encrypted with your code — keep it safe.\n", conv.ID, info.Name)
			return nil
		},
	}
	joinCmd.Flags().StringVar(&joinCode, "code", "", "room code (prompted when omitted)")
	cmd.AddCommand(joinCmd)
	return cmd
}

func newGuestCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "guest",
		Short: "Create a temporary guest account (expires in 24h, no password)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(false)
			if err != nil {
				return err
			}
			keys, err := a.loadKeys(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			res, err := a.cl.Guest(ctx, defaultDeviceName(), keys.X25519PublicB64(), keys.Ed25519PublicB64())
			if err != nil {
				return err
			}
			if err := applyAuthResult(a, res); err != nil {
				return err
			}
			exp := ""
			if res.User.GuestExpiresAt != nil {
				exp = " (expires " + fmtTime(*res.User.GuestExpiresAt) + ")"
			}
			fmt.Fprintf(outW(cmd), "Guest account @%s created%s. Run 'ciphy' to chat.\n", res.User.Username, exp)
			return nil
		},
	}
}
