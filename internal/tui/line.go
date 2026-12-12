// Line mode: full conversation REPL over stdin/stdout. Works in pipes and
// dumb terminals; this is the accessibility-equivalent of the TUI.
package tui

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/Bvesroy/ciphy/internal/client"
	"github.com/Bvesroy/ciphy/internal/core"
	"github.com/Bvesroy/ciphy/internal/cryptoeng"
)

func runLine(ctx context.Context, c *client.Client, cfg *client.Config, v *cryptoeng.Vault, openConv string) error {
	in := bufio.NewReader(os.Stdin)
	out := os.Stdout
	convs, err := c.ListConversations(ctx)
	if err != nil {
		return fmt.Errorf("list conversations: %w (run `ciphy login` / `ciphy server connect` first)", err)
	}
	sort.Slice(convs, func(i, j int) bool { return convs[i].Name < convs[j].Name })
	byIndex := map[int]core.Conversation{}
	fmt.Fprintf(out, "Ciphy — %d conversations. Type /help for commands.\n", len(convs))
	for i, cv := range convs {
		byIndex[i+1] = cv
		e2ee := ""
		if cv.E2EE {
			e2ee = " [e2ee]"
		}
		fmt.Fprintf(out, "  %2d. %s (%s)%s\n", i+1, convLabel(cv, cfg), cv.Kind, e2ee)
	}
	current := (*core.Conversation)(nil)
	for i := range convs {
		if convs[i].ID == core.ConversationID(openConv) {
			current = &convs[i]
		}
	}
	if current != nil {
		printLineHistory(ctx, c, cfg, v, current)
	}
	for {
		prompt := "ciphy> "
		if current != nil {
			prompt = convLabel(*current, cfg) + "> "
		}
		fmt.Fprint(out, prompt)
		line, err := in.ReadString('\n')
		line = strings.TrimSpace(line)
		if line != "" {
			quit, rerr := handleLineCommand(ctx, c, cfg, v, line, &current, byIndex)
			if rerr != nil {
				fmt.Fprintf(out, "error: %v\n", rerr)
			}
			if quit {
				return nil
			}
			if current != nil && current.CodeProtected && !hasRoomKeyLine(v, current.ID) {
				fmt.Fprintf(out, "Room code for %s: ", convLabel(*current, cfg))
				codeLine, _ := in.ReadString('\n')
				code := strings.TrimSpace(codeLine)
				if code != "" {
					if key, derr := cryptoeng.DeriveRoomKey(code, current.CodeSalt); derr == nil {
						_ = v.Set("roomkey:"+string(current.ID), base64.StdEncoding.EncodeToString(key))
						printLineHistory(ctx, c, cfg, v, current)
					} else {
						fmt.Fprintf(out, "error: %v\n", derr)
					}
				}
			}
		}
		if err != nil {
			return nil // EOF: clean exit (piped stdin)
		}
	}
}

func convLabel(cv core.Conversation, cfg *client.Config) string {
	if cv.Name != "" {
		return cv.Name
	}
	if cfg != nil {
		for _, m := range cv.Members {
			if m.UserID != cfg.UserID {
				return string(m.UserID)
			}
		}
	}
	return string(cv.ID)
}

func printLineHistory(ctx context.Context, c *client.Client, cfg *client.Config, v *cryptoeng.Vault, conv *core.Conversation) {
	msgs, err := c.ListMessages(ctx, conv.ID, 0, 50)
	if err != nil {
		fmt.Fprintf(os.Stdout, "error loading history: %v\n", err)
		return
	}
	// Server returns newest first; display oldest first.
	for i, j := 0, len(msgs)-1; i < j; i, j = i+1, j-1 {
		msgs[i], msgs[j] = msgs[j], msgs[i]
	}
	for _, m := range msgs {
		body := displayBody(v, cfg, m.ConversationID, m.Body, m.Encrypted, m.WrappedKeys)
		if m.DeletedAt != nil {
			body = "[deleted]"
		}
		fmt.Fprintf(os.Stdout, "[%d] %s: %s\n", m.Seq, m.SenderID, body)
	}
	if len(msgs) > 0 {
		_ = c.MarkRead(ctx, conv.ID, msgs[len(msgs)-1].Seq)
	}
}

func handleLineCommand(ctx context.Context, c *client.Client, cfg *client.Config, v *cryptoeng.Vault, line string, current **core.Conversation, byIndex map[int]core.Conversation) (bool, error) {
	out := os.Stdout
	if !strings.HasPrefix(line, "/") {
		if *current == nil {
			return false, fmt.Errorf("no conversation open — use /open <n>")
		}
		sent, err := sendTextMaybeEncrypted(ctx, c, cfg, v, **current, line)
		if err != nil {
			return false, err
		}
		fmt.Fprintf(out, "sent (seq %d)\n", sent.Seq)
		return false, nil
	}
	fields := strings.Fields(line)
	switch fields[0] {
	case "/quit", "/exit":
		return true, nil
	case "/help":
		fmt.Fprint(out, "Commands: /open <n|@user>  /list  /search <q>  /upload <path>  /read  /status  /help  /quit\nPlain text sends to the open conversation.\n")
	case "/list":
		convs, err := c.ListConversations(ctx)
		if err != nil {
			return false, err
		}
		for i, cv := range convs {
			byIndex[i+1] = cv
			fmt.Fprintf(out, "  %2d. %s (%s)\n", i+1, convLabel(cv, cfg), cv.Kind)
		}
	case "/open":
		if len(fields) < 2 {
			return false, fmt.Errorf("usage: /open <n|@user>")
		}
		arg := fields[1]
		if n, err := strconv.Atoi(arg); err == nil {
			cv, ok := byIndex[n]
			if !ok {
				return false, fmt.Errorf("no conversation %d (see /list)", n)
			}
			*current = &cv
		} else if strings.HasPrefix(arg, "@") {
			users, err := c.SearchUsers(ctx, strings.TrimPrefix(arg, "@"))
			if err != nil {
				return false, err
			}
			if len(users) == 0 {
				return false, fmt.Errorf("user %s not found", arg)
			}
			cv, err := c.FindOrCreateDM(ctx, users[0].ID)
			if err != nil {
				return false, err
			}
			*current = cv
		} else {
			return false, fmt.Errorf("usage: /open <n|@user>")
		}
		printLineHistory(ctx, c, cfg, v, *current)
	case "/search":
		if len(fields) < 2 {
			return false, fmt.Errorf("usage: /search <query>")
		}
		msgs, err := c.SearchMessages(ctx, strings.Join(fields[1:], " "))
		if err != nil {
			return false, err
		}
		for _, m := range msgs {
			fmt.Fprintf(out, "[%s] %s: %s\n", m.ConversationID, m.SenderID, displayBody(v, cfg, m.ConversationID, m.Body, m.Encrypted, m.WrappedKeys))
		}
	case "/upload":
		if *current == nil {
			return false, fmt.Errorf("open a conversation first")
		}
		if len(fields) < 2 {
			return false, fmt.Errorf("usage: /upload <path>")
		}
		meta, err := c.UploadFile(ctx, (*current).ID, fields[1], nil, nil)
		if err != nil {
			return false, err
		}
		sent, err := c.SendText(ctx, (*current).ID, "📎 "+meta.Name, client.SendOptions{FileIDs: []core.FileID{meta.ID}})
		if err != nil {
			return false, err
		}
		fmt.Fprintf(out, "uploaded %s as message seq %d\n", meta.ID, sent.Seq)
	case "/read":
		if *current == nil {
			return false, fmt.Errorf("open a conversation first")
		}
		msgs, err := c.ListMessages(ctx, (*current).ID, 0, 1)
		if err != nil {
			return false, err
		}
		if len(msgs) > 0 {
			_ = c.MarkRead(ctx, (*current).ID, msgs[0].Seq)
		}
		fmt.Fprintln(out, "marked read")
	case "/status":
		if err := c.Health(ctx); err != nil {
			fmt.Fprintf(out, "server unreachable: %v\n", err)
		} else {
			fmt.Fprintf(out, "server %s ok, user %s (%s)\n", c.BaseURL(), cfg.Username, cfg.UserID)
		}
	default:
		return false, fmt.Errorf("unknown command %s (try /help)", fields[0])
	}
	return false, nil
}

func sendTextMaybeEncrypted(ctx context.Context, c *client.Client, _ *client.Config, v *cryptoeng.Vault, conv core.Conversation, text string) (*core.Message, error) {
	if !conv.E2EE {
		return c.SendText(ctx, conv.ID, text, client.SendOptions{})
	}
	if v == nil {
		return nil, fmt.Errorf("e2ee vault unavailable")
	}
	keys, err := v.LoadKeys()
	if err != nil {
		return nil, fmt.Errorf("load device keys: %w", err)
	}
	recipients := map[string]string{}
	for _, m := range conv.Members {
		detail, derr := c.GetUser(ctx, m.UserID)
		if derr != nil {
			continue
		}
		for _, d := range detail.Devices {
			if d.RevokedAt == nil && d.X25519PublicKey != "" {
				recipients[string(d.ID)] = d.X25519PublicKey
			}
		}
	}
	ct, wrapped, err := cryptoeng.EncryptMessage(text, keys.X25519Private, recipients)
	if err != nil {
		return nil, err
	}
	return c.SendText(ctx, conv.ID, ct, client.SendOptions{Encrypted: true, WrappedKeys: wrapped})
}

func hasRoomKeyLine(v *cryptoeng.Vault, convID core.ConversationID) bool {
	if v == nil {
		return false
	}
	kb64, err := v.Get("roomkey:" + string(convID))
	if err != nil {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(kb64)
	return err == nil && len(raw) == 32
}
