// Command ciphy is the Ciphy terminal client.
//
// With no arguments it opens the interactive UI (TUI wiring below); with
// arguments it runs the Cobra command tree implemented in internal/cli.
package main

import (
	"fmt"
	"os"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"

	"github.com/Bvesroy/ciphy/internal/cli"
	"github.com/Bvesroy/ciphy/internal/tui"
)

func init() {
	// tui.Run signature (locked):
	//   func Run(ctx context.Context, c *client.Client, cfg *client.Config,
	//            v *cryptoeng.Vault, openConv string) error
	cli.TUIRunnerFunc = tui.Run
	// Never let lipgloss/termenv probe the terminal by reading stdin
	// (OSC 11 / DSR queries): that reader races interactive prompts
	// (password entry) and can swallow typed bytes, truncating the
	// password the server receives. Env-only profile detection instead.
	lipgloss.SetColorProfile(termenv.EnvColorProfile())
}

func main() {
	var err error
	if len(os.Args) == 1 {
		err = cli.ExecuteInteractive()
	} else {
		err = cli.Execute()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ciphy:", err)
		os.Exit(1)
	}
}
