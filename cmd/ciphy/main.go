// Command ciphy is the Ciphy terminal client.
//
// With no arguments it opens the interactive UI (TUI wiring below); with
// arguments it runs the Cobra command tree implemented in internal/cli.
package main

import (
	"fmt"
	"os"

	"github.com/Bvesroy/ciphy/internal/cli"
	"github.com/Bvesroy/ciphy/internal/tui"
)

func init() {
	// tui.Run signature (locked):
	//   func Run(ctx context.Context, c *client.Client, cfg *client.Config,
	//            v *cryptoeng.Vault, openConv string) error
	cli.TUIRunnerFunc = tui.Run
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
