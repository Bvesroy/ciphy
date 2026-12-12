// Command ciphy is the Ciphy terminal client.
//
// With no arguments it opens the interactive UI (TUI wiring below); with
// arguments it runs the Cobra command tree implemented in internal/cli.
package main

import (
	"fmt"
	"os"
	"strings"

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

// normalizeArgs repairs argv when the binary was launched through the
// Android linker by hand (Termux's libtermux-exec does this for PIE
// binaries): the process then sees argv = [linker64, <binary>, args...],
// or a duplicated binary path as the first argument on bare invocations.
// Cobra/flag parsing would mistake the binary path for a subcommand
// ("unknown command "/path/to/ciphersy""). Detected shapes are rewritten
// to the normal [binary, args...] form; ordinary invocations are untouched.
func normalizeArgs(args []string, exe string) []string {
	if len(args) < 2 {
		return args
	}
	base := args[0]
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	if strings.Contains(base, "linker") {
		out := make([]string, 0, len(args)-1)
		out = append(out, args[1])
		out = append(out, args[2:]...)
		return out
	}
	// Duplicated-binary-path form (e.g. bare invocation via
	// libtermux-exec+timeout): args[1] is a path to this same binary.
	// In that mode os.Executable() may even report the linker, so compare
	// basenames: args[1] ending in "/"+basename(argv[0]) (or the exe
	// basename) means the binary path was injected as the first argument.
	arg1Base := args[1]
	if k := strings.LastIndex(arg1Base, "/"); k >= 0 {
		arg1Base = arg1Base[k+1:]
	}
	exeBase := exe
	if k := strings.LastIndex(exeBase, "/"); k >= 0 {
		exeBase = exeBase[k+1:]
	}
	if strings.Contains(args[1], "/") &&
		(arg1Base == base || (exeBase != "" && exeBase != "linker64" && exeBase != "linker" && arg1Base == exeBase)) {
		out := make([]string, 0, len(args)-1)
		out = append(out, args[0])
		out = append(out, args[2:]...)
		return out
	}
	return args
}

func applyNormalizeArgs() {
	exe, _ := os.Executable()
	os.Args = normalizeArgs(os.Args, exe)
}

func main() {
	applyNormalizeArgs()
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
