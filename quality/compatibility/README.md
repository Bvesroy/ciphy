# Cross-platform compatibility

The `cross_platform` gate (`--full` or `--platforms` only; SKIPPED
otherwise) runs `go build` for each entrypoint that exists
(`./cmd/ciphy`, `./cmd/ciphy-server`) across this matrix, with
`CGO_ENABLED=0` (pure-Go SQLite via modernc.org/sqlite is what makes these
builds possible at all):

| GOOS/GOARCH | Notes |
|---|---|
| `darwin/arm64` | Apple Silicon |
| `darwin/amd64` | Intel Macs |
| `linux/amd64` | mainstream servers/desktops |
| `linux/arm64` | ARM servers; **also the Termux/Android build target** |
| `windows/amd64` | Windows desktops/servers (`.exe` outputs) |
| `linux/arm` | 32-bit ARM Linux |

## Honesty boundary

- A PASS here proves **compilation only**. Runtime behaviour on any target
  is **NOT VERIFIED** — no binary is executed cross-platform by this gate,
  and target-specific runtime bugs (paths, signals, terminals) can survive
  a green build.
- Termux specifically: building for `linux/arm64` does not prove the binary
  runs under Termux/Android. On-device smoke tests remain a release task.
- While neither `cmd/` entrypoint exists yet, the gate is `NOT VERIFIED`
  (“no entrypoints present yet”), never a pass.

Evidence: the `cross_platform` gate in `summary.json` and
`platform-report.json` (target list, entrypoints, termux/runtime notes) in
`quality/reports/latest/`.
