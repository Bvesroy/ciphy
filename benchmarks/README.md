# Ciphy benchmarks

Cross-package Go benchmarks for Ciphy's hot paths, in
[`bench_test.go`](bench_test.go) (package `benchmarks`, one directory above
`internal/`, so one run covers messaging + crypto + store together).
Package-local benches also exist (e.g.
`internal/messaging/messaging_test.go`); this package is the
integration-level view.

## How to run

From the repo root (module root covers `benchmarks/`):

```sh
go test ./benchmarks/ -bench=. -benchmem
```

Useful variations:

```sh
# One benchmark only
go test ./benchmarks/ -run '^$' -bench BenchmarkMergeHistories -benchmem

# Repeat for stability; take the median of the runs
go test ./benchmarks/ -bench=. -benchmem -count=3

# HashPassword is intentionally expensive (Argon2id): pin the iteration
# count explicitly instead of waiting on the harness's auto-scaling
go test ./benchmarks/ -run '^$' -bench BenchmarkHashPassword -benchtime=10x -benchmem

# Smoke-run everything once (compile + one pass each), e.g. in CI checks
go test ./benchmarks/ -run '^$' -bench=. -benchtime=1x
```

Note `-run '^$'`: there are no tests in this package, only benchmarks.

## What each benchmark measures

| Benchmark | Work per `ns/op` | Expected shape |
|---|---|---|
| `BenchmarkExtractMentions` | One `messaging.ExtractMentions` over a body with duplicates, a code span, and an email-like token | Linear scan over the body; allocates the `[]rune` conversion + result slice |
| `BenchmarkMergeHistories` | One `messaging.MergeHistories` of two 1000-message histories overlapping by 500 (1500 unique out) | `O(n log n)`: hash-indexed union + display sort |
| `BenchmarkEncryptMessage1Recipient` | One `cryptoeng.EncryptMessage` for 1 recipient device | 1 payload seal + 1 × (X25519 ECDH + HKDF + AES-256-GCM wrap) |
| `BenchmarkEncryptMessage10Recipients` | One `cryptoeng.EncryptMessage` for 10 recipient devices | Payload seal + 10 × wrap work — should scale roughly linearly over the 1-recipient number |
| `BenchmarkHashPassword` | One `cryptoeng.HashPassword` (Argon2id, t=3, m=64 MiB, p=4, fresh 16-byte salt) | **Slow by design** — hundreds of ms/op. This is the security work factor, not a regression to tune away |
| `BenchmarkSeqAllocation` | **Batch of 1000** `store.CreateMessage` calls into one conversation on a fresh `store.NewMemory()` (Seq 1–1000 assigned, server IDs generated) | Divide by 1000 for per-message cost; the batch framing keeps the store from growing unboundedly as `b.N` scales |

All key generation, fixture construction, and sanity calls happen before
`b.ResetTimer()`, so timed sections measure only the named operation.

## Baseline on this machine

> **Placeholder — fill in post-integration.** Do not hand-edit estimates
> into this table; replace the `TBD` cells with one captured
> `-bench=. -benchmem` run on the reference machine and record the
> environment that produced it.

| Field | Value |
|---|---|
| Date | TBD |
| Machine / CPU | TBD |
| OS / arch | TBD |
| `go version` | TBD |

| Benchmark | ns/op | allocs/op | B/op |
|---|---|---|---|
| `BenchmarkExtractMentions` | TBD | TBD | TBD |
| `BenchmarkMergeHistories` | TBD | TBD | TBD |
| `BenchmarkEncryptMessage1Recipient` | TBD | TBD | TBD |
| `BenchmarkEncryptMessage10Recipients` | TBD | TBD | TBD |
| `BenchmarkHashPassword` | TBD | TBD | TBD |
| `BenchmarkSeqAllocation` (per 1000-message batch) | TBD | TBD | TBD |

## Hot-path notes

- **File streaming is bounded-memory by design.** File metadata is
  chunked (`core.FileMeta.ChunkSize` / `Chunks`,
  `internal/core/core.go`), so transfers must stream in `ChunkSize`
  pieces — never load a whole file into memory (`os.ReadFile` /
  `io.ReadAll` over an unbounded reader) on the transfer path. No
  benchmark here covers file I/O yet; if one is added, it should assert
  peak memory stays flat as file size grows.
- **Mention extraction** is a single linear scan (`messaging.go`); its
  main allocation is the `[]rune(body)` conversion. Watch it if message
  bodies grow large.
- **History merge** is hash-indexed `O(n log n)`; the sort and the
  fresh result slice dominate at 1k+ messages.
- **E2EE encrypt** cost is dominated by per-recipient ECDH + HKDF +
  wrap — linear in recipient count, by construction (ADR-0003
  per-device wrapped keys).
- **Password hashing** (`HashPassword`) intentionally burns ~64 MiB and
  hundreds of ms per call. A "faster" number here usually means someone
  lowered the Argon2id parameters — treat that as a security change,
  not an optimization.
- **Seq allocation** happens under the store mutex in `CreateMessage`
  (`seqCounter[conv]++`); it is the serialization point for concurrent
  sends into one conversation.

## API assumptions

These benchmarks compile against the current contracts (verified when
written; if a signature drifts during parallel work, integration updates
the call sites in `bench_test.go`):

- `messaging.ExtractMentions(body string) []string`
- `messaging.MergeHistories(a, b []core.Message) []core.Message`
- `cryptoeng.EncryptMessage(plaintext string, senderPriv []byte, recipients map[string]string) (string, map[string]string, error)` — recipients map deviceID → base64 X25519 public key
- `cryptoeng.HashPassword(pw string) (string, error)` — Argon2id PHC output
- `store.NewMemory()`, `(*MemoryStore).CreateMessage(ctx, *core.Message) error`
