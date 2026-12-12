// Cycle E contract tests: DownloadFile resume from an existing
// dest+".part" prefix (unencrypted files only).
//
// Spec (coordinator, implemented in parallel in
// internal/client/files_client.go):
//
//   - DownloadFile resumes when dest+".part" exists with size > 0,
//     size < file size, and size aligned to meta.ChunkSize: it keeps
//     the prefix, fetches the remaining chunks via
//     GET /files/{id}/chunks/{n}, verifies the full SHA-256, and
//     renames .part to dest.
//   - Misaligned (or oversized) .part -> fresh restart.
//   - Encrypted downloads keep restart behaviour.
//   - A tampered-but-aligned prefix must fail the full SHA-256 check:
//     DownloadFile errors and dest is not produced.
//
// Behaviour before this feature: DownloadFile always truncated
// dest+".part" and downloaded the whole file fresh (O_CREATE|O_TRUNC,
// then GET /files/{id}/download). Honest red/green expectation
// pre-implementation:
//
//   - TestDownloadResumeAligned and TestDownloadRestartOnMisalignedPart
//     PASS already then, by restart-equivalent correctness (final bytes
//     and ".part gone" hold either way). Their assertions cannot
//     distinguish resume from restart — only the tamper test can.
//   - TestDownloadResumeTamperedPrefixFails is RED pre-implementation:
//     the fresh restart discards the tampered prefix and succeeds, so
//     the expected error is nil. Post-resume it must error (SHA-256
//     mismatch over kept-prefix + fetched remainder) and leave no dest.
//
// Update during authoring: the coordinator's resumeDownload landed in
// parallel (files_client.go resume path + resumeDownload), and all
// three tests pass against it — the tamper test passing is the
// discriminating proof, since a fresh restart would have succeeded.
//
// Same package (repro_test) as repro_test.go; helpers reused as-is:
// newTestEnv, registerViaClient (clientHandle.cl), initFile/putChunk/
// completeFile via makeMultiChunkData, splitChunks behaviour,
// extraCreateDM (extra_test.go), require2xx. No existing file is edited;
// helpers here are extra4*-prefixed.
package repro_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/Bvesroy/ciphy/internal/core"
)

// ---------------------------------------------------------------------------
// extra4 helpers.
// ---------------------------------------------------------------------------

type extra4ResumeFixture struct {
	e      *testEnv
	bob    *clientHandle // conversation member; performs DownloadFile
	fileID core.FileID
	data   []byte // original uploaded content
	chunk0 []byte // genuine chunk 0 bytes, fetched via GET .../chunks/0
	dest   string
}

// extra4SetupResumeFixture registers alice (raw-API uploader) and bob
// (client downloader), creates their DM, uploads known content spanning
// >= 3 chunks at the server chunk_size (makeMultiChunkData learns the
// size from initFile's response, never hardcoded), completes it, and
// fetches chunk 0 via the API to seed .part files.
func extra4SetupResumeFixture(t *testing.T, aliceName, bobName string) extra4ResumeFixture {
	t.Helper()
	e := newTestEnv(t)

	alice := registerViaClient(t, e.base, aliceName)
	bob := registerViaClient(t, e.base, bobName)
	conv := e.extraCreateDM(alice.token, bob.user.ID)

	data, fm, chunks := e.makeMultiChunkData("resume.bin", alice.token, conv.ID)
	if len(chunks) < 3 {
		t.Fatalf("test bug: uploaded %d chunks, want >= 3", len(chunks))
	}
	for n, c := range chunks {
		if status := e.putChunk(alice.token, fm.ID, n, c); status < 200 || status >= 300 {
			t.Fatalf("PUT chunk %d/%d: status %d, want 2xx", n, len(chunks), status)
		}
	}
	status, b := e.completeFile(alice.token, fm.ID)
	require2xx(t, "complete resume-fixture upload", status, b)

	// Seed bytes for .part: chunk 0 as served by the API (not the local
	// split), so the fixture also proves the GET-chunk route returns the
	// exact first chunk. Its length is one full server chunk (chunk 0 of
	// a >=3-chunk file), hence aligned by construction.
	gstatus, gbody := e.do(http.MethodGet,
		fmt.Sprintf("/api/v1/files/%s/chunks/0", fm.ID), alice.token, nil, "")
	require2xx(t, "GET chunk 0", gstatus, gbody)
	if !bytes.Equal(gbody, chunks[0]) {
		t.Fatalf("GET chunk 0 differs from uploaded chunk 0 (%d vs %d bytes)", len(gbody), len(chunks[0]))
	}
	if len(gbody) == 0 || len(gbody) >= len(data) {
		t.Fatalf("test bug: chunk0 len %d is not a strict partial prefix of %d-byte file", len(gbody), len(data))
	}

	return extra4ResumeFixture{
		e:      e,
		bob:    bob,
		fileID: fm.ID,
		data:   data,
		chunk0: gbody,
		dest:   filepath.Join(t.TempDir(), "download.bin"),
	}
}

func extra4WritePart(t *testing.T, f extra4ResumeFixture, seed []byte) {
	t.Helper()
	if err := os.WriteFile(f.dest+".part", seed, 0o600); err != nil {
		t.Fatalf("write %s.part: %v", f.dest, err)
	}
}

func extra4RequireFinalBytes(t *testing.T, f extra4ResumeFixture) {
	t.Helper()
	got, err := os.ReadFile(f.dest) // #nosec G304 -- test temp path from t.TempDir()
	if err != nil {
		t.Fatalf("read downloaded file: %v", err)
	}
	if !bytes.Equal(got, f.data) {
		t.Errorf("downloaded bytes differ from original: got %d bytes, want %d", len(got), len(f.data))
	}
	if _, serr := os.Stat(f.dest + ".part"); !os.IsNotExist(serr) {
		t.Errorf(".part still exists after successful download (stat err=%v), want gone (renamed)", serr)
	}
}

// ---------------------------------------------------------------------------
// (1) Aligned partial prefix: resume keeps chunk 0, fetches the rest.
// Pre-implementation this passes via fresh restart (see file header);
// the tamper test below is the one that distinguishes resume.
// ---------------------------------------------------------------------------

func TestDownloadResumeAligned(t *testing.T) {
	f := extra4SetupResumeFixture(t, "resumealice", "resumebob")

	// .part = exactly chunk 0: aligned to chunk_size, 0 < size < file size.
	extra4WritePart(t, f, f.chunk0)

	if err := f.bob.cl.DownloadFile(context.Background(), f.fileID, f.dest, nil, nil); err != nil {
		t.Fatalf("DownloadFile (bob, member, aligned .part): %v", err)
	}
	extra4RequireFinalBytes(t, f)
}

// ---------------------------------------------------------------------------
// (2) Misaligned partial prefix: fresh restart must still produce the
// correct final bytes (chunk0 + 3 garbage bytes is not chunk-aligned).
// ---------------------------------------------------------------------------

func TestDownloadRestartOnMisalignedPart(t *testing.T) {
	f := extra4SetupResumeFixture(t, "misalice", "misbob")

	seed := append(bytes.Clone(f.chunk0), 0xDE, 0xAD, 0xBE)
	if rem := len(seed) % len(f.chunk0); rem == 0 {
		t.Fatalf("test bug: seed len %d is chunk-aligned (chunk=%d), want misaligned", len(seed), len(f.chunk0))
	}
	extra4WritePart(t, f, seed)

	if err := f.bob.cl.DownloadFile(context.Background(), f.fileID, f.dest, nil, nil); err != nil {
		t.Fatalf("DownloadFile (bob, member, misaligned .part, restart path): %v", err)
	}
	extra4RequireFinalBytes(t, f)
}

// ---------------------------------------------------------------------------
// (3) Tampered aligned prefix: discriminating test. Post-resume the kept
// prefix is appended to the fetched remainder and the full SHA-256 must
// mismatch -> error, and dest must not be produced. Pre-implementation
// (fresh restart) this SUCCEEDS, so the error assertion fails red.
// ---------------------------------------------------------------------------

func TestDownloadResumeTamperedPrefixFails(t *testing.T) {
	f := extra4SetupResumeFixture(t, "tmpalice", "tmpbob")

	seed := bytes.Clone(f.chunk0)
	seed[0] ^= 0xFF
	if bytes.Equal(seed, f.chunk0) {
		t.Fatalf("test bug: tampering did not change chunk 0")
	}
	if rem := len(seed) % len(f.chunk0); rem != 0 {
		t.Fatalf("test bug: tampered seed len %d not chunk-aligned (chunk=%d)", len(seed), len(f.chunk0))
	}
	extra4WritePart(t, f, seed)

	err := f.bob.cl.DownloadFile(context.Background(), f.fileID, f.dest, nil, nil)
	if err == nil {
		// Errorf (not Fatalf) so the dest check below also reports
		// pre-implementation: restart produced a dest from scratch.
		t.Errorf("DownloadFile with tampered aligned .part: got nil error, want SHA-256 mismatch error (resume must keep prefix and fail verification)")
	}
	if got, rerr := os.ReadFile(f.dest); rerr == nil {
		if bytes.Equal(got, seed) || bytes.Equal(got, f.data) {
			t.Errorf("dest exists after tampered-prefix download (%d bytes); want no dest (or at least not the assembled content)", len(got))
		} else {
			t.Errorf("dest exists after tampered-prefix download (%d bytes of unexpected content); want no dest", len(got))
		}
	} else if !os.IsNotExist(rerr) {
		t.Errorf("stat dest after tampered-prefix download: %v, want not-exist", rerr)
	}
}
