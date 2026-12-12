// Chunked file transfers (client side): streaming upload with resume and
// SHA-256 verification, streaming download with integrity check, optional
// AES-256-GCM chunk encryption (cryptoeng ChunkSealer/ChunkOpener, 28-byte
// per-chunk overhead: 12-byte nonce + 16-byte tag), directory transfer via
// streamed tar.gz.
package client

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/Bvesroy/ciphy/internal/core"
	"github.com/Bvesroy/ciphy/internal/cryptoeng"
)

const (
	filePlainBlock    = 64 * 1024
	fileChunkOverhead = 28 // nonce(12) + GCM tag(16)
)

// ProgressFunc reports transfer progress (sent/total of stored bytes).
type ProgressFunc func(sent, total int64)

type initFileResponse struct {
	File           *core.FileMeta `json:"file"`
	ChunkSize      int64          `json:"chunk_size"`
	ReceivedChunks []int          `json:"received_chunks"`
}

func (c *Client) fileRequest(ctx context.Context, method, path string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.apiBase()+path, body)
	if err != nil {
		return nil, fmt.Errorf("ciphy: build file request: %w", err)
	}
	if tok := c.Token(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.fileHTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ciphy: %s %s: %w", method, path, err)
	}
	return resp, nil
}

func checkFileResponse(resp *http.Response, what string) error {
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return decodeAPIError(resp.StatusCode, resp.Request.Method, what, data)
}

// scratchTempDir returns a writable temp directory. os.TempDir() defaults
// to /tmp, which does not exist on Android (Termux sets $TMPDIR to its
// prefix tmp, but a plain `adb shell` invocation has neither). Fall back to
// a ciphy-managed dir under the user's config home.
func scratchTempDir() (string, error) {
	for _, cand := range []string{os.Getenv("TMPDIR"), os.TempDir()} {
		if cand == "" {
			continue
		}
		if st, err := os.Stat(cand); err == nil && st.IsDir() { // #nosec G703 G304 -- temp-dir candidates from TMPDIR/os.TempDir/config home; probe uses a fixed filename inside them
			probe := filepath.Join(cand, ".ciphy-write-probe")           // #nosec G703 G304 -- temp-dir candidates from TMPDIR/os.TempDir/config home; probe uses a fixed filename inside them
			f, err := os.OpenFile(probe, os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 G703 -- probe file with fixed name inside a temp-dir candidate
			if err == nil {
				_ = f.Close()
				_ = os.Remove(probe) // #nosec G703 G304 -- temp-dir candidates from TMPDIR/os.TempDir/config home; probe uses a fixed filename inside them
				return cand, nil
			}
		}
	}
	cfgPath, err := DefaultConfigPath()
	if err != nil {
		return "", fmt.Errorf("ciphy: no writable temp dir: %w", err)
	}
	dir := filepath.Join(filepath.Dir(cfgPath), "tmp")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("ciphy: create temp dir: %w", err)
	}
	return dir, nil
}

// tarDirectory streams dir into a temp .tar.gz file and returns its path.
func tarDirectory(dir string) (string, string, error) {
	base := filepath.Base(filepath.Clean(dir))
	scratchDir, serr := scratchTempDir()
	if serr != nil {
		return "", "", serr
	}
	tmp, err := os.CreateTemp(scratchDir, "ciphy-dir-*.tar.gz")
	if err != nil {
		return "", "", fmt.Errorf("ciphy: create tar temp: %w", err)
	}
	gz := gzip.NewWriter(tmp)
	tw := tar.NewWriter(gz)
	root := filepath.Clean(dir)
	walkErr := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		if rel == "." {
			rel = base
		}
		info, ierr := d.Info()
		if ierr != nil {
			return ierr
		}
		hdr, herr := tar.FileInfoHeader(info, "")
		if herr != nil {
			return herr
		}
		hdr.Name = filepath.ToSlash(rel)
		if d.Type()&os.ModeSymlink != 0 {
			// Record the link itself; never follow it (the walk root is
			// user-chosen, but following links could pull in files
			// outside the tree the user pointed at).
			target, lerr := os.Readlink(path)
			if lerr != nil {
				return lerr
			}
			hdr.Typeflag = tar.TypeSymlink
			hdr.Linkname = target
			hdr.Size = 0
			return tw.WriteHeader(hdr)
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if !d.IsDir() {
			f, oerr := os.Open(path) // #nosec G304 G122 -- walk root is the user-chosen directory; symlinks recorded, never followed
			if oerr != nil {
				return oerr
			}
			_, cerr := io.Copy(tw, f)
			_ = f.Close()
			if cerr != nil {
				return cerr
			}
		}
		return nil
	})
	closeErr := tw.Close()
	_ = gz.Close()
	if cerr := tmp.Close(); walkErr == nil {
		walkErr = cerr
	}
	if walkErr != nil {
		_ = os.Remove(tmp.Name())
		return "", "", fmt.Errorf("ciphy: tar directory %s: %w", dir, walkErr)
	}
	_ = closeErr
	return tmp.Name(), base + ".tar.gz", nil
}

// encryptToTemp seals src (path) chunk-by-chunk into a temp file.
func encryptToTemp(src string, key []byte) (string, int64, int64, error) {
	in, err := os.Open(src) // #nosec G304 -- user's own local config/cache/download path (operator-specified)
	if err != nil {
		return "", 0, 0, fmt.Errorf("ciphy: open %s: %w", src, err)
	}
	defer func() { _ = in.Close() }()
	st, err := in.Stat()
	if err != nil {
		return "", 0, 0, err
	}
	scratchDir, serr := scratchTempDir()
	if serr != nil {
		return "", 0, 0, serr
	}
	out, err := os.CreateTemp(scratchDir, "ciphy-enc-*.bin")
	if err != nil {
		return "", 0, 0, err
	}
	sealer := cryptoeng.NewChunkSealer(key)
	buf := make([]byte, filePlainBlock)
	for {
		n, rerr := io.ReadFull(in, buf)
		if n > 0 {
			sealed, serr := sealer.Seal(buf[:n])
			if serr != nil {
				_ = out.Close()
				_ = os.Remove(out.Name())
				return "", 0, 0, fmt.Errorf("ciphy: encrypt chunk: %w", serr)
			}
			if _, werr := out.Write(sealed); werr != nil {
				_ = out.Close()
				_ = os.Remove(out.Name())
				return "", 0, 0, werr
			}
		}
		if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
			break
		}
		if rerr != nil {
			_ = out.Close()
			_ = os.Remove(out.Name())
			return "", 0, 0, rerr
		}
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(out.Name())
		return "", 0, 0, err
	}
	return out.Name(), st.Size(), st.Size() + (st.Size()+filePlainBlock-1)/filePlainBlock*fileChunkOverhead, nil
}

// UploadFile uploads path (file, or directory -> tar.gz) to convID using
// server chunking, resuming chunks the server already holds. When
// encryptKey is non-nil the stored bytes are AES-256-GCM sealed chunk-wise
// (the caller is responsible for distributing the key; Ciphy CLI wraps it in
// the E2EE message envelope). Memory use is bounded by one chunk.
func (c *Client) UploadFile(ctx context.Context, convID core.ConversationID, path string, encryptKey []byte, onProgress ProgressFunc) (*core.FileMeta, error) {
	return c.UploadFileWithExpiry(ctx, convID, path, encryptKey, onProgress, 0)
}

// UploadFileWithExpiry is UploadFile with a server-side retention window
// (expiresInHours <= 0 means no expiry).
func (c *Client) UploadFileWithExpiry(ctx context.Context, convID core.ConversationID, path string, encryptKey []byte, onProgress ProgressFunc, expiresInHours int) (*core.FileMeta, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("ciphy: stat %s: %w", path, err)
	}
	srcPath := path
	displayName := filepath.Base(path)
	cleanup := func() {}
	if info.IsDir() {
		tarPath, tarName, terr := tarDirectory(path)
		if terr != nil {
			return nil, terr
		}
		srcPath = tarPath
		displayName = tarName
		cleanup = func() { _ = os.Remove(tarPath) }
		info, err = os.Stat(srcPath)
		if err != nil {
			cleanup()
			return nil, err
		}
	}
	defer cleanup()

	originalSize := info.Size()
	storedPath := srcPath
	if encryptKey != nil {
		encPath, _, _, eerr := encryptToTemp(srcPath, encryptKey)
		if eerr != nil {
			return nil, eerr
		}
		defer func() { _ = os.Remove(encPath) }()
		storedPath = encPath
		info, err = os.Stat(encPath)
		if err != nil {
			return nil, err
		}
	}
	storedSize := info.Size()

	// SHA-256 over stored bytes (streaming first pass).
	fh, err := os.Open(storedPath) // #nosec G304 -- user's own local config/cache/download path (operator-specified)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, fh); err != nil {
		_ = fh.Close()
		return nil, fmt.Errorf("ciphy: hash %s: %w", path, err)
	}
	_ = fh.Close()
	shaHex := hex.EncodeToString(h.Sum(nil))

	mimeType := mime.TypeByExtension(filepath.Ext(displayName))
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}
	var initResp initFileResponse
	if err := c.request(ctx, http.MethodPost, "/files/init", map[string]any{
		"name":             displayName,
		"size":             storedSize,
		"original_size":    originalSize,
		"sha256":           shaHex,
		"mime":             mimeType,
		"conversation_id":  convID,
		"encrypted":        encryptKey != nil,
		"expires_in_hours": expiresInHours,
	}, &initResp); err != nil {
		return nil, fmt.Errorf("ciphy: init file: %w", err)
	}
	if initResp.File == nil {
		return nil, fmt.Errorf("ciphy: init file: empty response")
	}
	meta := initResp.File
	chunkSize := initResp.ChunkSize
	if chunkSize <= 0 {
		chunkSize = meta.ChunkSize
	}
	if chunkSize <= 0 {
		return nil, fmt.Errorf("ciphy: init file: server reported no chunk size")
	}
	have := map[int]bool{}
	for _, n := range initResp.ReceivedChunks {
		have[n] = true
	}
	numChunks := meta.Chunks
	if numChunks <= 0 && storedSize > 0 {
		numChunks = int((storedSize + chunkSize - 1) / chunkSize)
	}
	if storedSize == 0 {
		numChunks = 1
	}

	fh, err = os.Open(storedPath) // #nosec G304 -- user's own local config/cache/download path (operator-specified)
	if err != nil {
		return nil, err
	}
	defer func() { _ = fh.Close() }()
	var sent int64
	buf := make([]byte, chunkSize)
	for n := 0; n < numChunks; n++ {
		if have[n] {
			sent += chunkSize
			if sent > storedSize {
				sent = storedSize
			}
			continue
		}
		if _, err := fh.Seek(int64(n)*chunkSize, io.SeekStart); err != nil {
			return nil, err
		}
		rn, err := io.ReadFull(fh, buf)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return nil, fmt.Errorf("ciphy: read chunk %d: %w", n, err)
		}
		chunk := append([]byte(nil), buf[:rn]...)
		var putErr error
		for attempt := 0; attempt < 2 && putErr == nil; attempt++ {
			resp, rerr := c.fileRequest(ctx, http.MethodPut,
				fmt.Sprintf("/files/%s/chunks/%d", meta.ID, n), bytes.NewReader(chunk))
			if rerr != nil {
				putErr = rerr
				continue
			}
			putErr = func() error {
				defer func() { _ = resp.Body.Close() }()
				return checkFileResponse(resp, fmt.Sprintf("/files/%s/chunks/%d", meta.ID, n))
			}()
		}
		if putErr != nil {
			return nil, fmt.Errorf("ciphy: upload chunk %d of %s: %w (re-run to resume)", n, meta.ID, putErr)
		}
		sent += int64(rn)
		if onProgress != nil {
			onProgress(sent, storedSize)
		}
	}
	var completed core.FileMeta
	if err := c.request(ctx, http.MethodPost, fmt.Sprintf("/files/%s/complete", meta.ID), map[string]any{}, &completed); err != nil {
		return nil, fmt.Errorf("ciphy: complete file: %w", err)
	}
	return &completed, nil
}

// DownloadFile downloads fileID to destPath, verifying the stored SHA-256.
// When decryptKey is non-nil each sealed unit (64KiB plaintext blocks) is
// opened in sequence; tampering or a wrong key fails and dest is not left
// behind. Parent directories are created as needed.
func (c *Client) DownloadFile(ctx context.Context, fileID core.FileID, destPath string, decryptKey []byte, onProgress ProgressFunc) error {
	meta, err := c.GetFile(ctx, fileID)
	if err != nil {
		return err
	}
	if !meta.Complete {
		return fmt.Errorf("ciphy: file %s transfer is not complete on the server", fileID)
	}
	if meta.Encrypted && decryptKey == nil {
		return fmt.Errorf("ciphy: file %s is encrypted; a decryption key is required", fileID)
	}
	if dir := filepath.Dir(destPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("ciphy: create dest dir: %w", err)
		}
	}
	tmpPath := destPath + ".part"
	// Resume path (unencrypted only): a previous interrupted download left
	// destPath+".part" holding a whole number of server chunks. Keep that
	// prefix, fetch the remaining chunks individually, and verify the
	// full SHA-256 — a tampered prefix fails verification and is removed.
	if decryptKey == nil && meta.ChunkSize > 0 && meta.Chunks > 0 {
		if done, rerr := c.resumeDownload(ctx, meta, tmpPath, destPath, onProgress); rerr == nil && done {
			return nil
		} else if rerr != nil {
			return rerr
		}
	}
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- user's own local config/cache/download path (operator-specified)
	if err != nil {
		return err
	}
	cleanup := func() {
		_ = out.Close()
		_ = os.Remove(tmpPath)
	}
	resp, err := c.fileRequest(ctx, http.MethodGet, fmt.Sprintf("/files/%s/download", fileID), nil)
	if err != nil {
		cleanup()
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if err := checkFileResponse(resp, "download"); err != nil {
		cleanup()
		return err
	}
	hash := sha256.New()
	src := io.TeeReader(resp.Body, hash)
	var written int64
	if decryptKey != nil {
		opener := cryptoeng.NewChunkOpener(decryptKey)
		original := meta.OriginalSize
		if original == 0 {
			original = meta.Size
		}
		units := int64(0)
		if original > 0 {
			units = (original + filePlainBlock - 1) / filePlainBlock
		}
		if units == 0 {
			units = 1
		}
		for u := int64(0); u < units; u++ {
			plainLen := int64(filePlainBlock)
			if u == units-1 {
				plainLen = original - filePlainBlock*(units-1)
				if original == 0 {
					plainLen = 0
				}
			}
			sealedLen := plainLen + fileChunkOverhead
			sealed := make([]byte, sealedLen)
			if _, rerr := io.ReadFull(src, sealed); rerr != nil {
				cleanup()
				return fmt.Errorf("ciphy: download encrypted chunk %d: %w", u, rerr)
			}
			plain, oerr := opener.Open(sealed)
			if oerr != nil {
				cleanup()
				return fmt.Errorf("ciphy: decrypt chunk %d: %w", u, oerr)
			}
			if _, werr := out.Write(plain); werr != nil {
				cleanup()
				return werr
			}
			written += int64(len(sealed))
			if onProgress != nil {
				onProgress(written, meta.Size)
			}
		}
	} else {
		n, cerr := io.Copy(out, src)
		written = n
		if cerr != nil {
			cleanup()
			return fmt.Errorf("ciphy: download: %w", cerr)
		}
		if onProgress != nil {
			onProgress(written, meta.Size)
		}
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	// Verify stored-byte integrity. Note: for encrypted files the hash was
	// fed via TeeReader over the sealed stream, matching meta.SHA256.
	got := hex.EncodeToString(hash.Sum(nil))
	if meta.SHA256 != "" && !strings.EqualFold(got, meta.SHA256) {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("ciphy: download integrity check failed (sha256 %s != server %s)", got, meta.SHA256)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return fmt.Errorf("ciphy: finalize download: %w", err)
	}
	return nil
}

// resumeDownload continues an interrupted unencrypted download from a
// chunk-aligned .part prefix. Returns (true, nil) when completed+renamed,
// (false, nil) when no resumable prefix exists (caller falls back to fresh).
func (c *Client) resumeDownload(ctx context.Context, meta *core.FileMeta, tmpPath, destPath string, onProgress ProgressFunc) (bool, error) {
	st, err := os.Stat(tmpPath) // #nosec G304 -- user's own download .part path (destPath + ".part")
	if err != nil {
		return false, nil
	}
	if st.Size() == 0 || st.Size() >= meta.Size || meta.ChunkSize <= 0 || st.Size()%meta.ChunkSize != 0 {
		return false, nil
	}
	startChunk := int(st.Size() / meta.ChunkSize)
	if startChunk >= meta.Chunks {
		return false, nil
	}
	hash := sha256.New()
	pf, err := os.Open(tmpPath) // #nosec G304 -- user's own download .part path (destPath + ".part")
	if err != nil {
		return false, nil
	}
	if _, err := io.Copy(hash, pf); err != nil {
		_ = pf.Close()
		return false, nil
	}
	out, err := os.OpenFile(tmpPath, os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- user's own download .part path (destPath + ".part")
	if err != nil {
		return false, err
	}
	var written = st.Size()
	for n := startChunk; n < meta.Chunks; n++ {
		resp, rerr := c.fileRequest(ctx, http.MethodGet, fmt.Sprintf("/files/%s/chunks/%d", meta.ID, n), nil)
		if rerr != nil {
			_ = out.Close()
			return false, fmt.Errorf("ciphy: resume chunk %d: %w (progress kept; re-run to resume)", n, rerr)
		}
		if cerr := checkFileResponse(resp, "resume chunk"); cerr != nil {
			_ = resp.Body.Close()
			_ = out.Close()
			return false, cerr
		}
		cw := &countingWriter{w: out, hash: hash}
		if _, cerr := io.Copy(cw, resp.Body); cerr != nil {
			_ = resp.Body.Close()
			_ = out.Close()
			return false, fmt.Errorf("ciphy: resume chunk %d stream: %w", n, cerr)
		}
		_ = resp.Body.Close()
		written += cw.n
		if onProgress != nil {
			onProgress(written, meta.Size)
		}
	}
	if err := out.Close(); err != nil {
		return false, err
	}
	got := hex.EncodeToString(hash.Sum(nil))
	if meta.SHA256 != "" && !strings.EqualFold(got, meta.SHA256) {
		_ = os.Remove(tmpPath)
		return false, fmt.Errorf("ciphy: resumed download integrity check failed (sha256 %s != server %s); partial data discarded", got, meta.SHA256)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return false, fmt.Errorf("ciphy: finalize resumed download: %w", err)
	}
	return true, nil
}

type countingWriter struct {
	w    io.Writer
	hash interface{ Write([]byte) (int, error) }
	n    int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.hash.Write(p)
	if err != nil {
		return n, err
	}
	m, err := c.w.Write(p[:n])
	c.n += int64(m)
	return m, err
}

// GetFile returns one file's metadata (access-checked server-side).
func (c *Client) GetFile(ctx context.Context, id core.FileID) (*core.FileMeta, error) {
	var f core.FileMeta
	if err := c.request(ctx, http.MethodGet, "/files/"+pathEscape(string(id)), nil, &f); err != nil {
		return nil, err
	}
	return &f, nil
}

// ListFiles lists the caller's files.
func (c *Client) ListFiles(ctx context.Context) ([]core.FileMeta, error) {
	var files []core.FileMeta
	if err := c.request(ctx, http.MethodGet, "/files", nil, &files); err != nil {
		return nil, err
	}
	return files, nil
}

// DeleteFile deletes a file (owner or conversation moderator+).
func (c *Client) DeleteFile(ctx context.Context, id core.FileID) error {
	return c.request(ctx, http.MethodDelete, "/files/"+pathEscape(string(id)), nil, nil)
}

// FilePreview returns a bounded text preview (server caps at 64KiB and
// rejects non-text/encrypted files).
func (c *Client) FilePreview(ctx context.Context, id core.FileID) (string, error) {
	data, err := c.doRaw(ctx, c.fileHTTP, http.MethodGet, c.apiBase()+"/files/"+pathEscape(string(id))+"/preview", nil, "")
	if err != nil {
		return "", err
	}
	return string(data), nil
}
