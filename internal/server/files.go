// Chunked file transfers: init -> PUT chunks -> complete (SHA-256 verify)
// -> download/preview. Streaming throughout; chunks are stored at
// <FileDir>/<id>/<n>.chunk and never fully buffered in memory.
package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
)

type initFileRequest struct {
	Name           string              `json:"name"`
	Size           int64               `json:"size"`
	OriginalSize   int64               `json:"original_size"`
	SHA256         string              `json:"sha256"`
	MIME           string              `json:"mime"`
	ConversationID core.ConversationID `json:"conversation_id"`
	Encrypted      bool                `json:"encrypted"`
	ExpiresInHours int                 `json:"expires_in_hours"`
}

type initFileResponse struct {
	File           *core.FileMeta `json:"file"`
	ChunkSize      int64          `json:"chunk_size"`
	ReceivedChunks []int          `json:"received_chunks"`
}

func (s *Server) fileDirFor(id core.FileID) string {
	return filepath.Join(s.cfg.FileDir, string(id))
}

func (s *Server) chunkPath(id core.FileID, n int) string {
	return filepath.Join(s.fileDirFor(id), fmt.Sprintf("%d.chunk", n))
}

// fileAccess authorizes owner, conversation members (when attached), or
// platform admins.
func (s *Server) fileAccess(r *http.Request, f *core.FileMeta) bool {
	me := currentUserID(r)
	if f.OwnerID == me {
		return true
	}
	if u := currentUser(r); u != nil && isPlatformAdmin(u) {
		return true
	}
	if f.ConversationID != "" {
		if _, _, ok := s.loadConversationForReadNoWrite(r, f.ConversationID); ok {
			return true
		}
	}
	return false
}

// loadConversationForReadNoWrite is like loadConversationForRead but without
// writing an error response (for boolean access checks).
func (s *Server) loadConversationForReadNoWrite(r *http.Request, convID core.ConversationID) (*core.Conversation, *core.Member, bool) {
	conv, err := s.store.GetConversation(r.Context(), convID)
	if err != nil || conv == nil {
		return nil, nil, false
	}
	conv = s.hydrateConversationMembers(r.Context(), conv)
	mem := conv.MemberByID(currentUserID(r))
	if mem == nil || mem.Banned {
		return nil, nil, false
	}
	if conv.Public {
		return conv, mem, true
	}
	return conv, mem, true
}

func (s *Server) loadFile(w http.ResponseWriter, r *http.Request, id core.FileID) (*core.FileMeta, bool) {
	f, err := s.store.GetFile(r.Context(), id)
	if err != nil || f == nil {
		writeErrorResponse(w, fmt.Errorf("%w: file not found", core.ErrNotFound))
		return nil, false
	}
	if f.ExpiresAt != nil && time.Now().After(*f.ExpiresAt) {
		writeErrorResponse(w, fmt.Errorf("%w: file expired", core.ErrExpired))
		return nil, false
	}
	if !s.fileAccess(r, f) {
		writeErrorResponse(w, fmt.Errorf("%w: no access to this file", core.ErrForbidden))
		return nil, false
	}
	return f, true
}

func safeFileName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." {
		return "", fmt.Errorf("%w: invalid file name", core.ErrValidation)
	}
	base := filepath.Base(name)
	if base != name || strings.ContainsRune(base, 0) {
		return "", fmt.Errorf("%w: file name must be a plain name without paths", core.ErrValidation)
	}
	if len(base) > 255 {
		return "", fmt.Errorf("%w: file name too long", core.ErrValidation)
	}
	return base, nil
}

func (s *Server) handleInitFile(w http.ResponseWriter, r *http.Request) {
	var req initFileRequest
	if !decodeJSONBody(w, r, &req, 64<<10) {
		return
	}
	name, err := safeFileName(req.Name)
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	if req.Size < 0 || req.Size > s.cfg.MaxFileSize {
		writeErrorResponse(w, fmt.Errorf("%w: size %d outside allowed range 0..%d", core.ErrValidation, req.Size, s.cfg.MaxFileSize))
		return
	}
	sha := strings.ToLower(strings.TrimSpace(req.SHA256))
	if len(sha) != 64 {
		writeErrorResponse(w, fmt.Errorf("%w: sha256 must be 64 hex characters", core.ErrValidation))
		return
	}
	if _, err := hex.DecodeString(sha); err != nil {
		writeErrorResponse(w, fmt.Errorf("%w: sha256 must be hex: %w", core.ErrValidation, err))
		return
	}
	if req.ConversationID != "" {
		if _, _, ok := s.loadConversationForMember(w, r, req.ConversationID); !ok {
			return
		}
	}
	chunkSize := s.cfg.ChunkSize
	chunks := 1
	if req.Size > 0 {
		chunks = int((req.Size + chunkSize - 1) / chunkSize)
	}
	orig := req.OriginalSize
	if orig == 0 {
		orig = req.Size
	}
	f := &core.FileMeta{
		ID:             core.FileID(core.NewID()),
		OwnerID:        currentUserID(r),
		ConversationID: req.ConversationID,
		Name:           name,
		Size:           req.Size,
		OriginalSize:   orig,
		SHA256:         sha,
		MIME:           req.MIME,
		ChunkSize:      chunkSize,
		Chunks:         chunks,
		Encrypted:      req.Encrypted,
		ReceivedChunks: []int{},
		CreatedAt:      time.Now(),
		UpdatedAt:      time.Now(),
	}
	if req.ExpiresInHours > 0 {
		exp := time.Now().Add(time.Duration(req.ExpiresInHours) * time.Hour)
		f.ExpiresAt = &exp
	}
	if err := s.store.CreateFile(r.Context(), f); err != nil {
		writeErrorResponse(w, err)
		return
	}
	if err := os.MkdirAll(s.fileDirFor(f.ID), 0o750); err != nil {
		writeErrorResponse(w, fmt.Errorf("create file storage: %w", err))
		return
	}
	writeJSONResponse(w, http.StatusCreated, initFileResponse{
		File: f, ChunkSize: chunkSize, ReceivedChunks: []int{},
	})
}

func (s *Server) handlePutChunk(w http.ResponseWriter, r *http.Request) {
	f, ok := s.loadFile(w, r, core.FileID(r.PathValue("id")))
	if !ok {
		return
	}
	if f.Complete {
		writeErrorResponse(w, fmt.Errorf("%w: file already complete", core.ErrConflict))
		return
	}
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil || n < 0 || n >= f.Chunks {
		writeErrorResponse(w, fmt.Errorf("%w: chunk index out of range", core.ErrValidation))
		return
	}
	// Bound: declared chunk size plus slack for encrypted-chunk framing.
	maxChunk := f.ChunkSize
	r.Body = http.MaxBytesReader(w, r.Body, maxChunk)
	tmpPath := s.chunkPath(f.ID, n) + ".tmp"
	file, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- path built from server-generated IDs / operator-configured data dir, not client input
	if err != nil {
		writeErrorResponse(w, fmt.Errorf("store chunk: %w", err))
		return
	}
	written, copyErr := io.Copy(file, r.Body)
	closeErr := file.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		writeErrorResponse(w, fmt.Errorf("%w: reading chunk: %w", core.ErrValidation, copyErr))
		return
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		writeErrorResponse(w, fmt.Errorf("store chunk: %w", closeErr))
		return
	}
	if err := os.Rename(tmpPath, s.chunkPath(f.ID, n)); err != nil {
		_ = os.Remove(tmpPath)
		writeErrorResponse(w, fmt.Errorf("store chunk: %w", err))
		return
	}
	// Resume bookkeeping.
	present := map[int]bool{}
	for _, c := range f.ReceivedChunks {
		present[c] = true
	}
	present[n] = true
	f.ReceivedChunks = f.ReceivedChunks[:0]
	for c := range present {
		f.ReceivedChunks = append(f.ReceivedChunks, c)
	}
	sort.Ints(f.ReceivedChunks)
	f.UpdatedAt = time.Now()
	if err := s.store.UpdateFile(r.Context(), f); err != nil {
		writeErrorResponse(w, err)
		return
	}
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"status": "ok", "chunk": n, "bytes": written, "received_chunks": f.ReceivedChunks,
	})
}

func (s *Server) handleCompleteFile(w http.ResponseWriter, r *http.Request) {
	f, ok := s.loadFile(w, r, core.FileID(r.PathValue("id")))
	if !ok {
		return
	}
	if f.Complete {
		writeJSONResponse(w, http.StatusOK, f)
		return
	}
	if len(f.ReceivedChunks) != f.Chunks {
		writeErrorResponse(w, fmt.Errorf("%w: missing %d of %d chunks", core.ErrValidation, f.Chunks-len(f.ReceivedChunks), f.Chunks))
		return
	}
	h := sha256.New()
	var total int64
	for n := 0; n < f.Chunks; n++ {
		fh, err := os.Open(s.chunkPath(f.ID, n))
		if err != nil {
			writeErrorResponse(w, fmt.Errorf("%w: chunk %d missing on disk", core.ErrValidation, n))
			return
		}
		copied, err := io.Copy(h, fh)
		_ = fh.Close()
		if err != nil {
			writeErrorResponse(w, fmt.Errorf("verify chunk %d: %w", n, err))
			return
		}
		total += copied
	}
	if total != f.Size {
		writeErrorResponse(w, fmt.Errorf("%w: assembled size %d != declared %d", core.ErrValidation, total, f.Size))
		return
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != f.SHA256 {
		writeErrorResponse(w, fmt.Errorf("%w: sha256 mismatch (assembled %s, declared %s); transfer rejected", core.ErrValidation, got, f.SHA256))
		return
	}
	f.Complete = true
	f.UpdatedAt = time.Now()
	if err := s.store.UpdateFile(r.Context(), f); err != nil {
		writeErrorResponse(w, err)
		return
	}
	if s.metrics != nil {
		s.metrics.IncFile()
	}
	s.audit(r.Context(), currentUserID(r), "file.complete", string(f.ID), f.Name)
	if f.ConversationID != "" {
		if conv, err := s.store.GetConversation(r.Context(), f.ConversationID); err == nil && conv != nil {
			conv = s.hydrateConversationMembers(r.Context(), conv)
			s.dispatchWebhooks(r.Context(), "file.uploaded", &core.Message{
				ConversationID: conv.ID, SenderID: f.OwnerID, Kind: "file",
				Body: f.Name, FileIDs: []core.FileID{f.ID},
			}, conversationAudience(conv))
		}
	}
	writeJSONResponse(w, http.StatusOK, f)
}

func (s *Server) handleGetChunk(w http.ResponseWriter, r *http.Request) {
	f, ok := s.loadFile(w, r, core.FileID(r.PathValue("id")))
	if !ok {
		return
	}
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil || n < 0 || n >= f.Chunks {
		writeErrorResponse(w, fmt.Errorf("%w: chunk index out of range", core.ErrValidation))
		return
	}
	fh, err := os.Open(s.chunkPath(f.ID, n))
	if err != nil {
		writeErrorResponse(w, fmt.Errorf("%w: chunk not found", core.ErrNotFound))
		return
	}
	defer func() { _ = fh.Close() }()
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = io.Copy(w, fh)
}

func (s *Server) handleListFiles(w http.ResponseWriter, r *http.Request) {
	limit := parseLimitQuery(r, 100, 500)
	files, err := s.store.ListFilesByUser(r.Context(), currentUserID(r), limit)
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	if files == nil {
		files = []core.FileMeta{}
	}
	writeJSONResponse(w, http.StatusOK, files)
}

func (s *Server) handleGetFile(w http.ResponseWriter, r *http.Request) {
	f, ok := s.loadFile(w, r, core.FileID(r.PathValue("id")))
	if !ok {
		return
	}
	writeJSONResponse(w, http.StatusOK, f)
}

func (s *Server) handleDownloadFile(w http.ResponseWriter, r *http.Request) {
	f, ok := s.loadFile(w, r, core.FileID(r.PathValue("id")))
	if !ok {
		return
	}
	if !f.Complete {
		writeErrorResponse(w, fmt.Errorf("%w: file transfer not complete", core.ErrConflict))
		return
	}
	f.Downloads++
	f.UpdatedAt = time.Now()
	_ = s.store.UpdateFile(r.Context(), f)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", f.Name))
	w.Header().Set("X-Ciphy-SHA256", f.SHA256)
	for n := 0; n < f.Chunks; n++ {
		fh, err := os.Open(s.chunkPath(f.ID, n))
		if err != nil {
			s.logger.Error("server: download missing chunk", "file", f.ID, "chunk", n, "error", err)
			return
		}
		_, err = io.Copy(w, fh)
		_ = fh.Close()
		if err != nil {
			s.logger.Error("server: download stream failed", "file", f.ID, "error", err)
			return
		}
	}
}

var textPreviewExts = map[string]bool{
	".txt": true, ".md": true, ".log": true, ".go": true, ".py": true,
	".js": true, ".ts": true, ".json": true, ".yaml": true, ".yml": true,
	".toml": true, ".sh": true, ".csv": true, ".rs": true, ".kt": true,
	".c": true, ".h": true, ".java": true, ".rb": true, ".html": true,
}

func (s *Server) handlePreviewFile(w http.ResponseWriter, r *http.Request) {
	f, ok := s.loadFile(w, r, core.FileID(r.PathValue("id")))
	if !ok {
		return
	}
	if f.Encrypted {
		writeErrorResponse(w, fmt.Errorf("%w: encrypted files cannot be previewed by the server (decrypt locally)", core.ErrUnsupported))
		return
	}
	isText := strings.HasPrefix(f.MIME, "text/") || textPreviewExts[strings.ToLower(filepath.Ext(f.Name))]
	if !isText {
		writeErrorResponse(w, fmt.Errorf("%w: preview only available for text files", core.ErrUnsupported))
		return
	}
	const maxPreview = 64 * 1024
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	var written int64
	for n := 0; n < f.Chunks && written < maxPreview; n++ {
		fh, err := os.Open(s.chunkPath(f.ID, n))
		if err != nil {
			break
		}
		copied, _ := io.CopyN(w, io.LimitReader(fh, maxPreview-written), maxPreview-written)
		_ = fh.Close()
		written += copied
	}
}

func (s *Server) handleDeleteFile(w http.ResponseWriter, r *http.Request) {
	f, ok := s.loadFile(w, r, core.FileID(r.PathValue("id")))
	if !ok {
		return
	}
	me := currentUserID(r)
	allowed := f.OwnerID == me
	if !allowed && f.ConversationID != "" {
		if conv, err := s.store.GetConversation(r.Context(), f.ConversationID); err == nil && conv != nil {
			conv = s.hydrateConversationMembers(r.Context(), conv)
			if mem := conv.MemberByID(me); mem != nil && core.RoleRank(mem.Role) >= core.RoleRank(core.RoleModerator) {
				allowed = true
			}
		}
	}
	if u := currentUser(r); u != nil && isPlatformAdmin(u) {
		allowed = true
	}
	if !allowed {
		writeErrorResponse(w, fmt.Errorf("%w: only the owner or a moderator may delete this file", core.ErrForbidden))
		return
	}
	if err := s.store.DeleteFile(r.Context(), f.ID); err != nil {
		writeErrorResponse(w, err)
		return
	}
	_ = os.RemoveAll(s.fileDirFor(f.ID))
	s.audit(r.Context(), me, "file.delete", string(f.ID), f.Name)
	writeJSONResponse(w, http.StatusOK, map[string]any{"status": "ok"})
}
