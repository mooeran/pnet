package webui

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
)

const binaryDownloadWriteTimeout = 15 * time.Minute

func (s *Server) handleDownloadBinary(w http.ResponseWriter, r *http.Request) {
	f, err := openCurrentExecutable()
	if err != nil {
		log.WithError(err).Warn("webui: open current executable")
		writeAPIError(w, http.StatusInternalServerError, "executable unavailable")
		return
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		log.WithError(err).Warn("webui: stat current executable")
		writeAPIError(w, http.StatusInternalServerError, "executable unavailable")
		return
	}

	// Server.WriteTimeout is 30s, which is too short to stream the binary.
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(binaryDownloadWriteTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		log.WithError(err).Warn("webui: extend binary download deadline")
	}

	name := executableDownloadName()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	http.ServeContent(w, r, name, info.ModTime(), f)
}

func executableDownloadName() string {
	path, err := os.Executable()
	if err != nil {
		return "pnet"
	}
	return sanitizeDownloadName(filepath.Base(path))
}

func sanitizeDownloadName(name string) string {
	var b strings.Builder
	b.Grow(len(name))
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		}
	}
	cleaned := strings.Trim(b.String(), ".")
	if cleaned == "" || len(cleaned) > 128 {
		return "pnet"
	}
	return cleaned
}
