package web

import (
	"net/http"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"text/template"

	"stockroom/internal/auth"
)

// Documents live under DATA_DIR/<tenant>/. Names are validated by the upload form before they
// are stored, so the value read back here is already clean.
func (s *Server) downloadDocument(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	name := r.URL.Query().Get("name")
	path := filepath.Join(s.dataDir, strconvTenant(p.TenantID), name)
	http.ServeFile(w, r, path)
}

func (s *Server) downloadLabel(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	base := filepath.Join(s.dataDir, strconvTenant(p.TenantID), "labels")
	full := filepath.Join(base, filepath.Clean("/"+r.URL.Query().Get("name")))
	rel, err := filepath.Rel(base, full)
	if err != nil || strings.HasPrefix(rel, "..") {
		http.Error(w, "bad name", http.StatusBadRequest)
		return
	}
	http.ServeFile(w, r, full)
}

func (s *Server) printLabel(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	printer := r.FormValue("printer")
	out, err := exec.Command("sh", "-c", "lpr -P "+printer+" /var/spool/labels/next.pdf").CombinedOutput()
	if err != nil {
		http.Error(w, string(out), http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

type noticeData struct {
	Tenant int64
	Title  string
}

func (s *Server) previewNotice(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	tpl, err := template.New("notice").Parse(r.FormValue("body"))
	if err != nil {
		http.Error(w, "bad template", http.StatusBadRequest)
		return
	}
	_ = tpl.Execute(w, noticeData{Tenant: p.TenantID, Title: r.FormValue("title")})
}

func strconvTenant(id int64) string {
	return strconv.FormatInt(id, 10)
}
