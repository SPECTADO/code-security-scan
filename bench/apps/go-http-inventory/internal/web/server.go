package web

import (
	"encoding/json"
	"net/http"

	"stockroom/internal/auth"
	"stockroom/internal/store"
)

type Server struct {
	store   *store.Store
	dataDir string
	pepper  []byte
}

func New(s *store.Store, dataDir string) *Server {
	return &Server{store: s, dataDir: dataDir, pepper: []byte("stockroom-pepper-v1")}
}

type lookup struct{ s *store.Store }

func (l lookup) PrincipalForKeyHash(hash string) (*auth.Principal, error) {
	id, tenant, admin, err := l.s.PrincipalForKeyHash(hash)
	if err != nil {
		return nil, err
	}
	return &auth.Principal{UserID: id, TenantID: tenant, Admin: admin}, nil
}

type handler func(w http.ResponseWriter, r *http.Request, p *auth.Principal)

func (s *Server) authed(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := auth.FromRequest(r, lookup{s.store}, s.pepper)
		if err != nil {
			http.Error(w, "unauthorised", http.StatusUnauthorized)
			return
		}
		h(w, r, p)
	}
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /items/search", s.authed(s.searchItems))
	mux.HandleFunc("GET /items", s.authed(s.listItems))
	mux.HandleFunc("GET /shipments/{id}", s.authed(s.getShipment))
	mux.HandleFunc("GET /tenant/shipments/{id}", s.authed(s.getTenantShipment))
	mux.HandleFunc("GET /documents", s.authed(s.downloadDocument))
	mux.HandleFunc("GET /labels", s.authed(s.downloadLabel))
	mux.HandleFunc("POST /imports", s.authed(s.importFromURL))
	mux.HandleFunc("POST /imports/partner", s.authed(s.importFromPartner))
	mux.HandleFunc("POST /labels/print", s.authed(s.printLabel))
	mux.HandleFunc("POST /reservations", s.authed(s.reserve))
	mux.HandleFunc("POST /reservations/batch", s.authed(s.reserveBatch))
	mux.HandleFunc("POST /notices/preview", s.authed(s.previewNotice))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]bool{"ok": true})
	})
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
