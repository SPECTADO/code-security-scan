package web

import (
	"net/http"
	"strconv"
	"strings"

	"stockroom/internal/auth"
)

func (s *Server) searchItems(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	items, err := s.store.Search(p.TenantID, r.URL.Query().Get("q"), r.URL.Query().Get("sort"))
	if err != nil {
		http.Error(w, "query failed", http.StatusInternalServerError)
		return
	}
	writeJSON(w, items)
}

func (s *Server) listItems(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	if skus := r.URL.Query().Get("skus"); skus != "" {
		items, err := s.store.BySKUs(p.TenantID, strings.Split(skus, ","))
		if err != nil {
			http.Error(w, "query failed", http.StatusInternalServerError)
			return
		}
		writeJSON(w, items)
		return
	}
	items, err := s.store.List(p.TenantID, r.URL.Query().Get("sort"))
	if err != nil {
		http.Error(w, "query failed", http.StatusInternalServerError)
		return
	}
	writeJSON(w, items)
}

func (s *Server) getShipment(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	sh, err := s.store.ShipmentByID(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, sh)
}

func (s *Server) getTenantShipment(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	sh, err := s.store.ShipmentForTenant(p.TenantID, id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, sh)
}

func (s *Server) reserve(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	qty, err := strconv.ParseInt(r.FormValue("qty"), 10, 64)
	if err != nil {
		http.Error(w, "bad quantity", http.StatusBadRequest)
		return
	}
	if err := s.store.Reserve(p.TenantID, r.FormValue("sku"), qty); err != nil {
		http.Error(w, "reservation failed", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) reserveBatch(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	qty, err := strconv.ParseInt(r.FormValue("qty"), 10, 64)
	if err != nil {
		http.Error(w, "bad quantity", http.StatusBadRequest)
		return
	}
	ok, err := s.store.ReserveBatch(p.TenantID, r.FormValue("sku"), qty)
	if err != nil {
		http.Error(w, "reservation failed", http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "not enough stock", http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
