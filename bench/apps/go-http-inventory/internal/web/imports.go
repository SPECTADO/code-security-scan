package web

import (
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"stockroom/internal/auth"
)

func (s *Server) importFromURL(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	resp, err := http.Get(r.FormValue("source"))
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	writeJSON(w, map[string]int{"bytes": len(body)})
}

var partnerHosts = map[string]bool{"feeds.partner-one.example": true, "feeds.partner-two.example": true}

func (s *Server) importFromPartner(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	u, err := url.Parse(r.FormValue("source"))
	if err != nil || u.Scheme != "https" || !partnerHosts[u.Hostname()] {
		http.Error(w, "source not allowed", http.StatusBadRequest)
		return
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		},
	}
	resp, err := client.Get(u.String())
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	writeJSON(w, map[string]int{"bytes": len(body)})
}
