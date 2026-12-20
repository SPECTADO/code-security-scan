package main

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/httprate"
)

func articleCtx(next http.Handler) http.Handler { return next }

func getArticle(w http.ResponseWriter, r *http.Request) {}

func main() {
	r := chi.NewRouter()
	r.Use(httprate.LimitByIP(100, 60))
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {})
	r.Route("/articles", func(r chi.Router) {
		r.Route("/{articleID}", func(r chi.Router) {
			r.Use(articleCtx)
			r.Get("/", getArticle)
			r.Method("PUT", "/", http.HandlerFunc(getArticle))
		})
	})
	http.ListenAndServe(":3000", r)
}
