// Rule tests for packs/web-api/rules/go.yaml (semgrep --test). An annotation applies to the next
// line.
package main

import (
	"fmt"
	"io"
	"io/ioutil"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/rs/cors"
	// ruleid: css.pack.web-api.debug-interface-on-go
	_ "net/http/pprof"
)

func corsCases() {
	// ruleid: css.pack.web-api.cors-credentials-any-origin-go
	_ = cors.Options{AllowedOrigins: []string{"*"}, AllowCredentials: true}
	// ruleid: css.pack.web-api.cors-credentials-any-origin-go
	_ = cors.Options{AllowCredentials: true, AllowOriginFunc: func(o string) bool { return true }}
	// ok: css.pack.web-api.cors-credentials-any-origin-go
	_ = cors.Options{AllowedOrigins: []string{"https://app.example.org"}, AllowCredentials: true}
	// ok: css.pack.web-api.cors-credentials-any-origin-go
	_ = cors.Options{AllowedOrigins: []string{"*"}}
}

func bodyCases(w http.ResponseWriter, r *http.Request) {
	// ruleid: css.pack.web-api.body-read-without-limit
	a, _ := io.ReadAll(r.Body)
	// ruleid: css.pack.web-api.body-read-without-limit
	b, _ := ioutil.ReadAll(r.Body)
	_, _ = a, b
}

func bodyLimited(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	// ok: css.pack.web-api.body-read-without-limit
	a, _ := io.ReadAll(r.Body)
	_ = a
}

func errorCases(w http.ResponseWriter, err error) {
	// ruleid: css.pack.web-api.error-text-to-client
	http.Error(w, err.Error(), 500)
	// ruleid: css.pack.web-api.error-text-to-client
	w.Write([]byte(err.Error()))
	// ok: css.pack.web-api.error-text-to-client
	http.Error(w, "internal error", 500)
}

func debugCases() {
	// ruleid: css.pack.web-api.debug-interface-on-go
	gin.SetMode(gin.DebugMode)
	// ok: css.pack.web-api.debug-interface-on-go
	gin.SetMode(gin.ReleaseMode)
	fmt.Println("x")
}
