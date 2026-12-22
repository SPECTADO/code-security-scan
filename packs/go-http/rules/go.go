// Rule tests for packs/go-http/rules/go.yaml (semgrep --test). An annotation applies to the next
// line. The imports are only names for the rules; the file is never built.
package main

// ruleid: css.pack.go-http.pprof-exposed
import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/pprof"
	_ "net/http/pprof"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

func serverTimeouts(h http.Handler) {
	// ruleid: css.pack.go-http.server-struct-without-timeouts
	_ = &http.Server{Addr: ":8080", Handler: h}
	// ruleid: css.pack.go-http.server-struct-without-timeouts
	_ = http.Server{Addr: ":8080", WriteTimeout: 5 * time.Second}
	// ok: css.pack.go-http.server-struct-without-timeouts
	_ = &http.Server{Addr: ":8080", Handler: h, ReadHeaderTimeout: 5 * time.Second}
	// ok: css.pack.go-http.server-struct-without-timeouts
	_ = &http.Server{Addr: ":8080", Handler: h, ReadTimeout: 10 * time.Second}
}

func ginRun(e *gin.Engine, h http.Handler) {
	// ruleid: css.pack.go-http.gin-run-without-timeouts
	e.Run(":8080")
	// ruleid: css.pack.go-http.gin-run-without-timeouts
	e.RunTLS(":8443", "cert.pem", "key.pem")
	// ok: css.pack.go-http.gin-run-without-timeouts
	srv := &http.Server{Addr: ":8080", Handler: e, ReadHeaderTimeout: 5 * time.Second}
	srv.ListenAndServe()
}

func corsSetup(w http.ResponseWriter, r *http.Request) {
	// ruleid: css.pack.go-http.cors-credentials-any-origin
	_ = cors.Options{AllowedOrigins: []string{"*"}, AllowCredentials: true}
	// ruleid: css.pack.go-http.cors-credentials-any-origin
	_ = cors.Options{AllowOriginFunc: func(o string) bool { return true }, AllowCredentials: true}
	// ruleid: css.pack.go-http.cors-credentials-any-origin
	_ = cors.Config{AllowAllOrigins: true, AllowCredentials: true}
	// ok: css.pack.go-http.cors-credentials-any-origin
	_ = cors.Config{AllowOrigins: []string{"https://app.example.com"}, AllowCredentials: true}
	// ok: css.pack.go-http.cors-credentials-any-origin
	_ = cors.Config{AllowAllOrigins: true}
	// ok: css.pack.go-http.cors-credentials-any-origin
	_ = cors.Options{AllowedOrigins: []string{"https://app.example.com"}, AllowCredentials: true}
}

func corsReflect(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
	// ruleid: css.pack.go-http.cors-credentials-any-origin
	w.Header().Set("Access-Control-Allow-Credentials", "true")
}

func corsFixed(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "https://app.example.com")
	// ok: css.pack.go-http.cors-credentials-any-origin
	w.Header().Set("Access-Control-Allow-Credentials", "true")
}

func ginMode() {
	// ruleid: css.pack.go-http.gin-debug-mode
	gin.SetMode(gin.DebugMode)
	// ruleid: css.pack.go-http.gin-debug-mode
	gin.SetMode("debug")
	// ok: css.pack.go-http.gin-debug-mode
	gin.SetMode(gin.ReleaseMode)
}

func errorLeak(w http.ResponseWriter, c *gin.Context, err error) {
	// ruleid: css.pack.go-http.error-text-to-client
	http.Error(w, err.Error(), http.StatusInternalServerError)
	// ruleid: css.pack.go-http.error-text-to-client
	http.Error(w, err.Error(), 500)
	// ruleid: css.pack.go-http.error-text-to-client
	c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
	// ok: css.pack.go-http.error-text-to-client
	http.Error(w, "internal error", http.StatusInternalServerError)
	// ok: css.pack.go-http.error-text-to-client
	http.Error(w, err.Error(), http.StatusBadRequest)
	// ok: css.pack.go-http.error-text-to-client
	c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
}

func bodyUnbounded(w http.ResponseWriter, r *http.Request, c *gin.Context) {
	var in map[string]any
	// ruleid: css.pack.go-http.request-body-without-limit
	json.NewDecoder(r.Body).Decode(&in)
	// ruleid: css.pack.go-http.request-body-without-limit
	io.ReadAll(r.Body)
	// ruleid: css.pack.go-http.request-body-without-limit
	c.ShouldBindJSON(&in)
}

func bodyBounded(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var in map[string]any
	// ok: css.pack.go-http.request-body-without-limit
	json.NewDecoder(r.Body).Decode(&in)
}

func fileServers(e *gin.Engine) {
	// ruleid: css.pack.go-http.file-server-root
	http.Handle("/", http.FileServer(http.Dir(".")))
	// ruleid: css.pack.go-http.file-server-root
	http.Handle("/files/", http.FileServer(http.Dir("/")))
	// ruleid: css.pack.go-http.file-server-root
	e.Static("/static", ".")
	// ok: css.pack.go-http.file-server-root
	http.Handle("/", http.FileServer(http.Dir("./public")))
	// ok: css.pack.go-http.file-server-root
	e.Static("/static", "./public")
}

func pathParams(w http.ResponseWriter, r *http.Request, c *gin.Context) {
	// ruleid: css.pack.go-http.path-param-to-file
	os.ReadFile("/data/" + chi.URLParam(r, "name"))
	// ruleid: css.pack.go-http.path-param-to-file
	http.ServeFile(w, r, "/data/"+r.PathValue("name"))
	// ruleid: css.pack.go-http.path-param-to-file
	c.File("/data/" + c.Param("name"))
	// ruleid: css.pack.go-http.path-param-to-file
	c.FileAttachment("/data/"+c.Query("f"), "report.pdf")
	// ok: css.pack.go-http.path-param-to-file
	os.ReadFile("/data/" + filepath.Base(chi.URLParam(r, "name")))
	// ok: css.pack.go-http.path-param-to-file
	c.File("/data/report.pdf")
	// ok: css.pack.go-http.path-param-to-file
	http.ServeFile(w, r, "/data/index.html")
}

func profiling(mux *http.ServeMux, e *gin.Engine) {
	// ruleid: css.pack.go-http.pprof-exposed
	pprof.Register(e)
	// ok: css.pack.go-http.pprof-exposed
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {})
}

func jwtParsing(tokenString string, key []byte) {
	// ruleid: css.pack.go-http.jwt-method-not-pinned
	jwt.Parse(tokenString, func(t *jwt.Token) (interface{}, error) {
		return key, nil
	})
	// ruleid: css.pack.go-http.jwt-method-not-pinned
	jwt.ParseWithClaims(tokenString, jwt.MapClaims{}, func(t *jwt.Token) (any, error) {
		return key, nil
	})
	// ok: css.pack.go-http.jwt-method-not-pinned
	jwt.Parse(tokenString, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, jwt.ErrSignatureInvalid
		}
		return key, nil
	})
	// ok: css.pack.go-http.jwt-method-not-pinned
	jwt.Parse(tokenString, func(t *jwt.Token) (interface{}, error) {
		return key, nil
	}, jwt.WithValidMethods([]string{"HS256"}))
}

func ignoredErrors(w http.ResponseWriter, r *http.Request, c *gin.Context) {
	// ruleid: css.pack.go-http.param-error-ignored
	id, _ := strconv.Atoi(chi.URLParam(r, "id"))
	// ruleid: css.pack.go-http.param-error-ignored
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	// ruleid: css.pack.go-http.param-error-ignored
	uid, _ := uuid.Parse(c.Param("id"))
	// ok: css.pack.go-http.param-error-ignored
	n, err := strconv.Atoi(chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	// ok: css.pack.go-http.param-error-ignored
	k, _ := strconv.Atoi("42")
	_, _, _, _, _ = id, page, uid, n, k
}

func clientIP(r chi.Router, e *gin.Engine) {
	// ruleid: css.pack.go-http.client-ip-trust
	r.Use(middleware.RealIP)
	// ruleid: css.pack.go-http.client-ip-trust
	e.SetTrustedProxies([]string{"0.0.0.0/0"})
	// ok: css.pack.go-http.client-ip-trust
	e.SetTrustedProxies([]string{"10.0.0.0/8"})
	// ok: css.pack.go-http.client-ip-trust
	r.Use(middleware.Recoverer)
}
