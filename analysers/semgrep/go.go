// Rule tests for go.yaml (semgrep --test). An annotation applies to the next line.
package main

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"fmt"
	"html/template"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
)

func sqlFormatting(db *sql.DB, ctx context.Context, table string, id string) {
	// ruleid: css.go.sql-string-formatting
	db.Query(fmt.Sprintf("SELECT * FROM %s", table))
	// ruleid: css.go.sql-string-formatting
	db.ExecContext(ctx, "DELETE FROM t WHERE id = "+id)
	// ok: css.go.sql-string-formatting
	db.Query("SELECT * FROM t WHERE id = $1", id)
}

func sqlRequest(db *sql.DB, r *http.Request) {
	// ruleid: css.go.request-value-reaches-sql, css.go.sql-string-formatting
	db.Query("SELECT * FROM t WHERE name = '" + r.FormValue("name") + "'")
	// ok: css.go.request-value-reaches-sql
	db.Query("SELECT * FROM t WHERE name = $1", r.FormValue("name"))
	n, _ := strconv.Atoi(r.FormValue("n"))
	// The request rule stays silent (strconv sanitises); the formatting rule asks for a check.
	// ruleid: css.go.sql-string-formatting
	db.Query("SELECT * FROM t LIMIT " + strconv.Itoa(n))
}

func commands(r *http.Request, script string) {
	// ruleid: css.go.command-from-request
	exec.Command(r.FormValue("tool"), "--version")
	// ok: css.go.command-from-request
	exec.Command("git", "--version")
	// ruleid: css.go.shell-with-dynamic-string
	exec.Command("sh", "-c", script)
	// ok: css.go.shell-with-dynamic-string
	exec.Command("sh", "-c", "echo hello")
}

func files(r *http.Request, w http.ResponseWriter) {
	// ruleid: css.go.file-path-from-request
	os.ReadFile("/data/" + r.URL.Query().Get("f"))
	// ok: css.go.file-path-from-request
	os.ReadFile("/data/" + filepath.Base(r.URL.Query().Get("f")))
	// ok: css.go.file-path-from-request
	os.ReadFile("/data/fixed.txt")
}

func outbound(r *http.Request, w http.ResponseWriter) {
	// ruleid: css.go.request-url-fetched
	http.Get(r.FormValue("u"))
	// ok: css.go.request-url-fetched
	http.Get("https://api.example.invalid/v1")
	// ruleid: css.go.redirect-to-request-value
	http.Redirect(w, r, r.FormValue("next"), 302)
	// ok: css.go.redirect-to-request-value
	http.Redirect(w, r, "/home", 302)
}

func templates(x string) {
	// ruleid: css.go.unescaped-html-from-variable
	_ = template.HTML(x)
	// ok: css.go.unescaped-html-from-variable
	_ = template.HTML("<b>static</b>")
}

func crypto() {
	// ruleid: css.go.weak-hash
	md5.New()
	// ok: css.go.weak-hash
	sha256.New()
}

func randomness() {
	// ruleid: css.go.predictable-random-for-secret
	resetToken := rand.Int63()
	// ok: css.go.predictable-random-for-secret
	jitter := rand.Intn(100)
	_, _ = resetToken, jitter
}

func tlsConfig() {
	// ruleid: css.go.tls-verification-disabled
	_ = &tls.Config{InsecureSkipVerify: true}
	// ok: css.go.tls-verification-disabled
	_ = &tls.Config{MinVersion: tls.VersionTLS12}
}

type parser interface {
	ParseUnverified(t string)
	Parse(t string)
}

func tokens(p parser) {
	// ruleid: css.go.jwt-parsed-without-verification
	p.ParseUnverified("t")
	// ok: css.go.jwt-parsed-without-verification
	p.Parse("t")
}

func serve() {
	// ruleid: css.go.server-without-timeouts
	http.ListenAndServe(":8080", nil)
	// ok: css.go.server-without-timeouts
	_ = &http.Server{Addr: ":8080"}
}
