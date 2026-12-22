// Rule tests for packs/signin-sessions/rules/go.yaml (semgrep --test). An annotation applies to
// the next line.
package main

import (
	"crypto/sha256"
	"net/http"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

func cookies() {
	// ruleid: css.pack.signin-sessions.cookie-flag-off-go
	_ = http.Cookie{Name: "sid", Value: "x", Secure: false, HttpOnly: true}
	// ruleid: css.pack.signin-sessions.cookie-flag-off-go
	_ = http.Cookie{Name: "sid", Value: "x", Secure: true, HttpOnly: false}
	// ruleid: css.pack.signin-sessions.cookie-flag-off-go
	_ = http.Cookie{Name: "sid", Value: "x", Secure: true}
	// ok: css.pack.signin-sessions.cookie-flag-off-go
	_ = http.Cookie{Name: "sid", Value: "x", Secure: true, HttpOnly: true}
}

func tokens(raw string, key []byte) {
	// ruleid: css.pack.signin-sessions.jwt-literal-secret-go
	_, _ = jwt.New(jwt.SigningMethodHS256).SignedString([]byte("keyboard cat"))
	// ok: css.pack.signin-sessions.jwt-literal-secret-go
	_, _ = jwt.New(jwt.SigningMethodHS256).SignedString(key)

	// ruleid: css.pack.signin-sessions.jwt-literal-secret-go, css.pack.signin-sessions.jwt-keyfunc-no-method-check-go
	_, _ = jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) {
		return []byte("keyboard cat"), nil
	})

	// ruleid: css.pack.signin-sessions.jwt-keyfunc-no-method-check-go
	_, _ = jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) {
		return key, nil
	})
	// ok: css.pack.signin-sessions.jwt-keyfunc-no-method-check-go
	_, _ = jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, http.ErrAbortHandler
		}
		return key, nil
	})
	// ok: css.pack.signin-sessions.jwt-keyfunc-no-method-check-go
	_, _ = jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) {
		return key, nil
	}, jwt.WithValidMethods([]string{"HS256"}))
}

func expiry(key []byte) {
	// ruleid: css.pack.signin-sessions.jwt-no-expiry-go
	_ = jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": "u1"})
	// ok: css.pack.signin-sessions.jwt-no-expiry-go
	_ = jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": "u1", "exp": 1999999999})
}

func passwords(password string) {
	// ruleid: css.pack.signin-sessions.password-fast-hash-go
	_ = sha256.Sum256([]byte(password))
	// ok: css.pack.signin-sessions.password-fast-hash-go
	_ = sha256.Sum256([]byte("fixed content"))
	// ruleid: css.pack.signin-sessions.password-bcrypt-low-cost-go
	_, _ = bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	// ruleid: css.pack.signin-sessions.password-bcrypt-low-cost-go
	_, _ = bcrypt.GenerateFromPassword([]byte(password), 6)
	// ok: css.pack.signin-sessions.password-bcrypt-low-cost-go
	_, _ = bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
}

func compare(signature string, expected string, token string) bool {
	// ruleid: css.pack.signin-sessions.secret-compared-directly-go
	if signature == expected {
		return true
	}
	// ok: css.pack.signin-sessions.secret-compared-directly-go
	if signature == "" {
		return false
	}
	// ok: css.pack.signin-sessions.secret-compared-directly-go
	return token == expected
}
