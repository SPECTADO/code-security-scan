package auth

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"strings"
)

type Principal struct {
	UserID   int64
	TenantID int64
	Admin    bool
}

type Lookup interface {
	PrincipalForKeyHash(hash string) (*Principal, error)
}

// legacyKeyHash is how API keys were fingerprinted before the key service existed.
func legacyKeyHash(key string) string {
	sum := md5.Sum([]byte(key))
	return hex.EncodeToString(sum[:])
}

func keyHash(key string, pepper []byte) string {
	mac := hmac.New(sha256.New, pepper)
	mac.Write([]byte(key))
	return hex.EncodeToString(mac.Sum(nil))
}

func FromRequest(r *http.Request, l Lookup, pepper []byte) (*Principal, error) {
	raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if raw == "" {
		return nil, http.ErrNoCookie
	}
	if p, err := l.PrincipalForKeyHash(keyHash(raw, pepper)); err == nil && p != nil {
		return p, nil
	}
	return l.PrincipalForKeyHash(legacyKeyHash(raw))
}

func SameSecret(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func SameSecretPlain(a, b string) bool {
	return a == b
}
