package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
)

type ctxKey string

const claimsCtxKey ctxKey = "aegis_admin_claims"

type AdminClaims struct {
	Sub        string `json:"sub"`
	Email      string `json:"email"`
	Name       string `json:"name"`
	Role       string `json:"role"`
	Department string `json:"department"`
	Exp        int64  `json:"exp"`
}

func SignToken(secret string, c AdminClaims) (string, error) {
	if c.Exp == 0 {
		c.Exp = time.Now().Add(12 * time.Hour).Unix()
	}
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payBytes, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	pay := base64.RawURLEncoding.EncodeToString(payBytes)
	signing := hdr + "." + pay
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signing))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signing + "." + sig, nil
}

func VerifyToken(secret, tok string) (AdminClaims, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return AdminClaims{}, errors.New("malformed jwt")
	}
	signing := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signing))
	expected := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(parts[2])) {
		return AdminClaims{}, errors.New("invalid jwt signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return AdminClaims{}, err
	}
	var c AdminClaims
	if err := json.Unmarshal(raw, &c); err != nil {
		return AdminClaims{}, err
	}
	if time.Now().Unix() > c.Exp {
		return AdminClaims{}, errors.New("jwt expired")
	}
	return c, nil
}

func ClaimsFromContext(ctx context.Context) (AdminClaims, bool) {
	c, ok := ctx.Value(claimsCtxKey).(AdminClaims)
	return c, ok
}

func RequireRole(secret, fallbackAdminToken string, allowedRoles ...string) func(http.HandlerFunc) http.HandlerFunc {
	return func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			var claims AdminClaims
			authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
			if strings.HasPrefix(authHdr, "Bearer ") {
				tok := strings.TrimPrefix(authHdr, "Bearer ")
				c, err := VerifyToken(secret, tok)
				if err != nil {
					http.Error(w, `{"error":"invalid_jwt"}`, http.StatusUnauthorized)
					return
				}
				claims = c
			} else if tok := r.Header.Get("X-Admin-Token"); tok != "" && tok == fallbackAdminToken {
				claims = AdminClaims{Sub: "dev-token", Email: "super@aegis.local", Name: "Dev Admin", Role: "super_admin", Department: "all"}
			} else {
				http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
				return
			}

			if len(allowedRoles) > 0 && claims.Role != "super_admin" && !slices.Contains(allowedRoles, claims.Role) {
				http.Error(w, `{"error":"forbidden_role"}`, http.StatusForbidden)
				return
			}
			ctx := context.WithValue(r.Context(), claimsCtxKey, claims)
			next(w, r.WithContext(ctx))
		}
	}
}
