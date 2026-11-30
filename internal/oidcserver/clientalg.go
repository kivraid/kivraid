package oidcserver

import (
	"context"
	"net/http"
	"strings"
	"sync"

	jose "github.com/go-jose/go-jose/v4"
)

// Per-application ID token signing algorithm (the client metadata
// id_token_signed_response_alg).
//
// zitadel/oidc asks the storage for the signing key with only a context
// (Storage.SigningKey(ctx), from CreateIDToken and CreateJWT), although the
// client is known by then. Every flow that signs a token first loads the
// authenticated client through Storage.GetClientByClientID with the same
// request context: the code and refresh token grants at the token endpoint,
// and the authorize endpoint for responses that carry an ID token. So the
// provider gives each request an empty client slot (clientSlotInterceptor),
// GetClientByClientID records the client's algorithm in it, and SigningKey
// reads it back. No extra lookup is needed, and a changed setting applies
// to the next request.

// SupportedClientAlgorithms lists the values an application may choose for
// its ID token signing algorithm; "" stands for the instance default.
var SupportedClientAlgorithms = []string{string(jose.ES256), string(jose.RS256)}

// ParseClientAlgorithm normalizes an application's ID token signing
// algorithm: "" (instance default), "ES256" or "RS256", case-insensitive.
// ok is false for any other value.
func ParseClientAlgorithm(s string) (alg string, ok bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "":
		return "", true
	case string(jose.ES256):
		return string(jose.ES256), true
	case string(jose.RS256):
		return string(jose.RS256), true
	default:
		return "", false
	}
}

// clientAlgorithm maps a stored setting to its jose value; empty (the
// instance default) for "" and for any value this version does not know.
func clientAlgorithm(s string) jose.SignatureAlgorithm {
	alg, _ := ParseClientAlgorithm(s)
	return jose.SignatureAlgorithm(alg)
}

type clientSlotKey struct{}

// clientSlot holds the ID token algorithm of the client the current request
// was made by, once the provider has loaded it.
type clientSlot struct {
	mu  sync.Mutex
	alg jose.SignatureAlgorithm
}

// withClientSlot returns ctx with an empty client slot.
func withClientSlot(ctx context.Context) context.Context {
	return context.WithValue(ctx, clientSlotKey{}, &clientSlot{})
}

// noteClientAlgorithm records the algorithm of the client being served, if
// the request has a slot. The client loaded last wins: in the flows that
// sign, that is the authenticated client the token is issued to.
func noteClientAlgorithm(ctx context.Context, alg jose.SignatureAlgorithm) {
	if slot, ok := ctx.Value(clientSlotKey{}).(*clientSlot); ok {
		slot.mu.Lock()
		slot.alg = alg
		slot.mu.Unlock()
	}
}

// requestClientAlgorithm returns the algorithm recorded for the request's
// client, or "" when none was (no slot, unknown client, or no setting).
func requestClientAlgorithm(ctx context.Context) jose.SignatureAlgorithm {
	slot, ok := ctx.Value(clientSlotKey{}).(*clientSlot)
	if !ok {
		return ""
	}
	slot.mu.Lock()
	defer slot.mu.Unlock()
	return slot.alg
}

// clientSlotInterceptor gives every request handled by the provider its
// own client slot.
func clientSlotInterceptor(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(withClientSlot(r.Context())))
	})
}
