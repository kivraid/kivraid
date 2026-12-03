package oidcserver

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/kivraid/kivraid/internal/config"
	"github.com/kivraid/kivraid/internal/store/storetest"
)

// The access-token crypto only accepts authenticated (AES-256-GCM)
// ciphertexts. With op's legacy AES-CFB fallback, any base64url value of
// the right length decrypted to garbage, and a refresh token could pass
// for an access token at the revocation endpoint.
func TestAccessTokenCryptoRejectsUnauthenticated(t *testing.T) {
	cfg := config.Config{BaseURL: "https://idp.example.com", SecretKey: strings.Repeat("k", 32)}
	provider, _, err := New(context.Background(), cfg, storetest.Open(t), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	crypto := provider.Crypto()

	// A refresh token: 64 hex characters, which is valid base64url.
	if out, err := crypto.Decrypt(strings.Repeat("a1", 32)); err == nil {
		t.Errorf("an opaque refresh token must not decrypt, got %q", out)
	}

	sealed, err := crypto.Encrypt("token-id:subject")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := crypto.Decrypt(sealed); err != nil || out != "token-id:subject" {
		t.Errorf("round trip: got %q, %v", out, err)
	}
}
