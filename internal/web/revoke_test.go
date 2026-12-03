package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

// revoke posts token to the revocation endpoint as the test client and
// returns the HTTP status.
func revoke(t *testing.T, issuer, token, hint string) int {
	t.Helper()
	form := url.Values{"token": {token}}
	if hint != "" {
		form.Set("token_type_hint", hint)
	}
	req, _ := http.NewRequest(http.MethodPost, issuer+"/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(testClientID, testClientSecret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// Revoking a refresh token makes it unusable, whatever token_type_hint the
// client sends, and takes the access tokens minted from it along.
func TestRevokeRefreshToken(t *testing.T) {
	for _, hint := range []string{"", "refresh_token", "access_token"} {
		t.Run("hint="+hint, func(t *testing.T) {
			issuer, st := startIssuer(t, false)
			ctx := context.Background()
			relying, err := rp.NewRelyingPartyOIDC(ctx, issuer, testClientID, testClientSecret,
				testRedirectURI, []string{"openid", "offline_access"})
			if err != nil {
				t.Fatal(err)
			}
			tokens, err := rp.CodeExchange[*oidc.IDTokenClaims](ctx, browseAuthFlow(t, rp.AuthURL("teststate", relying)), relying)
			if err != nil {
				t.Fatal(err)
			}
			refreshed, err := rp.RefreshTokens[*oidc.IDTokenClaims](ctx, relying, tokens.RefreshToken, "", "")
			if err != nil {
				t.Fatalf("refresh before revocation: %v", err)
			}

			if code := revoke(t, issuer, refreshed.RefreshToken, hint); code != http.StatusOK {
				t.Fatalf("revoke status = %d, want 200", code)
			}
			if _, err := rp.RefreshTokens[*oidc.IDTokenClaims](ctx, relying, refreshed.RefreshToken, "", ""); err == nil {
				t.Error("a revoked refresh token must not be usable")
			}
			var n int
			if err := st.DB.QueryRow(`SELECT COUNT(*) FROM access_tokens WHERE refresh_token_id IS NOT NULL`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != 0 {
				t.Errorf("%d access tokens minted from the revoked refresh token survived", n)
			}
		})
	}
}

// Revoking an access token still works, and leaves the refresh token alone.
func TestRevokeAccessToken(t *testing.T) {
	issuer, st := startIssuer(t, false)
	ctx := context.Background()
	relying, err := rp.NewRelyingPartyOIDC(ctx, issuer, testClientID, testClientSecret,
		testRedirectURI, []string{"openid", "offline_access"})
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := rp.CodeExchange[*oidc.IDTokenClaims](ctx, browseAuthFlow(t, rp.AuthURL("teststate", relying)), relying)
	if err != nil {
		t.Fatal(err)
	}
	var before int
	if err := st.DB.QueryRow(`SELECT COUNT(*) FROM access_tokens`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if code := revoke(t, issuer, tokens.AccessToken, "access_token"); code != http.StatusOK {
		t.Fatalf("revoke status = %d, want 200", code)
	}
	var after int
	if err := st.DB.QueryRow(`SELECT COUNT(*) FROM access_tokens`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before-1 {
		t.Errorf("access tokens: %d before, %d after revocation; want one fewer", before, after)
	}
	if _, err := rp.RefreshTokens[*oidc.IDTokenClaims](ctx, relying, tokens.RefreshToken, "", ""); err != nil {
		t.Errorf("revoking the access token must not end the refresh token: %v", err)
	}
}
