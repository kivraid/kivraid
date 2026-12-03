package web

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/kivraid/kivraid/internal/sources/local"
)

// An application's own ID token as id_token_hint signs the user out
// without asking; a hint for someone else does not.
func TestEndSessionWithIDTokenHint(t *testing.T) {
	issuer, st := startIssuer(t, false)
	if _, err := local.NewSource(st).CreateUser(context.Background(), "bob", "bob@example.com", "Bob", "bob-pass-123", false); err != nil {
		t.Fatal(err)
	}
	aliceBrowser := newClient(t)
	aliceToken := signIn(t, issuer, aliceBrowser).IDToken

	bob := newClient(t)
	login(t, bob, issuer, "bob", "bob-pass-123")
	if status, _ := getPage(t, bob, issuer+"/end_session?id_token_hint="+url.QueryEscape(aliceToken)); status != http.StatusOK {
		t.Fatalf("someone else's hint: want the confirmation page, got %d", status)
	}
	if status, _ := getPage(t, bob, issuer+"/profile"); status != http.StatusOK {
		t.Error("someone else's ID token must not sign bob out")
	}

	resp, err := aliceBrowser.Get(issuer + "/end_session?id_token_hint=" + url.QueryEscape(aliceToken))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		t.Fatalf("own hint: want the logout redirect, got %d", resp.StatusCode)
	}
	resp, err = aliceBrowser.Get(issuer + "/profile")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Errorf("alice should be signed out, got %d", resp.StatusCode)
	}
}

// An id_token_hint without the user's browser session (one leaked through
// a logged logout URL, say) ends only the session that ID token was issued
// in: the user's sign-ins to the same application elsewhere keep their
// refresh tokens.
func TestEndSessionHintAloneEndsOnlyItsSession(t *testing.T) {
	issuer, _ := startIssuer(t, false)
	ctx := context.Background()
	relying, err := rp.NewRelyingPartyOIDC(ctx, issuer, testClientID, testClientSecret,
		testRedirectURI, []string{"openid", "offline_access"})
	if err != nil {
		t.Fatal(err)
	}
	signInWith := func() *oidc.Tokens[*oidc.IDTokenClaims] {
		t.Helper()
		tokens, err := rp.CodeExchange[*oidc.IDTokenClaims](ctx,
			browseAuthFlowWith(t, newClient(t), rp.AuthURL("teststate", relying)), relying)
		if err != nil {
			t.Fatal(err)
		}
		return tokens
	}
	laptop, phone := signInWith(), signInWith()

	stranger := newClient(t)
	resp, err := stranger.Get(issuer + "/end_session?id_token_hint=" + url.QueryEscape(laptop.IDToken))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if _, err := rp.RefreshTokens[*oidc.IDTokenClaims](ctx, relying, laptop.RefreshToken, "", ""); err == nil {
		t.Error("the hinted session's refresh token should be revoked")
	}
	if _, err := rp.RefreshTokens[*oidc.IDTokenClaims](ctx, relying, phone.RefreshToken, "", ""); err != nil {
		t.Errorf("another session's refresh token must survive: %v", err)
	}
}
