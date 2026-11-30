package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/kivraid/kivraid/internal/sources/local"
	"github.com/kivraid/kivraid/internal/store"
	"github.com/kivraid/kivraid/internal/store/storetest"
)

// setClientAlg sets the test client's id_token_signed_response_alg.
func setClientAlg(t *testing.T, st *store.Store, alg string) {
	t.Helper()
	if _, err := st.DB.Exec(`UPDATE providers SET id_token_signed_response_alg = $1 WHERE id = 'prov1'`, alg); err != nil {
		t.Fatal(err)
	}
}

func fetchJWKS(t *testing.T, issuer string) jose.JSONWebKeySet {
	t.Helper()
	resp, err := http.Get(issuer + "/keys")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var jwks jose.JSONWebKeySet
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		t.Fatal(err)
	}
	return jwks
}

// jwksAlgs counts the published keys per algorithm.
func jwksAlgs(t *testing.T, issuer string) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, k := range fetchJWKS(t, issuer).Keys {
		out[k.Algorithm]++
	}
	return out
}

// tokenAlg returns the algorithm in a JWT's JOSE header, after checking
// that its kid is published in the issuer's JWKS and that the signature
// verifies with that key.
func tokenAlg(t *testing.T, issuer, raw string) string {
	t.Helper()
	jws, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.ES256, jose.RS256})
	if err != nil {
		t.Fatalf("parse token: %v", err)
	}
	hdr := jws.Signatures[0].Header
	jwks := fetchJWKS(t, issuer)
	keys := jwks.Key(hdr.KeyID)
	if hdr.KeyID == "" || len(keys) == 0 {
		t.Fatalf("token kid %q is not in /keys", hdr.KeyID)
	}
	if keys[0].Algorithm != hdr.Algorithm {
		t.Fatalf("kid %q: JWKS says %s, header says %s", hdr.KeyID, keys[0].Algorithm, hdr.Algorithm)
	}
	if _, err := jws.Verify(keys[0]); err != nil {
		t.Fatalf("signature does not verify against /keys: %v", err)
	}
	return hdr.Algorithm
}

func discoveryAlgs(t *testing.T, issuer string) []string {
	t.Helper()
	resp, err := http.Get(issuer + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var disco oidc.DiscoveryConfiguration
	if err := json.NewDecoder(resp.Body).Decode(&disco); err != nil {
		t.Fatal(err)
	}
	return disco.IDTokenSigningAlgValuesSupported
}

// An application set to RS256 gets RS256 ID tokens, on the code grant and
// on refresh, while the instance stays on ES256; switching it back applies
// to its next token, without a restart.
func TestIDTokenAlgorithmPerClient(t *testing.T) {
	issuer, st := startIssuer(t, false)
	ctx := context.Background()

	if got := discoveryAlgs(t, issuer); !slices.Equal(got, []string{"ES256", "RS256"}) {
		t.Fatalf("id_token_signing_alg_values_supported: %v", got)
	}

	relying, err := rp.NewRelyingPartyOIDC(ctx, issuer, testClientID, testClientSecret,
		testRedirectURI, []string{"openid", "profile", "offline_access"})
	if err != nil {
		t.Fatal(err)
	}

	// No setting: the instance algorithm.
	tokens, err := rp.CodeExchange[*oidc.IDTokenClaims](ctx, browseAuthFlow(t, rp.AuthURL("teststate", relying)), relying)
	if err != nil {
		t.Fatalf("code exchange: %v", err)
	}
	if got := tokenAlg(t, issuer, tokens.IDToken); got != "ES256" {
		t.Fatalf("default client: want ES256, got %s", got)
	}

	// RS256 for this application only.
	setClientAlg(t, st, "RS256")
	tokens, err = rp.CodeExchange[*oidc.IDTokenClaims](ctx, browseAuthFlow(t, rp.AuthURL("teststate", relying)), relying)
	if err != nil {
		t.Fatalf("code exchange: %v", err)
	}
	if got := tokenAlg(t, issuer, tokens.IDToken); got != "RS256" {
		t.Fatalf("RS256 client, code grant: got %s", got)
	}
	refreshed, err := rp.RefreshTokens[*oidc.IDTokenClaims](ctx, relying, tokens.RefreshToken, "", "")
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if got := tokenAlg(t, issuer, refreshed.IDToken); got != "RS256" {
		t.Fatalf("RS256 client, refresh grant: got %s", got)
	}
	if got := jwksAlgs(t, issuer); got["ES256"] != 1 || got["RS256"] != 1 {
		t.Fatalf("/keys: want one key per algorithm, got %v", got)
	}

	// Back to the instance default: the next token is ES256 again.
	setClientAlg(t, st, "")
	refreshed, err = rp.RefreshTokens[*oidc.IDTokenClaims](ctx, relying, refreshed.RefreshToken, "", "")
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if got := tokenAlg(t, issuer, refreshed.IDToken); got != "ES256" {
		t.Fatalf("after switching back: got %s", got)
	}
}

// The reverse case: an RS256 instance with an ES256 public client, which
// authenticates with PKCE and its client_id in the form body.
func TestIDTokenAlgorithmPerClientReverse(t *testing.T) {
	issuer, st := startIssuerAlg(t, true, "rs256")
	if got := discoveryAlgs(t, issuer); !slices.Equal(got, []string{"RS256", "ES256"}) {
		t.Fatalf("id_token_signing_alg_values_supported: %v", got)
	}
	if got := jwksAlgs(t, issuer); got["RS256"] != 1 || got["ES256"] != 0 {
		t.Fatalf("/keys before any ES256 client: %v", got)
	}
	setClientAlg(t, st, "ES256")

	raw := make([]byte, 32)
	rand.Read(raw)
	verifier := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(verifier))
	authURL := issuer + "/authorize?" + url.Values{
		"client_id":             {testClientID},
		"redirect_uri":          {testRedirectURI},
		"response_type":         {"code"},
		"scope":                 {"openid profile offline_access"},
		"state":                 {"teststate"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
	}.Encode()

	exchange := func(form url.Values) (idToken, refreshToken string) {
		t.Helper()
		form.Set("client_id", testClientID)
		resp, err := http.PostForm(issuer+"/oauth/token", form)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("token endpoint: %d: %s", resp.StatusCode, body)
		}
		var out struct {
			IDToken      string `json:"id_token"`
			RefreshToken string `json:"refresh_token"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		return out.IDToken, out.RefreshToken
	}

	idToken, refresh := exchange(url.Values{
		"grant_type": {"authorization_code"}, "code": {browseAuthFlow(t, authURL)},
		"redirect_uri": {testRedirectURI}, "code_verifier": {verifier},
	})
	if got := tokenAlg(t, issuer, idToken); got != "ES256" {
		t.Fatalf("ES256 client on an RS256 instance: got %s", got)
	}
	if refresh == "" {
		t.Fatal("no refresh token")
	}
	idToken, _ = exchange(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}})
	if got := tokenAlg(t, issuer, idToken); got != "ES256" {
		t.Fatalf("ES256 client, refresh grant: got %s", got)
	}
	if got := jwksAlgs(t, issuer); got["RS256"] != 1 || got["ES256"] != 1 {
		t.Fatalf("/keys: %v", got)
	}
}

// Logout tokens are signed like the application's ID tokens.
func TestBackchannelLogoutTokenFollowsClientAlgorithm(t *testing.T) {
	issuer, st := startIssuer(t, false)
	setClientAlg(t, st, "RS256")
	uri, received := logoutReceiver(t)
	setBackchannelURI(t, st, uri)

	browser := newClient(t)
	signIn(t, issuer, browser)
	csrf := fetchCSRFFromPage(t, browser, issuer+"/profile")
	out, err := browser.PostForm(issuer+"/logout", url.Values{"_csrf": {csrf}})
	if err != nil {
		t.Fatal(err)
	}
	out.Body.Close()
	raw := awaitLogoutToken(t, received)
	verifyLogoutToken(t, issuer, raw)
	if got := tokenAlg(t, issuer, raw); got != "RS256" {
		t.Fatalf("logout token for an RS256 client: got %s", got)
	}
}

// The application page saves the setting, publishes the key of the chosen
// algorithm right away, and refuses unsupported values.
func TestIDTokenAlgorithmForm(t *testing.T) {
	st := storetest.Open(t)
	ts := newServerForStore(t, st, nil)
	ctx := context.Background()
	if _, err := local.NewSource(st).CreateUser(ctx, "root", "root@example.com", "Root", "root-pass-123", true); err != nil {
		t.Fatal(err)
	}
	c := newClient(t)
	login(t, c, ts.URL, "root", "root-pass-123")
	csrf := fetchCSRFFromPage(t, c, ts.URL+"/admin/applications")

	form := url.Values{
		"_csrf": {csrf}, "name": {"Rancher"}, "client_type": {"confidential"},
		"redirect_uris": {"https://rancher.example.com/verify-auth"},
	}
	resp, err := c.PostForm(ts.URL+"/admin/applications", form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	var appID, alg string
	if err := st.DB.QueryRowContext(ctx, `SELECT a.id, p.id_token_signed_response_alg FROM applications a
		JOIN providers p ON p.application_id = a.id WHERE a.slug = 'rancher'`).Scan(&appID, &alg); err != nil {
		t.Fatal(err)
	}
	if alg != "" {
		t.Fatalf("new application: want the instance default, got %q", alg)
	}
	detailURL := ts.URL + "/admin/applications/" + appID
	_, page := getPage(t, c, detailURL)
	if !strings.Contains(page, "Instance default (ES256)") || !strings.Contains(page, `name="id_token_signed_response_alg"`) {
		t.Fatal("application page lacks the ID token algorithm select")
	}
	if got := jwksAlgs(t, ts.URL); got["RS256"] != 0 {
		t.Fatalf("/keys before any RS256 application: %v", got)
	}

	form.Set("slug", "rancher")
	form.Set("id_token_signed_response_alg", "rs256")
	resp, err = c.PostForm(detailURL, form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: want 303, got %d", resp.StatusCode)
	}
	if err := st.DB.QueryRowContext(ctx, `SELECT id_token_signed_response_alg FROM providers
		WHERE application_id = $1`, appID).Scan(&alg); err != nil || alg != "RS256" {
		t.Fatalf("stored algorithm: %q (err %v)", alg, err)
	}
	if got := jwksAlgs(t, ts.URL); got["RS256"] != 1 || got["ES256"] != 1 {
		t.Fatalf("/keys after choosing RS256: %v", got)
	}
	if _, page := getPage(t, c, detailURL); !strings.Contains(page, `<option value="RS256" selected>`) {
		t.Fatal("the application page should show RS256 selected")
	}

	// An unsupported value is refused and changes nothing.
	form.Set("id_token_signed_response_alg", "HS256")
	resp, err = c.PostForm(detailURL, form)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(string(body), "must be ES256 or RS256") {
		t.Fatalf("HS256: want a validation error, got %d", resp.StatusCode)
	}
	if err := st.DB.QueryRowContext(ctx, `SELECT id_token_signed_response_alg FROM providers
		WHERE application_id = $1`, appID).Scan(&alg); err != nil || alg != "RS256" {
		t.Fatalf("after a refused value: %q (err %v)", alg, err)
	}
}
