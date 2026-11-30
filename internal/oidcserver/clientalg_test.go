package oidcserver

import (
	"context"
	"slices"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/kivraid/kivraid/internal/secrets"
	"github.com/kivraid/kivraid/internal/store"
	"github.com/kivraid/kivraid/internal/store/sqlcgen"
	"github.com/kivraid/kivraid/internal/store/storetest"
)

func TestParseClientAlgorithm(t *testing.T) {
	ok := map[string]string{"": "", " ": "", "ES256": "ES256", "es256": "ES256", " RS256 ": "RS256", "rs256": "RS256"}
	for in, want := range ok {
		if got, valid := ParseClientAlgorithm(in); !valid || got != want {
			t.Errorf("ParseClientAlgorithm(%q) = %q, %v; want %q", in, got, valid, want)
		}
	}
	for _, in := range []string{"HS256", "none", "PS256", "ES384"} {
		if _, valid := ParseClientAlgorithm(in); valid {
			t.Errorf("ParseClientAlgorithm(%q): want invalid", in)
		}
	}
}

func newKeyTestStorage(t *testing.T, st *store.Store, alg jose.SignatureAlgorithm) *Storage {
	t.Helper()
	seal := secrets.DeriveKey("test-secret-key-test-secret-key!", "signing-keys")
	cs := secrets.DeriveKey("test-secret-key-test-secret-key!", "client-secrets")
	s, err := NewStorage(t.Context(), st, seal, cs, "https://sso.example.test", alg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// addClient registers an application whose provider asks for alg ("" for
// the instance default).
func addClient(t *testing.T, st *store.Store, clientID, alg string) {
	t.Helper()
	now := time.Now().UTC()
	app, err := st.CreateApplication(t.Context(), sqlcgen.CreateApplicationParams{
		ID: "app-" + clientID, Name: clientID, Slug: clientID, Kind: "oidc", CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateProvider(t.Context(), sqlcgen.CreateProviderParams{
		ID: "prov-" + clientID, ApplicationID: app.ID, ClientID: clientID,
		RedirectUris: `["https://app.example.test/cb"]`, PostLogoutRedirectUris: `[]`, Public: true,
		AccessTokenTtlSeconds: 300, RefreshTokenTtlSeconds: 3600, IDTokenTtlSeconds: 3600,
		IDTokenSignedResponseAlg: alg, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
}

func signingAlg(t *testing.T, s *Storage, ctx context.Context) jose.SignatureAlgorithm {
	t.Helper()
	k, err := s.SigningKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return k.SignatureAlgorithm()
}

func publishedAlgs(t *testing.T, s *Storage) map[jose.SignatureAlgorithm]int {
	t.Helper()
	keys, err := s.KeySet(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	out := map[jose.SignatureAlgorithm]int{}
	for _, k := range keys {
		out[k.Algorithm()]++
	}
	return out
}

func TestSigningKeyFollowsRequestClient(t *testing.T) {
	st := storetest.Open(t)
	addClient(t, st, "plain", "")
	s := newKeyTestStorage(t, st, jose.ES256)

	// No application asks for RS256 yet: only the instance key exists, but
	// discovery announces both algorithms, the instance one first.
	if got := publishedAlgs(t, s); got[jose.ES256] != 1 || got[jose.RS256] != 0 {
		t.Fatalf("JWKS at start: %v", got)
	}
	algs, _ := s.SignatureAlgorithms(t.Context())
	if !slices.Equal(algs, []jose.SignatureAlgorithm{jose.ES256, jose.RS256}) {
		t.Fatalf("SignatureAlgorithms: %v", algs)
	}

	// Outside a provider request (no slot), and for a client without a
	// setting, the instance key signs.
	if got := signingAlg(t, s, t.Context()); got != jose.ES256 {
		t.Fatalf("no slot: %s", got)
	}
	ctx := withClientSlot(t.Context())
	if _, err := s.GetClientByClientID(ctx, "plain"); err != nil {
		t.Fatal(err)
	}
	if got := signingAlg(t, s, ctx); got != jose.ES256 {
		t.Fatalf("client without setting: %s", got)
	}

	// An application switched to RS256 at runtime: its next token is
	// signed RS256, with a key generated on first use and published.
	if _, err := st.DB.Exec(`UPDATE providers SET id_token_signed_response_alg = 'RS256' WHERE client_id = 'plain'`); err != nil {
		t.Fatal(err)
	}
	ctx = withClientSlot(t.Context())
	c, err := s.GetClientByClientID(ctx, "plain")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.(client).IDTokenSignedResponseAlg(); got != "RS256" {
		t.Fatalf("client.IDTokenSignedResponseAlg: %q", got)
	}
	key, err := s.SigningKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if key.SignatureAlgorithm() != jose.RS256 {
		t.Fatalf("RS256 client: %s", key.SignatureAlgorithm())
	}
	keys, _ := s.KeySet(t.Context())
	if !slices.ContainsFunc(keys, func(k op.Key) bool { return k.ID() == key.ID() }) {
		t.Fatal("the RS256 key must be in the JWKS once it signs")
	}
	// An unknown client keeps the instance key; each request starts with an
	// empty slot, so nothing carries over from the previous one.
	if _, err := s.GetClientByClientID(ctx, "nope"); err == nil {
		t.Fatal("unknown client must not load")
	}
	ctx = withClientSlot(t.Context())
	_, _ = s.GetClientByClientID(ctx, "nope")
	if got := signingAlg(t, s, ctx); got != jose.ES256 {
		t.Fatalf("unknown client: %s", got)
	}

	// A restart loads the RS256 key the application uses, no new key.
	s2 := newKeyTestStorage(t, st, jose.ES256)
	if got := publishedAlgs(t, s2); got[jose.ES256] != 1 || got[jose.RS256] != 1 {
		t.Fatalf("JWKS after restart: %v", got)
	}
	if got := s2.SigningAlgorithmsInUse(); !slices.Equal(got, []string{"ES256", "RS256"}) {
		t.Fatalf("SigningAlgorithmsInUse: %v", got)
	}
}

func TestNewStoragePublishesClientAlgorithms(t *testing.T) {
	st := storetest.Open(t)
	// Instance on RS256, one application on ES256: both keys from the start.
	addClient(t, st, "es", "ES256")
	s := newKeyTestStorage(t, st, jose.RS256)
	if got := publishedAlgs(t, s); got[jose.ES256] != 1 || got[jose.RS256] != 1 {
		t.Fatalf("JWKS: %v", got)
	}
	algs, _ := s.SignatureAlgorithms(t.Context())
	if !slices.Equal(algs, []jose.SignatureAlgorithm{jose.RS256, jose.ES256}) {
		t.Fatalf("SignatureAlgorithms: %v", algs)
	}
	ctx := withClientSlot(t.Context())
	if _, err := s.GetClientByClientID(ctx, "es"); err != nil {
		t.Fatal(err)
	}
	if got := signingAlg(t, s, ctx); got != jose.ES256 {
		t.Fatalf("ES256 client on an RS256 instance: %s", got)
	}
	if err := s.EnsureSigningKey(t.Context(), "HS256"); err == nil {
		t.Fatal("EnsureSigningKey must refuse unsupported algorithms")
	}
}

// Rotation and retirement work per algorithm: the ES256 signer never
// retires the RS256 key an application signs with, and the reverse.
func TestMaintainSigningKeysPerAlgorithm(t *testing.T) {
	st := storetest.Open(t)
	addClient(t, st, "rancher", "RS256")
	s := newKeyTestStorage(t, st, jose.ES256)
	ctx := t.Context()
	es, rs := s.signers[jose.ES256], s.signers[jose.RS256]
	if es == nil || rs == nil {
		t.Fatalf("signers: %v", s.signers)
	}
	const month = 30 * 24 * time.Hour
	start := s.SigningKeyCreated()

	// Long after the grace period, with nothing superseded, nothing goes.
	if _, retired, err := s.MaintainSigningKeys(ctx, 0, start.Add(KeyRetirementGrace+time.Hour)); err != nil || retired != 0 {
		t.Fatalf("no previous keys: retired=%d err=%v", retired, err)
	}
	if got := publishedAlgs(t, s); got[jose.ES256] != 1 || got[jose.RS256] != 1 {
		t.Fatalf("JWKS: %v", got)
	}

	// Rotation replaces both signers; previous keys stay published.
	if rotated, _, err := s.MaintainSigningKeys(ctx, month, start.Add(month+time.Hour)); err != nil || !rotated {
		t.Fatalf("rotation: rotated=%v err=%v", rotated, err)
	}
	if s.signers[jose.ES256].id == es.id || s.signers[jose.RS256].id == rs.id {
		t.Fatal("both signers must be rotated")
	}
	if got := publishedAlgs(t, s); got[jose.ES256] != 2 || got[jose.RS256] != 2 {
		t.Fatalf("JWKS after rotation: %v", got)
	}

	// After the grace period, each algorithm keeps exactly its signer.
	newest := s.SigningKeyCreated()
	if _, retired, err := s.MaintainSigningKeys(ctx, month, newest.Add(KeyRetirementGrace+time.Hour)); err != nil || retired != 2 {
		t.Fatalf("retirement: retired=%d err=%v", retired, err)
	}
	if got := publishedAlgs(t, s); got[jose.ES256] != 1 || got[jose.RS256] != 1 {
		t.Fatalf("JWKS after retirement: %v", got)
	}
}
