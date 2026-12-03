package oidcserver

import (
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/kivraid/kivraid/internal/secrets"
	"github.com/kivraid/kivraid/internal/store/sqlcgen"
	"github.com/kivraid/kivraid/internal/store/storetest"
)

// A directory user's address is only claimed verified when their directory
// is trusted for it; a local user's carries their own verification state.
func TestEmailVerifiedClaim(t *testing.T) {
	st := storetest.Open(t)
	ctx := t.Context()
	key := "test-secret-key-test-secret-key!"
	s, err := NewStorage(ctx, st, secrets.DeriveKey(key, "signing-keys"),
		secrets.DeriveKey(key, "client-secrets"), "https://sso.example.test", jose.ES256)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	newSource := func(id string, trust bool) {
		t.Helper()
		if _, err := st.CreateLdapSource(ctx, sqlcgen.CreateLdapSourceParams{
			ID: id, Name: id, Url: "ldap://127.0.0.1:1", BindPasswordEnc: []byte{0},
			UsernameAttr: "uid", EmailAttr: "mail", NameAttr: "cn", GroupNameAttr: "cn",
			Enabled: true, CreatedAt: now, UpdatedAt: now, TrustEmail: trust,
		}); err != nil {
			t.Fatal(err)
		}
	}
	newUser := func(name, source string, ldapSource *string) string {
		t.Helper()
		u, err := st.CreateUser(ctx, sqlcgen.CreateUserParams{
			ID: name, Username: name, Email: name + "@example.com", Name: name,
			Source: source, LdapSourceID: ldapSource, Active: true, CreatedAt: now, UpdatedAt: now,
		})
		if err != nil {
			t.Fatal(err)
		}
		return u.ID
	}
	trusted, untrusted := "trusted", "untrusted"
	newSource(trusted, true)
	newSource(untrusted, false)

	for _, tc := range []struct {
		userID string
		want   bool
	}{
		{newUser("dana", "ldap", &trusted), true},
		{newUser("eve", "ldap", &untrusted), false},
		{newUser("lou", "local", nil), false},
	} {
		var ui oidc.UserInfo
		if err := s.setUserinfo(ctx, &ui, tc.userID, []string{oidc.ScopeEmail}); err != nil {
			t.Fatal(err)
		}
		if got := bool(ui.EmailVerified); got != tc.want {
			t.Errorf("%s: email_verified = %v, want %v", tc.userID, got, tc.want)
		}
	}
}
