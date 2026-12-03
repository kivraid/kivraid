package web

import (
	"context"
	"testing"
	"time"

	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/kivraid/kivraid/internal/oidcserver"
	"github.com/kivraid/kivraid/internal/store/sqlcgen"
)

// A directory user's refresh token stops working once the directory no
// longer has them (here: the directory was disabled), but an unreachable
// directory does not sign anyone out (the check fails open).
func TestRefreshChecksTheDirectory(t *testing.T) {
	for _, tc := range []struct {
		name      string
		enabled   bool
		wantFresh bool
	}{
		{"directory disabled", false, false},
		{"directory unreachable", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuer, st := startIssuer(t, false)
			ctx := context.Background()
			now := time.Now().UTC()
			if _, err := st.CreateLdapSource(ctx, sqlcgen.CreateLdapSourceParams{
				ID: "dir", Name: "dir", Url: "ldap://127.0.0.1:1", BindPasswordEnc: []byte{0},
				BaseDn: "dc=example,dc=org", UserFilter: "(uid={username})",
				UsernameAttr: "uid", EmailAttr: "mail", NameAttr: "cn", GroupNameAttr: "cn",
				Enabled: tc.enabled, CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			srcID := "dir"
			user, err := st.CreateUser(ctx, sqlcgen.CreateUserParams{
				ID: "dana", Username: "dana", Email: "dana@example.org", Name: "Dana",
				Source: "ldap", LdapSourceID: &srcID, Active: true, CreatedAt: now, UpdatedAt: now,
			})
			if err != nil {
				t.Fatal(err)
			}
			const raw = "dana-refresh-token"
			if err := st.CreateRefreshToken(ctx, sqlcgen.CreateRefreshTokenParams{
				ID: oidcserver.HashToken(raw), UserID: user.ID, ClientID: testClientID,
				Scopes: `["openid","offline_access"]`, Audience: `["` + testClientID + `"]`, Amr: `["pwd"]`,
				AuthTime: now, ExpiresAt: now.Add(time.Hour), CreatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			relying, err := rp.NewRelyingPartyOIDC(ctx, issuer, testClientID, testClientSecret,
				testRedirectURI, []string{"openid", "offline_access"})
			if err != nil {
				t.Fatal(err)
			}
			_, err = rp.RefreshTokens[*oidc.IDTokenClaims](ctx, relying, raw, "", "")
			if got := err == nil; got != tc.wantFresh {
				t.Errorf("refresh succeeded = %v, want %v (err %v)", got, tc.wantFresh, err)
			}
		})
	}
}
