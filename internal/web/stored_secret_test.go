package web

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kivraid/kivraid/internal/broker"
	"github.com/kivraid/kivraid/internal/secrets"
	"github.com/kivraid/kivraid/internal/sources/local"
	"github.com/kivraid/kivraid/internal/store/storetest"
)

// listener records the bytes every client sends it, then hangs up: a
// stand-in for a server that captures credentials.
type listener struct {
	addr string
	mu   sync.Mutex
	got  bytes.Buffer
}

func startListener(t *testing.T) *listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	rec := &listener{addr: l.Addr().String()}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				b, _ := io.ReadAll(io.LimitReader(conn, 4096))
				rec.mu.Lock()
				rec.got.Write(b)
				rec.mu.Unlock()
			}()
		}
	}()
	return rec
}

func (l *listener) received(secret string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Contains(l.got.String(), secret)
}

// postStatus submits form and returns the status and body.
func postStatus(t *testing.T, c *http.Client, u string, form url.Values) (int, string) {
	t.Helper()
	resp, err := c.PostForm(u, form)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// The stored LDAP bind password is only reused with the server and
// transport it was entered for: an admin cannot point the form at another
// host and have the server bind there with it.
func TestLdapStoredPasswordStaysWithItsServer(t *testing.T) {
	ts, st, c, csrf := adminClient(t)
	const pw = "s3cr3t-bind-pw"
	home, other := startListener(t), startListener(t)

	form := func(u, bindDN, password string) url.Values {
		return url.Values{
			"_csrf": {csrf}, "name": {"Directory"}, "url": {u},
			"bind_dn": {bindDN}, "bind_password": {password},
			"base_dn": {"dc=example,dc=com"}, "user_filter": {"(uid={username})"},
		}
	}
	homeURL, otherURL := "ldap://"+home.addr, "ldap://"+other.addr
	if code, _ := postStatus(t, c, ts.URL+"/admin/ldap", form(homeURL, "cn=svc", pw)); code != http.StatusSeeOther {
		t.Fatalf("create: want 303, got %d", code)
	}
	sources, err := st.ListLdapSources(context.Background())
	if err != nil || len(sources) != 1 {
		t.Fatalf("sources: %v, %v", sources, err)
	}
	base := ts.URL + "/admin/ldap/" + sources[0].ID

	// Same server: the stored password is used.
	postStatus(t, c, base+"/test", form(homeURL, "cn=svc", ""))
	if !home.received(pw) {
		t.Fatal("a test against the saved server should bind with the saved password")
	}

	// Another server, TLS downgrades: refused, nothing sent.
	if _, body := postStatus(t, c, base+"/test", form(otherURL, "cn=svc", "")); !strings.Contains(body, "Enter the bind password again") {
		t.Error("a test against another server should ask for the password")
	}
	if code, _ := postStatus(t, c, base, form(otherURL, "cn=svc", "")); code != http.StatusUnprocessableEntity {
		t.Errorf("saving another server without the password: want 422, got %d", code)
	}
	skip := form(homeURL, "cn=svc", "")
	skip.Set("skip_tls_verify", "on")
	if code, _ := postStatus(t, c, base, skip); code != http.StatusUnprocessableEntity {
		t.Errorf("turning certificate verification off without the password: want 422, got %d", code)
	}

	// Detour through an anonymous configuration: moving it forgets the
	// password, so setting the bind DN back does not bring it along.
	if code, _ := postStatus(t, c, base, form(otherURL, "", "")); code != http.StatusSeeOther {
		t.Fatalf("anonymous source on another server: want 303, got %d", code)
	}
	postStatus(t, c, base, form(otherURL, "cn=svc", ""))
	postStatus(t, c, base+"/test", form(otherURL, "cn=svc", ""))
	if other.received(pw) {
		t.Error("the saved bind password reached another server")
	}
}

// The stored SMTP password is only reused with the host, port and
// encryption it was entered for.
func TestSMTPStoredPasswordStaysWithItsServer(t *testing.T) {
	ts, _, c, csrf := adminClient(t)
	const pw = "s3cr3t-smtp-pw"
	home, other := startFakeSMTP(t), startListener(t)
	hostPort := func(addr string) (string, string) {
		h, p, _ := net.SplitHostPort(addr)
		return h, p
	}
	form := func(addr, password string) url.Values {
		h, p := hostPort(addr)
		return url.Values{
			"_csrf": {csrf}, "host": {h}, "port": {p}, "encryption": {"none"},
			"username": {"mailer"}, "password": {password},
			"from_address": {"idp@example.com"}, "test_to": {"root@example.com"},
		}
	}
	if code, _ := postStatus(t, c, ts.URL+"/admin/settings/email", form(home.addr, pw)); code != http.StatusSeeOther {
		t.Fatalf("save: want 303, got %d", code)
	}
	if code, body := postStatus(t, c, ts.URL+"/admin/settings/email/test", form(other.addr, "")); code != http.StatusUnprocessableEntity ||
		!strings.Contains(body, "Enter the password again") {
		t.Errorf("a test against another server: want 422 asking for the password, got %d", code)
	}
	if code, _ := postStatus(t, c, ts.URL+"/admin/settings/email", form(other.addr, "")); code != http.StatusUnprocessableEntity {
		t.Errorf("saving another server without the password: want 422, got %d", code)
	}
	// Unchanged server: saving without retyping the password still works.
	if code, _ := postStatus(t, c, ts.URL+"/admin/settings/email", form(home.addr, "")); code != http.StatusSeeOther {
		t.Errorf("saving the same server without the password: want 303, got %d", code)
	}
}

// The stored client secret of an upstream provider is only reused with the
// issuer it was entered for.
func TestProviderSecretStaysWithItsIssuer(t *testing.T) {
	st := storetest.Open(t)
	ts := newServerForStore(t, st, nil, func(d *Deps) {
		d.Broker = broker.NewManager(st, secrets.DeriveKey(d.Config.SecretKey, "upstream-secrets"),
			secrets.DeriveKey(d.Config.SecretKey, "upstream-cookie-hash"),
			secrets.DeriveKey(d.Config.SecretKey, "upstream-cookie-enc"), d.Config.BaseURL)
	})
	if _, err := local.NewSource(st).CreateUser(context.Background(),
		"root", "root@example.com", "Root", "root-pass-123", true); err != nil {
		t.Fatal(err)
	}
	c := newClient(t)
	login(t, c, ts.URL, "root", "root-pass-123")
	csrf := fetchCSRFFromPage(t, c, ts.URL+"/admin/providers")
	form := func(issuer, secret string) url.Values {
		return url.Values{
			"_csrf": {csrf}, "name": {"Corp"}, "issuer": {issuer},
			"client_id": {"kivraid"}, "client_secret": {secret}, "scopes": {"openid email profile"},
		}
	}
	if code, _ := postStatus(t, c, ts.URL+"/admin/providers", form("https://sso.example.com", "s3cr3t")); code != http.StatusSeeOther {
		t.Fatalf("create: want 303, got %d", code)
	}
	providers, err := st.ListUpstreamProviders(context.Background())
	if err != nil || len(providers) != 1 {
		t.Fatalf("providers: %v, %v", providers, err)
	}
	base := ts.URL + "/admin/providers/" + providers[0].ID
	if code, _ := postStatus(t, c, base, form("https://evil.example.net", "")); code != http.StatusUnprocessableEntity {
		t.Errorf("another issuer without the secret: want 422, got %d", code)
	}
	if code, _ := postStatus(t, c, base, form("https://sso.example.com/", "")); code != http.StatusSeeOther {
		t.Errorf("same issuer without the secret: want 303, got %d", code)
	}
	if code, _ := postStatus(t, c, base, form("https://new-sso.example.com", "n3w-s3cr3t")); code != http.StatusSeeOther {
		t.Errorf("another issuer with a new secret: want 303, got %d", code)
	}
}
