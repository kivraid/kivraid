package ldap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jimlambrt/gldap"

	"github.com/kivraid/kivraid/internal/secrets"
	"github.com/kivraid/kivraid/internal/sources/local"
	"github.com/kivraid/kivraid/internal/store"
	"github.com/kivraid/kivraid/internal/store/sqlcgen"
	"github.com/kivraid/kivraid/internal/store/storetest"
)

const (
	testBaseDN     = "dc=example,dc=org"
	testServiceDN  = "cn=kivraid," + testBaseDN
	testServicePW  = "svc-secret"
	testAliceDN    = "uid=alice,ou=people," + testBaseDN
	testAlicePW    = "alice-pass"
	testBobDN      = "uid=bob,ou=people," + testBaseDN
	testBobPW      = "bob-pass"
	testSealSecret = "0123456789abcdef0123456789abcdef"
	// JPEG magic bytes so content-type sniffing yields image/jpeg.
	testAlicePhoto = "\xff\xd8\xff\xe0fake-jpeg-data"
)

// fakeDirectory is the mutable part of the fake directory: each user's
// entryUUID, and the users removed from it.
type fakeDirectory struct {
	mu    sync.Mutex
	uuids map[string]string
	gone  map[string]bool
}

func newFakeDirectory() *fakeDirectory {
	return &fakeDirectory{
		uuids: map[string]string{"alice": "uuid-alice-1", "bob": "uuid-bob-1"},
		gone:  map[string]bool{},
	}
}

// entry returns username's entryUUID, or false when the user was removed.
func (d *fakeDirectory) entry(username string) (string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.uuids[username], !d.gone[username]
}

func (d *fakeDirectory) set(username, uuid string, gone bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.uuids[username], d.gone[username] = uuid, gone
}

// startFakeDirectoryWith runs an in-process LDAP server that mimics a small
// OpenLDAP tree: a service account, two users and two groups, with the user
// entries of dir.
func startFakeDirectoryWith(t *testing.T, dir *fakeDirectory) string {
	t.Helper()

	// Reserve a free port; gldap needs an explicit address.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	server, err := gldap.NewServer()
	if err != nil {
		t.Fatal(err)
	}

	mux, err := gldap.NewMux()
	if err != nil {
		t.Fatal(err)
	}
	// boundDNs tracks which DN each connection is bound as, so the
	// password-modify handler can require a user bind.
	var mu sync.Mutex
	boundDNs := map[int]string{}
	mux.Bind(func(w *gldap.ResponseWriter, r *gldap.Request) {
		resp := r.NewBindResponse(gldap.WithResponseCode(gldap.ResultInvalidCredentials))
		defer func() { w.Write(resp) }()
		m, err := r.GetSimpleBindMessage()
		if err != nil {
			return
		}
		creds := map[string]string{
			testServiceDN: testServicePW,
			testAliceDN:   testAlicePW,
			testBobDN:     testBobPW,
		}
		if pw, ok := creds[m.UserName]; ok && pw == string(m.Password) && pw != "" {
			resp.SetResultCode(gldap.ResultSuccess)
			mu.Lock()
			boundDNs[r.ConnectionID()] = m.UserName
			mu.Unlock()
		}
	})
	mux.ExtendedOperation(func(w *gldap.ResponseWriter, r *gldap.Request) {
		resp := r.NewExtendedResponse(gldap.WithResponseCode(gldap.ResultUnwillingToPerform))
		mu.Lock()
		dn := boundDNs[r.ConnectionID()]
		mu.Unlock()
		if dn == testAliceDN || dn == testBobDN {
			resp.SetResultCode(gldap.ResultSuccess)
		}
		w.Write(resp)
	}, gldap.ExtendedOperationPasswordModify)
	mux.Search(func(w *gldap.ResponseWriter, r *gldap.Request) {
		m, err := r.GetSearchMessage()
		if err != nil {
			w.Write(r.NewSearchDoneResponse())
			return
		}
		users := map[string]map[string][]string{
			"alice": {
				"uid":       {"alice"},
				"mail":      {"Alice@example.org"},
				"cn":        {"Alice Directory"},
				"jpegPhoto": {testAlicePhoto},
			},
			"bob": {
				"uid":  {"bob"},
				"mail": {"bob@example.org"},
				"cn":   {"Bob Directory"},
			},
		}
		for username, attrs := range users {
			uuid, present := dir.entry(username)
			if !present {
				continue
			}
			attrs["entryUUID"] = []string{uuid}
			// Exact lookup (login/test) or wildcard enumeration (SyncAll).
			if m.Filter == fmt.Sprintf("(&(objectClass=person)(uid=%s))", username) ||
				m.Filter == "(&(objectClass=person)(uid=*))" {
				w.Write(r.NewSearchResponseEntry(
					fmt.Sprintf("uid=%s,ou=people,%s", username, testBaseDN),
					gldap.WithAttributes(attrs),
				))
			}
		}
		if strings.Contains(m.Filter, "member="+testAliceDN) {
			for _, g := range []string{"infra", "dev"} {
				w.Write(r.NewSearchResponseEntry(
					fmt.Sprintf("cn=%s,ou=groups,%s", g, testBaseDN),
					gldap.WithAttributes(map[string][]string{"cn": {g}}),
				))
			}
		}
		// posixGroup membership is by username, not DN.
		if strings.Contains(m.Filter, "memberUid=alice") {
			w.Write(r.NewSearchResponseEntry(
				"cn=unix-users,ou=groups,"+testBaseDN,
				gldap.WithAttributes(map[string][]string{"cn": {"unix-users"}}),
			))
		}
		w.Write(r.NewSearchDoneResponse(gldap.WithResponseCode(gldap.ResultSuccess)))
	})
	if err := server.Router(mux); err != nil {
		t.Fatal(err)
	}

	go server.Run(addr)
	t.Cleanup(func() { server.Stop() })

	// Wait until the server accepts connections.
	for range 100 {
		conn, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if err == nil {
			conn.Close()
			return addr
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("fake LDAP server did not start on %s", addr)
	return ""
}

func newTestManager(t *testing.T) (*Manager, *store.Store) {
	t.Helper()
	return newTestManagerWith(t, newFakeDirectory())
}

// newTestManagerWith is newTestManager against the user entries of dir.
func newTestManagerWith(t *testing.T, dir *fakeDirectory) (*Manager, *store.Store) {
	t.Helper()
	ctx := context.Background()
	addr := startFakeDirectoryWith(t, dir)

	st := storetest.Open(t)

	sealKey := secrets.DeriveKey(testSealSecret, "ldap-bind-passwords")
	sealed, err := secrets.Seal(sealKey, []byte(testServicePW))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := st.CreateLdapSource(ctx, sqlcgen.CreateLdapSourceParams{
		ID: "src1", Name: "Test Directory", Url: "ldap://" + addr,
		BindDn: testServiceDN, BindPasswordEnc: sealed, BaseDn: testBaseDN,
		UserFilter:   "(&(objectClass=person)(uid={username}))",
		UsernameAttr: "uid", EmailAttr: "mail", NameAttr: "cn", PhotoAttr: "jpegPhoto",
		GroupFilter: "(&(objectClass=groupOfNames)(member={dn}))", GroupNameAttr: "cn",
		PasswordWriteback: true,
		Enabled:           true, Position: 0, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	return NewManager(st, sealKey, log), st
}

func TestAuthenticateCreatesShadowUser(t *testing.T) {
	m, st := newTestManager(t)
	ctx := context.Background()

	user, err := m.Authenticate(ctx, "alice", testAlicePW)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if user.Source != "ldap" || user.PasswordHash != nil {
		t.Fatalf("shadow user malformed: source=%q hash=%v", user.Source, user.PasswordHash)
	}
	if user.Email != "alice@example.org" || user.Name != "Alice Directory" {
		t.Errorf("profile not mirrored: %q %q", user.Email, user.Name)
	}
	if user.LdapDn == nil || *user.LdapDn != testAliceDN {
		t.Errorf("ldap_dn not recorded: %v", user.LdapDn)
	}

	groups, err := st.ListUserGroups(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, len(groups))
	for i, g := range groups {
		names[i] = g.Name
	}
	if len(names) != 2 || names[0] != "dev" || names[1] != "infra" {
		t.Errorf("groups not synced: %v", names)
	}

	// Second login reuses the shadow row instead of duplicating it.
	again, err := m.Authenticate(ctx, "alice", testAlicePW)
	if err != nil {
		t.Fatalf("second authenticate: %v", err)
	}
	if again.ID != user.ID {
		t.Fatalf("shadow user duplicated: %s != %s", again.ID, user.ID)
	}
}

func TestAuthenticateRejectsBadPassword(t *testing.T) {
	m, _ := newTestManager(t)
	ctx := context.Background()

	if _, err := m.Authenticate(ctx, "alice", "wrong"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("want ErrBadCredentials, got %v", err)
	}
	if _, err := m.Authenticate(ctx, "nobody", "whatever"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("unknown user: want ErrBadCredentials, got %v", err)
	}
	if _, err := m.Authenticate(ctx, "alice", ""); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("empty password: want ErrBadCredentials, got %v", err)
	}
}

func TestChangePasswordWriteback(t *testing.T) {
	m, st := newTestManager(t)
	ctx := context.Background()

	user, err := m.Authenticate(ctx, "alice", testAlicePW)
	if err != nil {
		t.Fatal(err)
	}

	// Wrong current password: the user bind fails, nothing is written.
	if err := m.ChangePassword(ctx, user, "wrong", "brand-new-pass"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("wrong current: want ErrBadCredentials, got %v", err)
	}

	// Correct current password: RFC 3062 password modify succeeds.
	if err := m.ChangePassword(ctx, user, testAlicePW, "brand-new-pass"); err != nil {
		t.Fatalf("change password: %v", err)
	}

	// Write-back disabled on the source: refused before contacting LDAP.
	if _, err := st.DB.Exec(`UPDATE ldap_sources SET password_writeback = FALSE`); err != nil {
		t.Fatal(err)
	}
	if err := m.ChangePassword(ctx, user, testAlicePW, "another-pass"); !errors.Is(err, ErrWritebackDisabled) {
		t.Fatalf("want ErrWritebackDisabled, got %v", err)
	}
}

// recordingProxy relays TCP connections to addr and records what clients
// send: gldap does not expose the value of extended operations.
type recordingProxy struct {
	mu   sync.Mutex
	sent bytes.Buffer
}

func (p *recordingProxy) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sent.Write(b)
}

func (p *recordingProxy) contains(b []byte) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return bytes.Contains(p.sent.Bytes(), b)
}

// startRecordingProxy returns the proxy and the address it listens on.
func startRecordingProxy(t *testing.T, addr string) (*recordingProxy, string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	p := &recordingProxy{}
	go func() {
		for {
			client, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer client.Close()
				server, err := net.Dial("tcp", addr)
				if err != nil {
					return
				}
				defer server.Close()
				go func() {
					_, _ = io.Copy(client, server)
					client.Close()
				}()
				// Record before relaying, so that a request is always
				// recorded by the time its response arrives.
				_, _ = io.Copy(server, io.TeeReader(client, p))
			}()
		}
	}()
	return p, l.Addr().String()
}

// LLDAP refuses a Password Modify request without a user identity, although
// RFC 3062 makes it optional.
func TestChangePasswordNamesTheUser(t *testing.T) {
	m, st := newTestManager(t)
	ctx := context.Background()

	user, err := m.Authenticate(ctx, "alice", testAlicePW)
	if err != nil {
		t.Fatal(err)
	}
	src, err := st.GetLdapSource(ctx, "src1")
	if err != nil {
		t.Fatal(err)
	}
	proxy, addr := startRecordingProxy(t, strings.TrimPrefix(src.Url, "ldap://"))
	if _, err := st.DB.Exec(`UPDATE ldap_sources SET url = 'ldap://` + addr + `'`); err != nil {
		t.Fatal(err)
	}

	if err := m.ChangePassword(ctx, user, testAlicePW, "brand-new-pass"); err != nil {
		t.Fatalf("change password: %v", err)
	}
	// userIdentity is the [0] element of the request value. The DN in the
	// bind request is a plain OCTET STRING (0x04), so it cannot match.
	identity := append([]byte{0x80, byte(len(testAliceDN))}, testAliceDN...)
	if !proxy.contains(identity) {
		t.Error("password modify request does not carry the user's DN")
	}
}

func TestPhotoMirroredFromDirectory(t *testing.T) {
	m, _ := newTestManager(t)
	user, err := m.Authenticate(context.Background(), "alice", testAlicePW)
	if err != nil {
		t.Fatal(err)
	}
	if string(user.Photo) != testAlicePhoto {
		t.Fatal("photo not mirrored from the directory")
	}
	if user.PhotoMime == nil || *user.PhotoMime != "image/jpeg" {
		t.Fatalf("photo mime: got %v", user.PhotoMime)
	}
}

func TestPosixGroupMembership(t *testing.T) {
	m, st := newTestManager(t)
	ctx := context.Background()

	// Combined filter covering both membership models.
	if _, err := st.DB.Exec(`UPDATE ldap_sources SET group_filter = $1`,
		"(|(&(objectClass=groupOfNames)(member={dn}))(&(objectClass=posixGroup)(memberUid={username})))"); err != nil {
		t.Fatal(err)
	}

	user, err := m.Authenticate(ctx, "alice", testAlicePW)
	if err != nil {
		t.Fatal(err)
	}
	groups, err := st.ListUserGroups(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, len(groups))
	for i, g := range groups {
		names[i] = g.Name
	}
	if len(names) != 3 || names[0] != "dev" || names[1] != "infra" || names[2] != "unix-users" {
		t.Fatalf("posix group not synced: %v", names)
	}
}

func TestAnonymousBind(t *testing.T) {
	m, st := newTestManager(t)
	ctx := context.Background()

	if _, err := st.DB.Exec(`UPDATE ldap_sources SET bind_dn = ''`); err != nil {
		t.Fatal(err)
	}

	// Lookups run anonymously; the user bind still verifies the password.
	if _, err := m.Authenticate(ctx, "alice", testAlicePW); err != nil {
		t.Fatalf("anonymous-bind authenticate: %v", err)
	}
	if _, err := m.Authenticate(ctx, "alice", "wrong"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("want ErrBadCredentials, got %v", err)
	}
	// Write-back is unaffected: it binds as the user.
	user, _ := m.Authenticate(ctx, "alice", testAlicePW)
	if err := m.ChangePassword(ctx, user, testAlicePW, "another-pass-42"); err != nil {
		t.Fatalf("write-back with anonymous source bind: %v", err)
	}
}

func TestSyncPreservesLocalGroupMemberships(t *testing.T) {
	m, st := newTestManager(t)
	ctx := context.Background()

	user, err := m.Authenticate(ctx, "alice", testAlicePW)
	if err != nil {
		t.Fatal(err)
	}

	// An admin puts alice in a local group between two logins.
	local, err := st.CreateGroup(ctx, sqlcgen.CreateGroupParams{
		ID: "glocal", Name: "handpicked", Source: "local", CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddUserGroup(ctx, sqlcgen.AddUserGroupParams{UserID: user.ID, GroupID: local.ID}); err != nil {
		t.Fatal(err)
	}

	// The next directory login must not wipe the local membership.
	if _, err := m.Authenticate(ctx, "alice", testAlicePW); err != nil {
		t.Fatal(err)
	}
	groups, err := st.ListUserGroups(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, len(groups))
	for i, g := range groups {
		names[i] = g.Name
	}
	if len(names) != 3 || names[0] != "dev" || names[1] != "handpicked" || names[2] != "infra" {
		t.Fatalf("local membership lost after sync: %v", names)
	}
}

func TestSyncAll(t *testing.T) {
	m, st := newTestManager(t)
	ctx := context.Background()
	src, err := st.GetLdapSource(ctx, "src1")
	if err != nil {
		t.Fatal(err)
	}

	// First run imports the whole directory.
	res, err := m.SyncAll(ctx, src)
	if err != nil {
		t.Fatal(err)
	}
	if res.Created != 2 || res.Updated != 0 || res.Skipped != 0 || res.Missing != 0 {
		t.Fatalf("first sync: %+v", res)
	}
	alice, err := st.GetUserByUsername(ctx, "alice")
	if err != nil || alice.Source != "ldap" {
		t.Fatalf("alice not imported: %v", err)
	}
	groups, _ := st.ListUserGroups(ctx, alice.ID)
	if len(groups) != 2 {
		t.Fatalf("alice's groups not imported: %v", groups)
	}
	if string(alice.Photo) != testAlicePhoto {
		t.Fatal("alice's photo not imported")
	}

	// Second run refreshes.
	res, err = m.SyncAll(ctx, src)
	if err != nil {
		t.Fatal(err)
	}
	if res.Created != 0 || res.Updated != 2 {
		t.Fatalf("second sync: %+v", res)
	}

	// A shadow user the directory no longer returns is reported missing,
	// and a username collision is skipped, never hijacked.
	now := time.Now().UTC()
	srcID := "src1"
	if _, err := st.CreateUser(ctx, sqlcgen.CreateUserParams{
		ID: "ghost", Username: "ghost", Email: "ghost@example.org", Name: "Ghost",
		Source: "ldap", LdapSourceID: &srcID, Active: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.Exec(`UPDATE users SET source = 'local' WHERE username = 'bob'`); err != nil {
		t.Fatal(err)
	}
	res, err = m.SyncAll(ctx, src)
	if err != nil {
		t.Fatal(err)
	}
	if res.Missing != 1 || res.Skipped != 1 || res.Updated != 1 {
		t.Fatalf("third sync: %+v", res)
	}
}

func TestAuthenticateDeniesUsernameCollision(t *testing.T) {
	m, st := newTestManager(t)
	ctx := context.Background()

	// A local account already owns the username "bob".
	if _, err := local.NewSource(st).CreateUser(ctx,
		"bob", "bob@local.test", "Local Bob", "local-pass", false); err != nil {
		t.Fatal(err)
	}

	// Directory bob authenticates fine against LDAP, but must be denied to
	// avoid shadowing the local identity.
	if _, err := m.Authenticate(ctx, "bob", testBobPW); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("want ErrBadCredentials on collision, got %v", err)
	}
}

// A photo attribute holding something other than an image (here HTML that
// would run if served from Kivraid's origin) is dropped, not stored.
func TestPhotoRejectsNonImages(t *testing.T) {
	m, st := newTestManager(t)
	ctx := context.Background()
	src, err := st.GetLdapSource(ctx, "src1")
	if err != nil {
		t.Fatal(err)
	}
	entry := &Entry{
		DN: "uid=eve," + testBaseDN, Username: "eve", Email: "eve@example.com", Name: "Eve",
		Photo: []byte("<html><script>alert(document.cookie)</script></html>"),
	}
	user, err := m.upsertShadowUser(ctx, src, entry)
	if err != nil {
		t.Fatal(err)
	}
	if len(user.Photo) != 0 || user.PhotoMime != nil {
		t.Fatalf("HTML photo kept: mime %v", user.PhotoMime)
	}
	row, err := st.GetUserPhoto(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(row.Photo) != 0 || row.PhotoMime != nil {
		t.Fatalf("HTML photo stored: mime %v", row.PhotoMime)
	}
}
