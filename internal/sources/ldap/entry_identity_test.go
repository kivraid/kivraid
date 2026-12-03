package ldap

import (
	"context"
	"errors"
	"testing"

	"github.com/kivraid/kivraid/internal/sources/local"
)

// A shadow account is bound to its directory entry: once the username
// belongs to another entry (the first holder left, someone else got the
// name), the new entry cannot sign in as the old account.
func TestShadowUserBoundToDirectoryEntry(t *testing.T) {
	dir := newFakeDirectory()
	m, st := newTestManagerWith(t, dir)
	ctx := context.Background()

	user, err := m.Authenticate(ctx, "alice", testAlicePW)
	if err != nil {
		t.Fatal(err)
	}
	if user.LdapUuid == nil || *user.LdapUuid != "uuid-alice-1" {
		t.Fatalf("entry identifier: want uuid-alice-1, got %v", user.LdapUuid)
	}

	dir.set("alice", "uuid-alice-2", false)
	if _, err := m.Authenticate(ctx, "alice", testAlicePW); !errors.Is(err, ErrBadCredentials) {
		t.Errorf("another entry with the same username: want ErrBadCredentials, got %v", err)
	}
	src, err := st.GetLdapSource(ctx, "src1")
	if err != nil {
		t.Fatal(err)
	}
	if res, err := m.SyncAll(ctx, src); err != nil || res.Skipped != 1 {
		t.Errorf("sync: want the changed entry skipped, got %+v, %v", res, err)
	}
	if after, _ := st.GetUserByID(ctx, user.ID); after.LdapUuid == nil || *after.LdapUuid != "uuid-alice-1" {
		t.Errorf("the account must stay bound to its entry, got %v", after.LdapUuid)
	}
}

// Accounts created before entry identifiers were recorded are bound to
// their entry the next time it is seen.
func TestShadowUserBoundOnNextSight(t *testing.T) {
	m, st := newTestManager(t)
	ctx := context.Background()
	user, err := m.Authenticate(ctx, "alice", testAlicePW)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.Exec(`UPDATE users SET ldap_uuid = NULL WHERE id = $1`, user.ID); err != nil {
		t.Fatal(err)
	}
	if user, err = m.Authenticate(ctx, "alice", testAlicePW); err != nil {
		t.Fatal(err)
	}
	if user.LdapUuid == nil || *user.LdapUuid != "uuid-alice-1" {
		t.Errorf("entry identifier: want uuid-alice-1, got %v", user.LdapUuid)
	}
}

// StillInDirectory tells removed and replaced entries apart from present
// ones, and reports an unreachable directory as an error rather than an
// absence.
func TestStillInDirectory(t *testing.T) {
	dir := newFakeDirectory()
	m, st := newTestManagerWith(t, dir)
	ctx := context.Background()
	alice, err := m.Authenticate(ctx, "alice", testAlicePW)
	if err != nil {
		t.Fatal(err)
	}
	check := func(want bool) {
		t.Helper()
		got, err := m.StillInDirectory(ctx, alice)
		if err != nil || got != want {
			t.Errorf("StillInDirectory = %v, %v; want %v", got, err, want)
		}
	}
	check(true)
	dir.set("alice", "uuid-alice-2", false)
	check(false)
	dir.set("alice", "uuid-alice-1", true)
	check(false)

	lou, err := local.NewSource(st).CreateUser(ctx, "lou", "lou@example.com", "Lou", "lou-pass-123", false)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := m.StillInDirectory(ctx, lou); err != nil || !ok {
		t.Errorf("a local user: want true, got %v, %v", ok, err)
	}

	dir.set("alice", "uuid-alice-1", false)
	if _, err := st.DB.Exec(`UPDATE ldap_sources SET url = 'ldap://127.0.0.1:1' WHERE id = 'src1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := m.StillInDirectory(ctx, alice); err == nil {
		t.Error("an unreachable directory must be an error, not an absence")
	}
}
