package web

import (
	"context"
	"database/sql"
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/kivraid/kivraid/internal/sources/local"
	"github.com/kivraid/kivraid/internal/store/sqlcgen"
)

// sqlExec runs a raw statement against the test database.
type sqlExec interface {
	Exec(query string, args ...any) (sql.Result, error)
}

// impersonate makes the admin client view the instance as userID and
// returns the response status.
func impersonate(t *testing.T, c *http.Client, baseURL, csrf, userID string) int {
	t.Helper()
	resp, err := c.PostForm(baseURL+"/admin/users/"+userID+"/impersonate", url.Values{"_csrf": {csrf}})
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

// postAs submits a form (or an empty JSON body) with the client's CSRF
// token and returns the status.
func postAs(t *testing.T, c *http.Client, u, csrf string, json bool) int {
	t.Helper()
	var resp *http.Response
	var err error
	if json {
		req, _ := http.NewRequest(http.MethodPost, u, nil)
		req.Header.Set("X-CSRF-Token", csrf)
		req.Header.Set("Content-Type", "application/json")
		resp, err = c.Do(req)
	} else {
		resp, err = c.PostForm(u, url.Values{"_csrf": {csrf}, "current_password": {"x"},
			"new_password": {"another-pass-456"}, "confirm_password": {"another-pass-456"}})
	}
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

// An impersonating administrator cannot change the user's credentials:
// enrolling their own passkey or authenticator would give them a way back
// into the account after the impersonation, recorded as the user's doing.
func TestImpersonationCannotChangeCredentials(t *testing.T) {
	ts, st, admin, csrf := adminClient(t)
	bob, err := local.NewSource(st).CreateUser(context.Background(), "bob", "bob@example.com", "Bob", "bob-pass-123", false)
	if err != nil {
		t.Fatal(err)
	}
	if code := impersonate(t, admin, ts.URL, csrf, bob.ID); code != http.StatusSeeOther {
		t.Fatalf("impersonate: want 303, got %d", code)
	}
	for _, tc := range []struct {
		path string
		json bool
	}{
		{"/profile/passkeys/begin", true},
		{"/profile/passkeys/finish", true},
		{"/profile/passkeys/pk1/delete", false},
		{"/profile/mfa/begin", false},
		{"/profile/mfa/enable", false},
		{"/profile/mfa/disable", false},
		{"/profile/mfa/recovery", false},
		{"/profile/password", false},
		{passwordChangePath, false},
	} {
		if code := postAs(t, admin, ts.URL+tc.path, csrf, tc.json); code != http.StatusForbidden {
			t.Errorf("POST %s while impersonating: want 403, got %d", tc.path, code)
		}
	}
}

// Administrators cannot be impersonated, whether their rights are stored
// on the account or granted by a group.
func TestCannotImpersonateAdministrator(t *testing.T) {
	ts, st, admin, csrf := adminClient(t)
	ctx := context.Background()
	other, err := local.NewSource(st).CreateUser(ctx, "alice", "alice@example.com", "Alice", "alice-pass-123", true)
	if err != nil {
		t.Fatal(err)
	}
	if code := impersonate(t, admin, ts.URL, csrf, other.ID); code != http.StatusBadRequest {
		t.Errorf("impersonating a stored admin: want 400, got %d", code)
	}

	bob, err := local.NewSource(st).CreateUser(ctx, "bob", "bob@example.com", "Bob", "bob-pass-123", false)
	if err != nil {
		t.Fatal(err)
	}
	grp, err := st.CreateGroup(ctx, sqlcgen.CreateGroupParams{ID: "ops", Name: "ops", Source: "local", CreatedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.Exec(`UPDATE groups SET grants_admin = $1 WHERE id = $2`, true, grp.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.AddUserGroup(ctx, sqlcgen.AddUserGroupParams{UserID: bob.ID, GroupID: grp.ID}); err != nil {
		t.Fatal(err)
	}
	if code := impersonate(t, admin, ts.URL, csrf, bob.ID); code != http.StatusBadRequest {
		t.Errorf("impersonating a group-granted admin: want 400, got %d", code)
	}
	// Still the administrator's own session.
	if status, _ := getPage(t, admin, ts.URL+"/admin/users"); status != http.StatusOK {
		t.Errorf("admin console after the refused impersonations: want 200, got %d", status)
	}
}

// An impersonation ends with the administrator behind it: signing out
// everywhere, deactivating their account or removing their admin rights
// all end it.
func TestImpersonationEndsWithAdministrator(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(t *testing.T, ts string, st sqlExec, adminID string)
	}{
		{"sign out everywhere", func(t *testing.T, ts string, _ sqlExec, _ string) {
			c := newClient(t)
			login(t, c, ts, "root", "root-pass-123")
			csrf := fetchCSRFFromPage(t, c, ts+"/sessions")
			if code := postAs(t, c, ts+"/sessions/revoke-others", csrf, false); code != http.StatusSeeOther {
				t.Fatalf("revoke others: want 303, got %d", code)
			}
		}},
		{"deactivated", func(t *testing.T, _ string, st sqlExec, adminID string) {
			if _, err := st.Exec(`UPDATE users SET active = $1 WHERE id = $2`, false, adminID); err != nil {
				t.Fatal(err)
			}
		}},
		{"demoted", func(t *testing.T, _ string, st sqlExec, adminID string) {
			if _, err := st.Exec(`UPDATE users SET is_admin = $1 WHERE id = $2`, false, adminID); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, st, admin, csrf := adminClient(t)
			ctx := context.Background()
			root, err := st.GetUserByUsername(ctx, "root")
			if err != nil {
				t.Fatal(err)
			}
			bob, err := local.NewSource(st).CreateUser(ctx, "bob", "bob@example.com", "Bob", "bob-pass-123", false)
			if err != nil {
				t.Fatal(err)
			}
			if code := impersonate(t, admin, ts.URL, csrf, bob.ID); code != http.StatusSeeOther {
				t.Fatalf("impersonate: want 303, got %d", code)
			}
			if status, _ := getPage(t, admin, ts.URL+"/profile"); status != http.StatusOK {
				t.Fatalf("profile while impersonating: want 200, got %d", status)
			}

			tc.end(t, ts.URL, st.DB, root.ID)

			if status, _ := getPage(t, admin, ts.URL+"/profile"); status != http.StatusSeeOther {
				t.Errorf("the impersonation must have ended: want 303 to the login page, got %d", status)
			}
			if code := postAs(t, admin, ts.URL+"/impersonate/stop", csrf, false); code == http.StatusSeeOther {
				if status, _ := getPage(t, admin, ts.URL+"/admin/users"); status == http.StatusOK {
					t.Error("stopping the ended impersonation must not restore an admin session")
				}
			}
		})
	}
}

// An impersonated session never reaches the admin console, even when the
// user it views as becomes an administrator meanwhile.
func TestImpersonationNeverReachesAdminConsole(t *testing.T) {
	ts, st, admin, csrf := adminClient(t)
	bob, err := local.NewSource(st).CreateUser(context.Background(), "bob", "bob@example.com", "Bob", "bob-pass-123", false)
	if err != nil {
		t.Fatal(err)
	}
	if code := impersonate(t, admin, ts.URL, csrf, bob.ID); code != http.StatusSeeOther {
		t.Fatalf("impersonate: want 303, got %d", code)
	}
	if _, err := st.DB.Exec(`UPDATE users SET is_admin = $1 WHERE id = $2`, true, bob.ID); err != nil {
		t.Fatal(err)
	}
	if status, _ := getPage(t, admin, ts.URL+"/admin/users"); status != http.StatusForbidden {
		t.Errorf("admin console while impersonating: want 403, got %d", status)
	}
}
