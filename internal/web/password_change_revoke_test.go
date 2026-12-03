package web

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/kivraid/kivraid/internal/store/sqlcgen"
)

// Changing one's password signs every other session out and drops the
// OAuth tokens; the browser that made the change stays signed in.
func TestPasswordChangeRevokesOtherSessions(t *testing.T) {
	ts, st := buildTestServer(t, nil)
	ctx := context.Background()
	alice, err := st.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := st.CreateRefreshToken(ctx, sqlcgen.CreateRefreshTokenParams{
		ID: "rt1", UserID: alice.ID, ClientID: "some-client", Scopes: "[]", Audience: "[]", Amr: "[]",
		AuthTime: now, ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	here, elsewhere := newClient(t), newClient(t)
	login(t, here, ts.URL, "alice", "s3cret-pass")
	login(t, elsewhere, ts.URL, "alice", "s3cret-pass")

	csrf := fetchCSRFFromPage(t, here, ts.URL+"/profile")
	resp, err := here.PostForm(ts.URL+"/profile/password", url.Values{
		"_csrf": {csrf}, "current_password": {"s3cret-pass"},
		"new_password": {"new-pass-123"}, "confirm_password": {"new-pass-123"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("change: want 303, got %d", resp.StatusCode)
	}
	if status, _ := getPage(t, here, ts.URL+"/profile"); status != http.StatusOK {
		t.Errorf("the browser that changed the password should stay signed in, got %d", status)
	}
	if status, _ := getPage(t, elsewhere, ts.URL+"/profile"); status == http.StatusOK {
		t.Error("the other session should be signed out")
	}
	var n int
	if err := st.DB.QueryRow(`SELECT COUNT(*) FROM refresh_tokens WHERE user_id = $1`, alice.ID).Scan(&n); err != nil || n != 0 {
		t.Errorf("refresh tokens left: %d (err %v)", n, err)
	}
}

// Changing one's password also ends the application-host (forward-auth)
// sessions opened by sessions that are already gone, such as one that
// idled out: they would otherwise live on until their absolute deadline.
func TestPasswordChangeEndsOrphanForwardAuthSessions(t *testing.T) {
	ts, st := buildTestServer(t, nil)
	ctx := context.Background()
	alice, err := st.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := st.CreateForwardAuthSession(ctx, sqlcgen.CreateForwardAuthSessionParams{
		TokenHash: "orphan", UserID: alice.ID, Sid: "idled-out-session", Host: "app.example.com",
		LoginMethod: "password", ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	c := newClient(t)
	login(t, c, ts.URL, "alice", "s3cret-pass")
	csrf := fetchCSRFFromPage(t, c, ts.URL+"/profile")
	if code, _ := changePassword(t, c, ts.URL, csrf, "s3cret-pass", "new-pass-123"); code != http.StatusSeeOther {
		t.Fatalf("change: want 303, got %d", code)
	}
	if _, err := st.GetForwardAuthSession(ctx, "orphan"); err == nil {
		t.Error("the orphan forward-auth session should be gone")
	}
}

// Guessing the current password on the profile page is throttled like
// sign-in.
func TestProfilePasswordChecksThrottled(t *testing.T) {
	ts := newTestServer(t)
	c := newClient(t)
	login(t, c, ts.URL, "alice", "s3cret-pass")
	csrf := fetchCSRFFromPage(t, c, ts.URL+"/profile")
	for i := range 5 {
		if code, _ := changePassword(t, c, ts.URL, csrf, "wrong-guess", "new-pass-123"); code != http.StatusUnprocessableEntity {
			t.Fatalf("guess %d: want 422, got %d", i+1, code)
		}
	}
	if code, _ := changePassword(t, c, ts.URL, csrf, "s3cret-pass", "new-pass-123"); code != http.StatusTooManyRequests {
		t.Errorf("after 5 wrong guesses: want 429, got %d", code)
	}
}

// The password change forced after an administrator-chosen password also
// signs out whoever else signed in with that password.
func TestForcedPasswordChangeRevokesOtherSessions(t *testing.T) {
	ts, st := buildTestServer(t, nil)
	ctx := context.Background()
	alice, err := st.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetUserMustChangePassword(ctx, sqlcgen.SetUserMustChangePasswordParams{
		MustChangePassword: true, ID: alice.ID,
	}); err != nil {
		t.Fatal(err)
	}
	here, elsewhere := newClient(t), newClient(t)
	login(t, here, ts.URL, "alice", "s3cret-pass")
	login(t, elsewhere, ts.URL, "alice", "s3cret-pass")

	csrf := fetchCSRFFromPage(t, here, ts.URL+passwordChangePath)
	resp, err := here.PostForm(ts.URL+passwordChangePath, url.Values{
		"_csrf": {csrf}, "password": {"new-pass-123"}, "confirm_password": {"new-pass-123"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("forced change: want 303, got %d", resp.StatusCode)
	}
	if status, _ := getPage(t, here, ts.URL+"/profile"); status != http.StatusOK {
		t.Errorf("the browser that changed the password should stay signed in, got %d", status)
	}
	if status, _ := getPage(t, elsewhere, ts.URL+"/profile"); status == http.StatusOK {
		t.Error("the other session should be signed out")
	}
}
