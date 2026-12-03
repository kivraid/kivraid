package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

var (
	secretRe2       = regexp.MustCompile(`data-copy="([A-Z2-7]{16,})"`)
	recoveryBlockRe = regexp.MustCompile(`data-copy="([a-z2-7\s-]+)"`)
	recoveryRe      = regexp.MustCompile(`[a-z2-7]{4}-[a-z2-7]{4}`)
)

// enrollTOTP takes an already-logged-in client through enrollment and
// returns the shared secret and the recovery codes shown once.
func enrollTOTP(t *testing.T, ts *httptest.Server, c *http.Client, csrf string) (string, []string) {
	t.Helper()
	resp, err := c.PostForm(ts.URL+"/profile/mfa/begin", url.Values{"_csrf": {csrf}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	m := secretRe2.FindSubmatch(body)
	if m == nil {
		t.Fatal("no TOTP secret on the enrollment page")
	}
	secret := string(m[1])

	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	resp, err = c.PostForm(ts.URL+"/profile/mfa/enable", url.Values{"_csrf": {csrf}, "code": {code}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enable: want 200 recovery page, got %d", resp.StatusCode)
	}
	block := recoveryBlockRe.FindSubmatch(body)
	if block == nil {
		t.Fatal("no recovery-code block on the page")
	}
	codes := recoveryRe.FindAllString(string(block[1]), -1)
	if len(codes) != 10 {
		t.Fatalf("want 10 recovery codes, got %d", len(codes))
	}
	return secret, codes
}

func TestMFAEnrollAndChallenge(t *testing.T) {
	ts := newTestServer(t)
	c := newClient(t)
	login(t, c, ts.URL, "alice", "s3cret-pass")
	csrf := fetchCSRFFromPage(t, c, ts.URL+"/profile")

	secret, codes := enrollTOTP(t, ts, c, csrf)

	// A new session: password alone lands on the MFA challenge, not in.
	c2 := newClient(t)
	csrf2 := identify(t, c2, ts.URL, "alice", "")
	resp := passwordStep(t, c2, ts.URL, csrf2, "s3cret-pass")
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login/mfa" {
		t.Fatalf("password step: want 303 to /login/mfa, got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	// The pending session grants no access.
	resp, _ = c2.Get(ts.URL + "/profile")
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("pending session must not access /profile, got %d", resp.StatusCode)
	}

	// Wrong code is rejected.
	resp, _ = c2.PostForm(ts.URL+"/login/mfa", url.Values{"_csrf": {csrf2}, "code": {"000000"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong code: want 401, got %d", resp.StatusCode)
	}

	// Correct code completes login. The enrollment code's time step was
	// consumed by replay protection, so use the next step (within skew).
	code, _ := totp.GenerateCode(secret, time.Now().Add(30*time.Second))
	resp, _ = c2.PostForm(ts.URL+"/login/mfa", url.Values{"_csrf": {csrf2}, "code": {code}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("correct code: want 303, got %d", resp.StatusCode)
	}
	resp, _ = c2.Get(ts.URL + "/profile")
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("after MFA: want 200, got %d", resp.StatusCode)
	}

	// Replaying the code that just logged in must fail: each TOTP time
	// step is accepted at most once.
	cReplay := newClient(t)
	csrfReplay := identify(t, cReplay, ts.URL, "alice", "")
	passwordStep(t, cReplay, ts.URL, csrfReplay, "s3cret-pass").Body.Close()
	resp, _ = cReplay.PostForm(ts.URL+"/login/mfa", url.Values{"_csrf": {csrfReplay}, "code": {code}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed TOTP code: want 401, got %d", resp.StatusCode)
	}

	// A recovery code also works, once.
	c3 := newClient(t)
	csrf3 := identify(t, c3, ts.URL, "alice", "")
	passwordStep(t, c3, ts.URL, csrf3, "s3cret-pass").Body.Close()
	resp, _ = c3.PostForm(ts.URL+"/login/mfa", url.Values{"_csrf": {csrf3}, "code": {codes[0]}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("recovery code: want 303, got %d", resp.StatusCode)
	}
	// The same recovery code cannot be reused.
	c4 := newClient(t)
	csrf4 := identify(t, c4, ts.URL, "alice", "")
	passwordStep(t, c4, ts.URL, csrf4, "s3cret-pass").Body.Close()
	resp, _ = c4.PostForm(ts.URL+"/login/mfa", url.Values{"_csrf": {csrf4}, "code": {codes[0]}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("reused recovery code: want 401, got %d", resp.StatusCode)
	}
}

func TestMFAAdminReset(t *testing.T) {
	ts, st := buildTestServer(t, nil)

	// Give alice admin so she can reach the admin area, and enroll her.
	if _, err := st.DB.Exec(`UPDATE users SET is_admin = TRUE WHERE username = 'alice'`); err != nil {
		t.Fatal(err)
	}
	c := newClient(t)
	login(t, c, ts.URL, "alice", "s3cret-pass")
	csrf := fetchCSRFFromPage(t, c, ts.URL+"/profile")
	enrollTOTP(t, ts, c, csrf)

	alice, _ := st.GetUserByUsername(t.Context(), "alice")
	if !alice.TotpEnabled {
		t.Fatal("alice should have TOTP enabled")
	}

	// Admin resets her MFA.
	resp, err := c.PostForm(ts.URL+"/admin/users/"+alice.ID+"/mfa/reset", url.Values{"_csrf": {csrf}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("reset: want 303, got %d", resp.StatusCode)
	}
	alice, _ = st.GetUserByUsername(t.Context(), "alice")
	if alice.TotpEnabled || len(alice.TotpSecretEnc) != 0 {
		t.Fatal("MFA should be cleared after reset")
	}

	// Password alone now signs in (no challenge).
	c2 := newClient(t)
	csrf2 := identify(t, c2, ts.URL, "alice", "")
	resp = passwordStep(t, c2, ts.URL, csrf2, "s3cret-pass")
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("after reset password login: want 303 to /, got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// A correct password allows a bounded number of wrong codes: after that the
// pending step ends and the password must be entered again, so guessing
// codes cannot go on for the whole session lifetime.
func TestPendingMFAEndsAfterTooManyWrongCodes(t *testing.T) {
	ts := newTestServer(t)
	c := newClient(t)
	login(t, c, ts.URL, "alice", "s3cret-pass")
	secret, _ := enrollTOTP(t, ts, c, fetchCSRFFromPage(t, c, ts.URL+"/profile"))

	c2 := newClient(t)
	csrf := identify(t, c2, ts.URL, "alice", "")
	passwordStep(t, c2, ts.URL, csrf, "s3cret-pass").Body.Close()
	for i := range maxPendingMFAFailures {
		resp, err := c2.PostForm(ts.URL+"/login/mfa", url.Values{"_csrf": {csrf}, "code": {"000000"}})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("wrong code %d: want 401, got %d", i+1, resp.StatusCode)
		}
	}
	code, _ := totp.GenerateCode(secret, time.Now().Add(30*time.Second))
	resp, err := c2.PostForm(ts.URL+"/login/mfa", url.Values{"_csrf": {csrf}, "code": {code}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Errorf("after too many wrong codes: want 303 to /login, got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if status, _ := getPage(t, c2, ts.URL+"/profile"); status == http.StatusOK {
		t.Error("the session must not be signed in")
	}
}
