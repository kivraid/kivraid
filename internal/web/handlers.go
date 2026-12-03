package web

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/kivraid/kivraid/internal/audit"
	"github.com/kivraid/kivraid/internal/i18n"
	"github.com/kivraid/kivraid/internal/oidcserver"
	"github.com/kivraid/kivraid/internal/session"
	"github.com/kivraid/kivraid/internal/sources/ldap"
	"github.com/kivraid/kivraid/internal/sources/local"
	"github.com/kivraid/kivraid/internal/store/sqlcgen"
)

type loginData struct {
	CSRF      string
	Error     string
	Notice    string
	Username  string
	Next      string
	Providers []loginProvider
	// Accounts lists the accounts remembered by this browser; when set, the
	// login page shows the account chooser instead of the identifier form.
	Accounts []rememberedAccount
	// Account is the remembered identity greeted on the password step.
	Account *rememberedAccount
}

// loginProvider is an upstream sign-in option shown on the login page.
type loginProvider struct {
	ID   string
	Name string
}

type pageData struct {
	Title  string
	Active string
	CSRF   string
	User   sqlcgen.User
	Groups []sqlcgen.Group
	Data   any
	// Impersonating and Impersonator are filled centrally by render when the
	// session is an admin impersonation; the layout shows a banner from them.
	Impersonating bool
	Impersonator  string
}

// handleLoginPage renders the first login step: the identifier form (plus
// a discoverable-passkey option). A fresh visit clears any half-finished
// login so the flow restarts cleanly.
func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if s.needsSetup(r) {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	reauth := r.URL.Query().Get("reauth") == "1"
	if s.sessions.GetString(r.Context(), session.KeyUserID) != "" && !reauth {
		// Already authenticated: honor the next target (e.g. an OIDC flow
		// resume) instead of bouncing to the portal. An application asking
		// for a fresh sign-in (reauth) gets the form instead.
		http.Redirect(w, r, s.safeNext(r.URL.Query().Get("next"), "/"), http.StatusSeeOther)
		return
	}
	s.sessions.Remove(r.Context(), session.KeyPendingLogin)
	s.sessions.Remove(r.Context(), session.KeyPendingAccount)
	notice := ""
	switch {
	case r.URL.Query().Get("reset") == "1":
		notice = s.t(r, "Your password has been changed. Sign in with it.")
	case r.URL.Query().Get("verified") == "1":
		notice = s.t(r, "Your email address is now verified.")
	case reauth:
		notice = s.t(r, "The application asks you to sign in again.")
	}
	var accounts []rememberedAccount
	if r.URL.Query().Get("other") != "1" {
		for _, u := range s.rememberedAccounts(r.Context(), r) {
			accounts = append(accounts, newRememberedAccount(u))
		}
	}
	s.render(w, r, "login.html", loginData{
		CSRF:      s.csrfToken(r.Context()),
		Notice:    notice,
		Next:      s.safeNext(r.URL.Query().Get("next"), ""),
		Providers: s.enabledLoginProviders(r.Context()),
		Accounts:  accounts,
	})
}

// enabledLoginProviders lists upstream providers offered as sign-in buttons.
func (s *Server) enabledLoginProviders(ctx context.Context) []loginProvider {
	if s.broker == nil {
		return nil
	}
	ups, err := s.store.ListEnabledUpstreamProviders(ctx)
	if err != nil {
		s.log.Warn("list upstream providers", "err", err)
		return nil
	}
	out := make([]loginProvider, len(ups))
	for i, p := range ups {
		out[i] = loginProvider{ID: p.ID, Name: p.Name}
	}
	return out
}

// handleLoginIdentify handles the first step: it records the entered
// identifier and advances to the password step. It performs NO account
// lookup, so it reveals nothing about whether the account exists — the
// password step fails identically for unknown users and wrong passwords.
func (s *Server) handleLoginIdentify(w http.ResponseWriter, r *http.Request) {
	identifier := strings.TrimSpace(r.PostFormValue("username"))
	next := s.safeNext(r.PostFormValue("next"), "/")
	if identifier == "" {
		w.WriteHeader(http.StatusUnprocessableEntity)
		s.render(w, r, "login.html", loginData{
			CSRF: s.csrfToken(r.Context()), Error: s.t(r, "Enter your username or email."), Next: next,
			Providers: s.enabledLoginProviders(r.Context()),
		})
		return
	}
	s.beginLogin(w, r, identifier, next)
}

// beginLogin routes an identifier to its sign-in method: an upstream provider
// when a home-realm rule matches, else the local password step. A remembered
// account matching the identifier is greeted by name on that step.
func (s *Server) beginLogin(w http.ResponseWriter, r *http.Request, identifier, next string) {
	// Home-realm discovery: a matching rule routes the identifier to an
	// upstream provider; otherwise fall through to the local password step.
	if s.broker != nil {
		if target := s.resolveLoginTarget(r.Context(), identifier); target != "local" {
			if p, err := s.store.GetUpstreamProvider(r.Context(), target); err == nil && p.Enabled {
				http.Redirect(w, r, "/login/upstream/"+p.ID+"/start?next="+url.QueryEscape(next), http.StatusSeeOther)
				return
			}
			// Unknown or disabled target: fall back to local, never dead-end.
		}
	}
	s.sessions.Put(r.Context(), session.KeyPendingLogin, identifier)
	s.sessions.Put(r.Context(), session.KeyPendingNext, next)
	if u, ok := s.matchRememberedAccount(r.Context(), r, identifier); ok {
		s.sessions.Put(r.Context(), session.KeyPendingAccount, u.ID)
	} else {
		s.sessions.Remove(r.Context(), session.KeyPendingAccount)
	}
	http.Redirect(w, r, "/login/password", http.StatusSeeOther)
}

// handleLoginPasswordPage renders the second step: the password prompt for
// the identifier captured in step one.
func (s *Server) handleLoginPasswordPage(w http.ResponseWriter, r *http.Request) {
	identifier := s.sessions.GetString(r.Context(), session.KeyPendingLogin)
	if identifier == "" {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.render(w, r, "login_password.html", loginData{
		CSRF: s.csrfToken(r.Context()), Username: identifier, Account: s.pendingAccount(r, identifier),
		Next: s.safeNext(s.sessions.GetString(r.Context(), session.KeyPendingNext), ""),
	})
}

func (s *Server) handleLoginPasswordSubmit(w http.ResponseWriter, r *http.Request) {
	identifier := s.sessions.GetString(r.Context(), session.KeyPendingLogin)
	if identifier == "" {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	password := r.PostFormValue("password")
	next := s.safeNext(s.sessions.GetString(r.Context(), session.KeyPendingNext), "/")
	ip := s.clientIP(r)
	loginKey := strings.ToLower(identifier)
	limitKey := s.rateLimitKey(r, identifier)

	fail := func(status int, msg string) {
		w.WriteHeader(status)
		s.render(w, r, "login_password.html", loginData{
			CSRF: s.csrfToken(r.Context()), Username: identifier, Error: msg,
			Account: s.pendingAccount(r, identifier), Next: s.safeNext(next, ""),
		})
	}

	if !s.ipLimiter.Allow(ip) || s.userLimiter.Blocked(limitKey) {
		s.audit.Record(r.Context(), loginKey, audit.ActionLoginThrottled, "", "", ip)
		fail(http.StatusTooManyRequests, s.t(r, "Too many attempts. Please wait a minute and try again."))
		return
	}

	// Sources are tried in order: local accounts first, then the enabled
	// LDAP directories.
	user, err := s.local.Authenticate(r.Context(), identifier, password)
	if errors.Is(err, local.ErrBadCredentials) && s.ldap != nil {
		user, err = s.ldap.Authenticate(r.Context(), identifier, password)
		if errors.Is(err, ldap.ErrBadCredentials) {
			err = local.ErrBadCredentials
		}
	}
	if errors.Is(err, local.ErrBadCredentials) {
		s.userLimiter.Allow(limitKey) // consume a failure token
		s.audit.Record(r.Context(), loginKey, audit.ActionLoginFailed, "", "", ip)
		fail(http.StatusUnauthorized, s.t(r, "Invalid username or password."))
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}

	// Password/bind succeeded. If TOTP is enrolled, hold the session in a
	// pending state (no access) and require the second factor.
	if user.TotpEnabled {
		if err := s.sessions.RenewToken(r.Context()); err != nil {
			s.serverError(w, r, err)
			return
		}
		s.sessions.Remove(r.Context(), session.KeyPendingLogin)
		s.sessions.Remove(r.Context(), session.KeyPendingAccount)
		s.sessions.Put(r.Context(), session.KeyPendingMFA, user.ID)
		s.sessions.Put(r.Context(), session.KeyPendingMFAAt, time.Now().Unix())
		s.sessions.Put(r.Context(), session.KeyPendingMFAFailures, 0)
		s.sessions.Put(r.Context(), session.KeyPendingNext, next)
		http.Redirect(w, r, "/login/mfa", http.StatusSeeOther)
		return
	}

	s.sessions.Remove(r.Context(), session.KeyPendingLogin)
	s.sessions.Remove(r.Context(), session.KeyPendingAccount)
	if err := s.completeLogin(w, r, user, next, loginPassword); err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// rateLimitKey is the per-account throttling key for a typed identifier:
// the account's key (see accountLimitKey) when the identifier names one, by
// username or by email, so that alternating "alice" and "alice@example.com"
// draws on one budget; otherwise the identifier itself.
func (s *Server) rateLimitKey(r *http.Request, identifier string) string {
	id := strings.ToLower(strings.TrimSpace(identifier))
	if u, err := s.store.GetUserByUsername(r.Context(), id); err == nil {
		return s.accountLimitKey(r, u)
	}
	if u, err := s.store.GetUserByEmail(r.Context(), id); err == nil {
		return s.accountLimitKey(r, u)
	}
	return id
}

// accountLimitKey is the key of user's failure budget (password, then
// second-factor checks) for this browser. A browser that has already
// signed in as the user (its account cookie lists them) gets a budget of
// its own: failures from anywhere else, such as someone guessing the
// password just to exhaust the budget, then cannot lock the user out of
// the devices they actually use. New devices share the account's common
// budget, which still caps guessing.
func (s *Server) accountLimitKey(r *http.Request, user sqlcgen.User) string {
	if s.knownDevice(r, user.ID) {
		return user.Username + "\x00known-device"
	}
	return user.Username
}

// completeLogin establishes a full authenticated session. A fresh token
// on privilege change prevents session fixation. The account is remembered
// by this browser for the login page's account chooser.
func (s *Server) completeLogin(w http.ResponseWriter, r *http.Request, user sqlcgen.User, next, method string) error {
	if err := s.sessions.RenewToken(r.Context()); err != nil {
		return err
	}
	// A sign-in starts a session of its own: state left by an earlier one
	// in this browser (an impersonation and its exemptions, a federated
	// sign-in's upstream logout) must not carry over to it.
	for _, key := range []string{
		session.KeyImpersonator, session.KeyImpersonatorName, session.KeyImpersonatorSID,
		session.KeyUpstreamProvider, session.KeyUpstreamIDToken,
	} {
		s.sessions.Remove(r.Context(), key)
	}
	// A new sign-in gets a new sid, except when the same user signs in
	// again in this session (an application asked to re-authenticate): the
	// applications already opened stay attached to it for logout.
	if s.sessions.GetString(r.Context(), session.KeyUserID) != user.ID || s.sessions.GetString(r.Context(), session.KeySID) == "" {
		s.sessions.Put(r.Context(), session.KeySID, randomHex(16))
	}
	s.sessions.Put(r.Context(), session.KeyUserID, user.ID)
	s.sessions.Put(r.Context(), session.KeyIP, s.clientIP(r))
	s.sessions.Put(r.Context(), session.KeyUserAgent, r.UserAgent())
	s.sessions.Put(r.Context(), session.KeyLoginAt, time.Now().Unix())
	s.sessions.Put(r.Context(), session.KeyLoginMethod, method)
	// Alert the user about a browser that never signed in as them, unless
	// this is the account's very first sign-in.
	if s.newDeviceAlerts.Load() && user.LastLoginAt.Valid && user.Email != "" && !s.knownDevice(r, user.ID) {
		s.sendNewDeviceAlert(userLang(user, r), user, r.UserAgent(), s.clientIP(r), method)
	}
	s.rememberAccount(w, r, user.ID)
	// A language chosen on another browser follows the account.
	if i18n.Supported(user.Locale) {
		s.setLangCookie(w, user.Locale)
	}
	// Record the last login for the admin view. Best-effort: a failure
	// here must not block sign-in.
	if err := s.store.SetUserLastLogin(r.Context(), sqlcgen.SetUserLastLoginParams{
		LastLoginAt: sql.NullTime{Time: time.Now().UTC(), Valid: true}, ID: user.ID,
	}); err != nil {
		s.log.Warn("record last login", "user", user.Username, "err", err)
	}
	s.audit.Record(r.Context(), user.Username, audit.ActionLogin, "", "source="+user.Source, s.clientIP(r))
	s.log.Info("user logged in", "user", user.Username, "source", user.Source)
	return nil
}

// The second-factor step that follows a correct password lasts at most
// pendingMFATTL and allows maxPendingMFAFailures wrong codes; then the
// password must be entered again. Without these bounds, one correct
// password would allow guessing codes for the whole session lifetime.
const (
	pendingMFATTL         = 10 * time.Minute
	maxPendingMFAFailures = 5
)

// pendingMFAUser returns the user ID owing a second factor in this
// session, or "" when there is none or it has run out (which clears it).
func (s *Server) pendingMFAUser(ctx context.Context) string {
	id := s.sessions.GetString(ctx, session.KeyPendingMFA)
	if id == "" {
		return ""
	}
	started := time.Unix(s.sessions.GetInt64(ctx, session.KeyPendingMFAAt), 0)
	if time.Since(started) > pendingMFATTL ||
		s.sessions.GetInt(ctx, session.KeyPendingMFAFailures) >= maxPendingMFAFailures {
		s.clearPendingMFA(ctx)
		return ""
	}
	return id
}

// clearPendingMFA ends the pending second-factor step.
func (s *Server) clearPendingMFA(ctx context.Context) {
	for _, key := range []string{session.KeyPendingMFA, session.KeyPendingMFAAt,
		session.KeyPendingMFAFailures, session.KeyPendingNext} {
		s.sessions.Remove(ctx, key)
	}
}

// handleMFAChallengePage shows the second-factor prompt for a session that
// passed the password step.
func (s *Server) handleMFAChallengePage(w http.ResponseWriter, r *http.Request) {
	if s.pendingMFAUser(r.Context()) == "" {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.render(w, r, "login_mfa.html", loginData{CSRF: s.csrfToken(r.Context())})
}

func (s *Server) handleMFAChallengeSubmit(w http.ResponseWriter, r *http.Request) {
	pendingID := s.pendingMFAUser(r.Context())
	if pendingID == "" {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	user, err := s.store.GetUserByID(r.Context(), pendingID)
	if err != nil || !user.Active {
		s.sessions.Destroy(r.Context())
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	ip := s.clientIP(r)
	limitKey := s.accountLimitKey(r, user)
	if !s.ipLimiter.Allow(ip) || s.userLimiter.Blocked(limitKey) {
		s.audit.Record(r.Context(), user.Username, audit.ActionLoginThrottled, "", "mfa", ip)
		w.WriteHeader(http.StatusTooManyRequests)
		s.render(w, r, "login_mfa.html", loginData{
			CSRF: s.csrfToken(r.Context()), Error: s.t(r, "Too many attempts. Please wait a minute and try again."),
		})
		return
	}

	code := r.PostFormValue("code")
	ok, err := s.mfa.ValidateForUser(r.Context(), user, code)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !ok {
		// Fall back to a single-use recovery code.
		used, err := s.mfa.ConsumeRecoveryCode(r.Context(), user.ID, code)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		ok = used
	}
	if !ok {
		s.userLimiter.Allow(limitKey)
		s.audit.Record(r.Context(), user.Username, audit.ActionLoginFailed, "", "mfa", ip)
		failures := s.sessions.GetInt(r.Context(), session.KeyPendingMFAFailures) + 1
		s.sessions.Put(r.Context(), session.KeyPendingMFAFailures, failures)
		msg := s.t(r, "Invalid code. Try again or use a recovery code.")
		if failures >= maxPendingMFAFailures {
			s.clearPendingMFA(r.Context())
			msg = s.t(r, "Too many invalid codes. Sign in again.")
		}
		w.WriteHeader(http.StatusUnauthorized)
		s.render(w, r, "login_mfa.html", loginData{CSRF: s.csrfToken(r.Context()), Error: msg})
		return
	}

	next := s.safeNext(s.sessions.GetString(r.Context(), session.KeyPendingNext), "/")
	s.clearPendingMFA(r.Context())
	if err := s.completeLogin(w, r, user, next, loginPasswordTOTP); err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	// Resolve the upstream logout target and the applications to notify
	// before the session is destroyed.
	upstreamURL := s.upstreamLogoutURL(r.Context())
	sids := s.sessionSIDs(r.Context())
	if userID := s.sessions.GetString(r.Context(), session.KeyUserID); userID != "" {
		if user, err := s.store.GetUserByID(r.Context(), userID); err == nil {
			s.audit.Record(r.Context(), user.Username, audit.ActionLogout, "", "", s.clientIP(r))
		}
	}
	if err := s.sessions.Destroy(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logoutSessionApps(r.Context(), sids...)
	if upstreamURL != "" {
		// RP-initiated logout: sign the user out at the upstream too. It
		// redirects back to our login via post_logout_redirect_uri.
		http.Redirect(w, r, upstreamURL, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// upstreamLogoutURL returns the upstream end-session redirect for a federated
// session, or "" when the session is local or the provider has no
// end-session endpoint. Must be called before the session is destroyed.
func (s *Server) upstreamLogoutURL(ctx context.Context) string {
	if s.broker == nil {
		return ""
	}
	provID := s.sessions.GetString(ctx, session.KeyUpstreamProvider)
	idToken := s.sessions.GetString(ctx, session.KeyUpstreamIDToken)
	if provID == "" || idToken == "" {
		return ""
	}
	p, err := s.store.GetUpstreamProvider(ctx, provID)
	if err != nil {
		return ""
	}
	u, err := s.broker.LogoutURL(ctx, p, idToken, s.issuer()+"/login")
	if err != nil {
		s.log.Warn("upstream logout url", "provider", p.Name, "err", err)
		return ""
	}
	return u
}

// handleEndSession terminates the Kivraid session before delegating the
// OIDC protocol part (token cleanup, post-logout redirect) to op.
func (s *Server) handleEndSession(w http.ResponseWriter, r *http.Request) {
	if userID := s.sessions.GetString(r.Context(), session.KeyUserID); userID != "" {
		// Any site can send the browser here (a top-level GET carries the
		// session cookie), and ending the session also signs the user out
		// of every application through back-channel logout. Without an ID
		// token proving the request comes from an application the user
		// signed in to, ask first.
		if !s.endSessionConfirmed(r, userID) {
			s.renderEndSessionConfirm(w, r, userID)
			return
		}
		if user, err := s.store.GetUserByID(r.Context(), userID); err == nil {
			s.audit.Record(r.Context(), user.Username, audit.ActionLogout, "", "rp-initiated", s.clientIP(r))
		}
		sids := s.sessionSIDs(r.Context())
		if err := s.sessions.Destroy(r.Context()); err != nil {
			s.serverError(w, r, err)
			return
		}
		// Every application of the session is told, the initiating one
		// included: it may have other tabs or devices to sign out.
		s.logoutSessionApps(r.Context(), sids...)
		r = r.WithContext(oidcserver.WithBrowserLogout(r.Context(), userID))
	}
	// The Kivraid session is now gone regardless. If the RP asked to be
	// returned to a post_logout_redirect_uri not registered for it, op would
	// answer with raw JSON — show a branded, actionable page instead.
	if plru := r.FormValue("post_logout_redirect_uri"); plru != "" {
		if msg, bad := s.postLogoutConfigError(r, endSessionClientID(r), plru); bad {
			s.renderError(w, r, http.StatusBadRequest, s.t(r, "Sign-out redirect not allowed"), msg)
			return
		}
	}
	s.oidc.ServeHTTP(w, r)
}

// endSessionConfirmed reports whether an end_session request may sign the
// user out without asking: its id_token_hint is a valid ID token for this
// user, or it is the confirmation form posted back with the CSRF token.
func (s *Server) endSessionConfirmed(r *http.Request, userID string) bool {
	if hint := r.FormValue("id_token_hint"); hint != "" && s.oidcStore != nil {
		if sub, err := s.oidcStore.SubjectFromIDTokenHint(hint); err == nil && sub == userID {
			return true
		}
	}
	if r.Method != http.MethodPost {
		return false
	}
	want := s.sessions.GetString(r.Context(), session.KeyCSRF)
	got := r.PostFormValue("_csrf")
	return want != "" && subtle.ConstantTimeCompare([]byte(want), []byte(got)) == 1
}

type endSessionField struct{ Name, Value string }

// renderEndSessionConfirm asks the user to confirm signing out, posting
// the original end_session parameters back.
func (s *Server) renderEndSessionConfirm(w http.ResponseWriter, r *http.Request, userID string) {
	user, err := s.store.GetUserByID(r.Context(), userID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var fields []endSessionField
	for _, name := range []string{"id_token_hint", "client_id", "post_logout_redirect_uri", "state", "ui_locales", "logout_hint"} {
		if v := r.FormValue(name); v != "" {
			fields = append(fields, endSessionField{name, v})
		}
	}
	s.render(w, r, "logout_confirm.html", pageData{
		Title: "Sign out", CSRF: s.csrfToken(r.Context()), User: user, Data: fields,
	})
}

type profileData struct {
	Tab               string // "profile", "password" or "security"
	Groups            []sqlcgen.Group
	CanChangePW       bool
	PWError           string
	PWSuccess         bool
	MFAOff            bool
	MFAEnabled        bool
	MFARequired       bool // by the instance policy: cannot be turned off
	RecoveryRemaining int64
	Passkeys          []sqlcgen.WebauthnCredential
	PasskeysEnabled   bool
	FactorsLocked     bool // password-only session of a user who has a factor
	EmailVerified     bool
	CanVerifyEmail    bool // local, unverified, and SMTP is configured
	VerifySent        bool
	VerifiedFlash     bool
}

func (s *Server) handleProfile(w http.ResponseWriter, r *http.Request) {
	s.renderProfile(w, r, currentUser(r), "", r.URL.Query().Get("pw") == "1")
}

func (s *Server) renderProfile(w http.ResponseWriter, r *http.Request, user sqlcgen.User, pwError string, pwSuccess bool) {
	groups, err := s.store.ListUserGroups(r.Context(), user.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var recovery int64
	if user.TotpEnabled {
		if recovery, err = s.mfa.RemainingRecoveryCodes(r.Context(), user.ID); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	var passkeys []sqlcgen.WebauthnCredential
	if s.webauthn != nil {
		if passkeys, err = s.webauthn.List(r.Context(), user.ID); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	factorsOK, err := s.factorChangeAllowed(r.Context(), user)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	// The account settings are split in pages (profile, password,
	// two-factor & passkeys); a form posted from one re-renders that one.
	tab, title, active := "profile", "Profile", "profile"
	switch p := r.URL.Path; {
	case strings.HasPrefix(p, "/profile/password"):
		tab, title, active = "password", "Password", "password"
	case strings.HasPrefix(p, "/profile/security"), strings.HasPrefix(p, "/profile/mfa"), strings.HasPrefix(p, "/profile/passkeys"):
		tab, title, active = "security", "Two-factor & passkeys", "security-account"
	}
	s.render(w, r, "profile.html", pageData{
		Title:  title,
		Active: active,
		CSRF:   s.csrfToken(r.Context()),
		User:   user,
		Data: profileData{
			Tab:               tab,
			Groups:            groups,
			CanChangePW:       s.canChangePassword(r, user),
			PWError:           pwError,
			PWSuccess:         pwSuccess,
			MFAOff:            r.URL.Query().Get("mfa") == "off",
			MFAEnabled:        user.TotpEnabled,
			MFARequired:       s.mfaRequiredFor(user),
			RecoveryRemaining: recovery,
			Passkeys:          passkeys,
			PasskeysEnabled:   s.webauthn != nil,
			FactorsLocked:     !factorsOK,
			EmailVerified:     user.EmailVerified,
			CanVerifyEmail:    user.Source == "local" && !user.EmailVerified && s.smtpEnabled.Load(),
			VerifySent:        r.URL.Query().Get("vsent") == "1",
			VerifiedFlash:     r.URL.Query().Get("verified") == "1",
		},
	})
}

func (s *Server) handleOIDCResume(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" || s.oidcStore == nil {
		http.Error(w, "missing authorization request id", http.StatusBadRequest)
		return
	}
	user := currentUser(r)

	clientID, err := s.oidcStore.ClientIDForAuthRequest(r.Context(), id)
	if err != nil {
		s.log.Warn("resume authorization request", "id", id, "err", err)
		http.Error(w, "authorization request not found or expired", http.StatusBadRequest)
		return
	}
	// prompt=login or max_age: the application wants a sign-in more recent
	// than this session's. Signing in again comes back here.
	if again, err := s.oidcStore.AuthRequestNeedsLogin(r.Context(), id, s.sessionLoginAt(r.Context())); err != nil {
		http.Error(w, "authorization request not found or expired", http.StatusBadRequest)
		return
	} else if again {
		http.Redirect(w, r, "/login?reauth=1&next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
		return
	}
	provider, err := s.store.GetProviderByClientID(r.Context(), clientID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	app, err := s.store.GetApplication(r.Context(), provider.ApplicationID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	allowed, err := s.userCanAccessApp(r.Context(), app, user.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !allowed {
		s.audit.Record(r.Context(), user.Username, audit.ActionOIDCDeny, app.Slug, "", s.clientIP(r))
		s.log.Info("application access denied", "app", app.Slug, "user", user.Username)
		w.WriteHeader(http.StatusForbidden)
		s.render(w, r, "denied.html", pageData{
			Title: "Access denied", CSRF: s.csrfToken(r.Context()),
			User: user, Data: app,
		})
		return
	}
	if app.RequireMfa && !s.sessionHasSecondFactor(r.Context()) && impersonator(r) == "" {
		s.redirectToMFASetup(w, r, r.URL.RequestURI())
		return
	}

	if err := s.oidcStore.CompleteAuthRequest(r.Context(), id, user.ID, s.sessionSID(r.Context()),
		s.sessionLoginAt(r.Context()), amrFor(s.sessions.GetString(r.Context(), session.KeyLoginMethod))); err != nil {
		s.log.Warn("resume authorization request", "id", id, "err", err)
		http.Error(w, "authorization request not found or expired", http.StatusBadRequest)
		return
	}
	s.audit.Record(r.Context(), user.Username, audit.ActionOIDCGrant, app.Slug, "", s.clientIP(r))
	http.Redirect(w, r, oidcserver.CallbackPath(id), http.StatusSeeOther)
}

// userCanAccessApp evaluates the group policy. An unrestricted application
// is open to every authenticated user; a restricted one only to members of
// its groups — and to nobody once those groups are gone (fail closed).
// oidcAccessAllowed reports whether userID may still use the OIDC client:
// the account exists and is active, a directory account is still in its
// directory, and the application's access policy admits it. The token endpoint runs it on every refresh.
func (s *Server) oidcAccessAllowed(ctx context.Context, clientID, userID string) (bool, error) {
	user, err := s.store.GetUserByID(ctx, userID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !user.Active {
		return false, nil
	}
	// A directory user removed from the directory (or whose username now
	// belongs to another entry) can no longer sign in; their refresh
	// tokens must not outlive that. The check fails open: an unreachable
	// directory must not sign everyone out of their applications.
	if user.Source == "ldap" && s.ldap != nil {
		present, err := s.ldap.StillInDirectory(ctx, user)
		if err != nil {
			s.log.Warn("refresh: directory check failed, allowing", "user", user.Username, "err", err)
		} else if !present {
			s.log.Info("refresh refused: user no longer in their directory", "user", user.Username)
			return false, nil
		}
	}
	provider, err := s.store.GetProviderByClientID(ctx, clientID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	app, err := s.store.GetApplication(ctx, provider.ApplicationID)
	if err != nil {
		return false, err
	}
	return s.userCanAccessApp(ctx, app, userID)
}

func (s *Server) userCanAccessApp(ctx context.Context, app sqlcgen.Application, userID string) (bool, error) {
	if !app.Restricted {
		return true, nil
	}
	matching, err := s.store.CountMatchingAppPolicies(ctx, sqlcgen.CountMatchingAppPoliciesParams{
		ApplicationID: app.ID, UserID: userID,
	})
	if err != nil {
		return false, err
	}
	return matching > 0, nil
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, page string, data any) {
	t, ok := s.pages[langOf(r)][page]
	if !ok {
		s.serverError(w, r, errors.New("unknown template "+page))
		return
	}
	// Populate the impersonation banner on any full page in one place rather
	// than in every admin/portal handler.
	if pd, ok := data.(pageData); ok {
		if name := impersonator(r); name != "" {
			pd.Impersonating = true
			pd.Impersonator = name
			data = pd
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t.Execute(w, data); err != nil {
		s.log.Error("render template", "page", page, "err", err)
	}
}

type errorData struct {
	Code    int
	Title   string
	Message string
	// Action/ActionHref override the default "Back to home" link.
	Action     string
	ActionHref string
}

func (s *Server) renderError(w http.ResponseWriter, r *http.Request, code int, title, message string) {
	s.renderErrorAction(w, r, code, title, message, "", "")
}

func (s *Server) renderErrorAction(w http.ResponseWriter, r *http.Request, code int, title, message, action, href string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	s.render(w, r, "error.html", errorData{
		Code: code, Title: title, Message: message, Action: action, ActionHref: href,
	})
}

func (s *Server) serverError(w http.ResponseWriter, r *http.Request, err error) {
	s.log.Error("internal error", "method", r.Method, "path", r.URL.Path, "err", err)
	s.renderError(w, r, http.StatusInternalServerError, s.t(r, "Something went wrong"),
		s.t(r, "An unexpected error occurred. It has been logged — please try again."))
}

func (s *Server) handleNotFound(w http.ResponseWriter, r *http.Request) {
	s.renderError(w, r, http.StatusNotFound, s.t(r, "Page not found"),
		s.t(r, "The page you are looking for does not exist or has moved."))
}
