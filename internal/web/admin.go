package web

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/kivraid/kivraid/internal/appicon"
	"github.com/kivraid/kivraid/internal/audit"
	"github.com/kivraid/kivraid/internal/oidcserver"

	"github.com/kivraid/kivraid/internal/store/sqlcgen"
)

func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// An impersonated session never reaches the admin console, even
		// if the user it views as became an administrator meanwhile.
		if !currentUser(r).IsAdmin || impersonator(r) != "" {
			s.renderError(w, r, http.StatusForbidden, s.t(r, "Administrator access required"),
				s.t(r, "This page is reserved for administrators of this Kivraid instance."))
			return
		}
		next.ServeHTTP(w, r)
	}))
}

// appForm carries the create/edit form state, including re-display of the
// user's input after a validation error.
type appForm struct {
	Name           string
	Slug           string
	Kind           string // "oidc" or "proxy"
	Description    string
	LaunchURL      string
	RedirectURIs   string
	PostLogoutURIs string
	// BackchannelURI receives logout tokens when a user's session ends
	// (OpenID Connect Back-Channel Logout); empty when unsupported.
	BackchannelURI string
	// IDTokenAlg is the application's id_token_signed_response_alg:
	// "" (the instance algorithm), "ES256" or "RS256".
	IDTokenAlg string
	ProxyHosts string
	Public     bool
	// Token lifetimes as typed ("5m", "30d", or seconds), re-displayed
	// verbatim after a validation error; see lifetimes.
	AccessTTL  string
	RefreshTTL string
	IDTTL      string
	// Preset is the integration template picked on creation.
	Preset string
}

// lifetimeField is one token lifetime with its user-facing errors, each a
// complete sentence so translations need not assemble fragments.
type lifetimeField struct {
	label, raw        string
	required, invalid string
	// maxOne and maxOther say the limit in days, singular and plural.
	maxOne, maxOther string
}

// lifetimes parses and bounds the three token lifetimes, in seconds. Errors
// are translatable (see tErr).
func (f *appForm) lifetimes() (access, refresh, id int64, err error) {
	vals := []*int64{&access, &refresh, &id}
	for i, field := range []lifetimeField{
		{
			"Access token", f.AccessTTL,
			msgid("Access token lifetime is required."),
			msgid("Access token lifetime must be a positive duration such as 5m, 1h or 30d."),
			msgid("Access token lifetime can be at most %d day."),
			msgid("Access token lifetime can be at most %d days."),
		},
		{
			"Refresh token", f.RefreshTTL,
			msgid("Refresh token lifetime is required."),
			msgid("Refresh token lifetime must be a positive duration such as 5m, 1h or 30d."),
			msgid("Refresh token lifetime can be at most %d day."),
			msgid("Refresh token lifetime can be at most %d days."),
		},
		{
			"ID token", f.IDTTL,
			msgid("ID token lifetime is required."),
			msgid("ID token lifetime must be a positive duration such as 5m, 1h or 30d."),
			msgid("ID token lifetime can be at most %d day."),
			msgid("ID token lifetime can be at most %d days."),
		},
	} {
		n, perr := parseDurationSeconds(field.raw)
		switch {
		case errors.Is(perr, errDurationRequired):
			return 0, 0, 0, uiError{msg: field.required}
		case perr != nil:
			return 0, 0, 0, uiError{msg: field.invalid}
		}
		if max := tokenLifetimeLimits[field.label]; n > max {
			// The limits are whole days, at least one: singular for exactly
			// one day in English and French alike.
			days := max / 86400
			msg := field.maxOther
			if days == 1 {
				msg = field.maxOne
			}
			return 0, 0, 0, uiError{msg: msg, args: []any{days}}
		}
		*vals[i] = n
	}
	return access, refresh, id, nil
}

type adminAppsData struct {
	Apps    []appListItem
	Deleted bool
}

// appListItem is one row of the applications list: where the app lives and
// who may use it, rather than its opaque client ID.
type appListItem struct {
	App        sqlcgen.Application
	Host       string
	Public     bool
	Restricted bool
	Groups     []string
}

// appHost picks the most telling host for an application: its launch URL,
// else its first protected host or redirect URI.
func appHost(app sqlcgen.Application, redirectURIs *string) string {
	if u, err := url.Parse(app.LaunchUrl); err == nil && u.Host != "" {
		return u.Host
	}
	if hosts := decodeList(app.ProxyHosts); len(hosts) > 0 {
		return hosts[0]
	}
	if redirectURIs != nil {
		for _, raw := range decodeList(*redirectURIs) {
			if u, err := url.Parse(raw); err == nil && u.Host != "" {
				return u.Host
			}
		}
	}
	return ""
}

type adminAppFormData struct {
	Form    appForm
	Error   string
	Presets []integrationPreset
}

type adminAppSecretData struct {
	App          sqlcgen.Application
	ClientID     string
	ClientSecret string
	Issuer       string
	Rotated      bool
	Snippets     []setupSnippet
	Preset       string
}

type adminAppDetailData struct {
	App          sqlcgen.Application
	Provider     sqlcgen.Provider
	Form         appForm
	Issuer       string
	Error        string
	Saved        bool
	Groups       []sqlcgen.Group
	Bound        map[string]bool
	ClientSecret string // decrypted; empty for legacy hashed-only rows
	Snippets     []setupSnippet
	Preset       string
	// DefaultAlg is the instance ID token algorithm, and Algorithms the
	// ones an application may choose instead.
	DefaultAlg string
	Algorithms []string
}

func (s *Server) handleAdminApps(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.ListApplicationsAdmin(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	policies, err := s.store.ListAppPolicyGroupNames(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	groupsByApp := map[string][]string{}
	for _, p := range policies {
		groupsByApp[p.ApplicationID] = append(groupsByApp[p.ApplicationID], p.Name)
	}
	apps := make([]appListItem, len(rows))
	for i, row := range rows {
		apps[i] = appListItem{
			App: row.Application, Host: appHost(row.Application, row.RedirectUris),
			Public: row.Public.Bool, Restricted: row.Application.Restricted,
			Groups: groupsByApp[row.Application.ID],
		}
	}
	s.render(w, r, "admin_apps.html", pageData{
		Title: "Applications", Active: "apps", CSRF: s.csrfToken(r.Context()),
		User: currentUser(r), Data: adminAppsData{Apps: apps, Deleted: r.URL.Query().Get("deleted") == "1"},
	})
}

func (s *Server) handleAdminAppNew(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, "admin_app_new.html", pageData{
		Title: "New application", Active: "apps", CSRF: s.csrfToken(r.Context()),
		User: currentUser(r), Data: adminAppFormData{Presets: integrationPresets},
	})
}

func parseAppForm(r *http.Request) appForm {
	f := appForm{
		Name:           strings.TrimSpace(r.PostFormValue("name")),
		Slug:           strings.TrimSpace(r.PostFormValue("slug")),
		Kind:           r.PostFormValue("kind"),
		Description:    strings.TrimSpace(r.PostFormValue("description")),
		LaunchURL:      strings.TrimSpace(r.PostFormValue("launch_url")),
		RedirectURIs:   r.PostFormValue("redirect_uris"),
		PostLogoutURIs: r.PostFormValue("post_logout_uris"),
		BackchannelURI: strings.TrimSpace(r.PostFormValue("backchannel_logout_uri")),
		IDTokenAlg:     strings.TrimSpace(r.PostFormValue("id_token_signed_response_alg")),
		ProxyHosts:     r.PostFormValue("proxy_hosts"),
		Public:         r.PostFormValue("client_type") == "public",
		AccessTTL:      ttlField(r.PostFormValue("access_ttl"), 300),
		RefreshTTL:     ttlField(r.PostFormValue("refresh_ttl"), 30*24*3600),
		IDTTL:          ttlField(r.PostFormValue("id_ttl"), 3600),
		Preset:         r.PostFormValue("preset"),
	}
	if f.Kind != "proxy" {
		f.Kind = "oidc"
	}
	return f
}

// ttlField returns the submitted lifetime, or def when the field was not
// part of the form (creation uses the defaults).
func ttlField(raw string, def int64) string {
	if strings.TrimSpace(raw) == "" {
		return formatDurationSeconds(def)
	}
	return raw
}

// parseHostList reads one host[:port] per line, lowercased and without a
// trailing dot (the form forward auth compares, see normalizeHost).
func parseHostList(raw string) []string {
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, trimHostDot(strings.ToLower(line)))
		}
	}
	return out
}

// hostEntry is a bare hostname with an optional port: no scheme, path,
// wildcard or user info.
var hostEntry = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:[0-9]{1,5})?$`)

// invalidHost returns the first entry that is not a bare host[:port], or
// "". Forward auth matches hosts exactly, so an entry such as
// "https://app.example.com" or "*.example.com" would never match and leave
// the application unprotected by its policy.
func invalidHost(hosts []string) string {
	for _, h := range hosts {
		if !hostEntry.MatchString(h) {
			return h
		}
	}
	return ""
}

// validate checks common fields and, for OIDC apps, the redirect URIs.
// Proxy apps validate their hosts via validateProxy.
func (f *appForm) validate() (redirects, postLogout []string, err error) {
	if f.Name == "" {
		return nil, nil, errorf("Name is required.")
	}
	if f.Slug == "" {
		f.Slug = slugify(f.Name)
	} else {
		f.Slug = slugify(f.Slug)
	}
	if f.Slug == "" {
		return nil, nil, errorf("Slug must contain at least one letter or digit.")
	}
	if f.LaunchURL != "" {
		if _, perr := url.ParseRequestURI(f.LaunchURL); perr != nil {
			return nil, nil, errorf("Launch URL must be a valid absolute URL.")
		}
	}
	if f.Kind == "proxy" {
		hosts := parseHostList(f.ProxyHosts)
		if len(hosts) == 0 {
			return nil, nil, errorf("At least one protected host is required.")
		}
		if bad := invalidHost(hosts); bad != "" {
			return nil, nil, errorf("Protected hosts: %q is not a host name. Enter one host per line, such as app.example.com, without https:// or a path.", bad)
		}
		return nil, nil, nil
	}
	redirects, bad := parseURIList(f.RedirectURIs)
	if bad != "" {
		return nil, nil, errorf("Redirect URIs: %q is not an absolute URI", bad)
	}
	if len(redirects) == 0 {
		return nil, nil, errorf("At least one redirect URI is required.")
	}
	postLogout, bad = parseURIList(f.PostLogoutURIs)
	if bad != "" {
		return nil, nil, errorf("Post-logout redirect URIs: %q is not an absolute URI", bad)
	}
	if f.BackchannelURI != "" {
		u, perr := url.Parse(f.BackchannelURI)
		if perr != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return nil, nil, errorf("The back-channel logout URI must be an absolute http or https URL.")
		}
	}
	alg, ok := oidcserver.ParseClientAlgorithm(f.IDTokenAlg)
	if !ok {
		return nil, nil, errorf("The ID token signing algorithm must be ES256 or RS256.")
	}
	f.IDTokenAlg = alg
	return redirects, postLogout, nil
}

// unsafeRedirectSchemes would run script or read local content where a
// browser follows them (a form_post response targets the redirect URI);
// native clients use their own custom schemes, which remain allowed.
var unsafeRedirectSchemes = map[string]bool{"javascript": true, "data": true, "vbscript": true, "file": true}

// parseURIList reads one absolute URI per line; invalid is the first line
// that is not one.
func parseURIList(raw string) (uris []string, invalid string) {
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		u, err := url.Parse(line)
		if err != nil || u.Scheme == "" || unsafeRedirectSchemes[strings.ToLower(u.Scheme)] {
			return nil, line
		}
		out = append(out, line)
	}
	return out, ""
}

func slugify(s string) string {
	var b strings.Builder
	prevDash := true // avoid a leading dash
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			b.WriteRune(r)
			prevDash = false
		case !prevDash:
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func randomHex(bytes int) string {
	raw := make([]byte, bytes)
	rand.Read(raw)
	return hex.EncodeToString(raw)
}

func jsonList(items []string) string {
	if items == nil {
		items = []string{}
	}
	raw, _ := json.Marshal(items)
	return string(raw)
}

func (s *Server) handleAdminAppCreate(w http.ResponseWriter, r *http.Request) {
	form := parseAppForm(r)
	renderErr := func(msg string) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		s.render(w, r, "admin_app_new.html", pageData{
			Title: "New application", Active: "apps", CSRF: s.csrfToken(r.Context()),
			User: currentUser(r), Data: adminAppFormData{Form: form, Error: msg, Presets: integrationPresets},
		})
	}

	redirects, postLogout, err := form.validate()
	if err != nil {
		renderErr(s.tErr(r, err))
		return
	}

	now := time.Now().UTC()
	tx, err := s.store.DB.BeginTx(r.Context(), nil)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	defer tx.Rollback()
	q := s.store.Queries.WithTx(tx)

	hosts := ""
	if form.Kind == "proxy" {
		hosts = jsonList(parseHostList(form.ProxyHosts))
	}
	app, err := q.CreateApplication(r.Context(), sqlcgen.CreateApplicationParams{
		ID: uuid.NewString(), Name: form.Name, Slug: form.Slug, Kind: form.Kind,
		Description: form.Description, LaunchUrl: form.LaunchURL, ProxyHosts: hosts,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		if isUniqueViolation(err) {
			renderErr(s.t(r, "An application with this slug already exists."))
			return
		}
		s.serverError(w, r, err)
		return
	}

	// Proxy apps have no OIDC provider; nothing more to create.
	if form.Kind == "proxy" {
		if err := tx.Commit(); err != nil {
			s.serverError(w, r, err)
			return
		}
		s.audit.Record(r.Context(), currentUser(r).Username, audit.ActionAppCreate, app.Slug, "proxy", s.clientIP(r))
		http.Redirect(w, r, "/admin/applications/"+app.ID, http.StatusSeeOther)
		return
	}

	clientID := randomHex(20)
	var secret string
	var secretHash *string
	var secretEnc []byte
	if !form.Public {
		secret = randomHex(32)
		h := oidcserver.HashToken(secret)
		secretHash = &h
		if secretEnc, err = s.oidcStore.SealClientSecret(secret); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	_, err = q.CreateProvider(r.Context(), sqlcgen.CreateProviderParams{
		ID: uuid.NewString(), ApplicationID: app.ID, ClientID: clientID,
		ClientSecretHash: secretHash, ClientSecretEnc: secretEnc,
		RedirectUris: jsonList(redirects), PostLogoutRedirectUris: jsonList(postLogout),
		BackchannelLogoutUri:     form.BackchannelURI,
		IDTokenSignedResponseAlg: form.IDTokenAlg,
		Public:                   form.Public,
		AccessTokenTtlSeconds:    300, RefreshTokenTtlSeconds: 30 * 24 * 3600, IDTokenTtlSeconds: 3600,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := tx.Commit(); err != nil {
		s.serverError(w, r, err)
		return
	}

	s.audit.Record(r.Context(), currentUser(r).Username, audit.ActionAppCreate, app.Slug, "", s.clientIP(r))
	s.log.Info("application created", "app", app.Slug, "by", currentUser(r).Username)
	s.render(w, r, "admin_app_secret.html", pageData{
		Title: "Application created", Active: "apps", CSRF: s.csrfToken(r.Context()),
		User: currentUser(r),
		Data: adminAppSecretData{
			App: app, ClientID: clientID, ClientSecret: secret, Issuer: s.issuer(),
			Snippets: renderSetupSnippets(setupValues{
				Issuer: s.issuer(), ClientID: clientID, ClientSecret: secret, Public: form.Public,
			}),
			Preset: findPreset(form.Preset).ID,
		},
	})
}

func (s *Server) loadAppAndProvider(w http.ResponseWriter, r *http.Request) (sqlcgen.Application, sqlcgen.Provider, bool) {
	app, err := s.store.GetApplication(r.Context(), r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return app, sqlcgen.Provider{}, false
	}
	if err != nil {
		s.serverError(w, r, err)
		return app, sqlcgen.Provider{}, false
	}
	provider, err := s.store.GetProviderByApplication(r.Context(), app.ID)
	if err != nil {
		s.serverError(w, r, err)
		return app, provider, false
	}
	return app, provider, true
}

func (s *Server) loadApp(w http.ResponseWriter, r *http.Request) (sqlcgen.Application, bool) {
	app, err := s.store.GetApplication(r.Context(), r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return app, false
	}
	if err != nil {
		s.serverError(w, r, err)
		return app, false
	}
	return app, true
}

func (s *Server) renderAppDetail(w http.ResponseWriter, r *http.Request, app sqlcgen.Application, provider sqlcgen.Provider, errMsg string, saved bool) {
	form := appForm{
		Name: app.Name, Slug: app.Slug, Kind: app.Kind, Description: app.Description, LaunchURL: app.LaunchUrl,
		RedirectURIs:   strings.Join(decodeList(provider.RedirectUris), "\n"),
		PostLogoutURIs: strings.Join(decodeList(provider.PostLogoutRedirectUris), "\n"),
		BackchannelURI: provider.BackchannelLogoutUri,
		IDTokenAlg:     provider.IDTokenSignedResponseAlg,
		Public:         provider.Public,
		AccessTTL:      formatDurationSeconds(provider.AccessTokenTtlSeconds),
		RefreshTTL:     formatDurationSeconds(provider.RefreshTokenTtlSeconds),
		IDTTL:          formatDurationSeconds(provider.IDTokenTtlSeconds),
	}
	groups, err := s.store.ListGroups(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	boundIDs, err := s.store.ListAppPolicyGroupIDs(r.Context(), app.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	bound := make(map[string]bool, len(boundIDs))
	for _, id := range boundIDs {
		bound[id] = true
	}
	secret := s.oidcStore.OpenClientSecret(provider.ClientSecretEnc)
	s.render(w, r, "admin_app_detail.html", pageData{
		Title: app.Name, Active: "apps", CSRF: s.csrfToken(r.Context()),
		User: currentUser(r),
		Data: adminAppDetailData{
			App: app, Provider: provider, Form: form, Issuer: s.issuer(),
			Error: errMsg, Saved: saved, Groups: groups, Bound: bound,
			ClientSecret: secret,
			Snippets: renderSetupSnippets(setupValues{
				Issuer: s.issuer(), ClientID: provider.ClientID, ClientSecret: secret, Public: provider.Public,
			}),
			Preset:     "generic",
			DefaultAlg: s.oidcStore.ActiveSigningAlgorithm(),
			Algorithms: oidcserver.SupportedClientAlgorithms,
		},
	})
}

func (s *Server) handleAdminAppDetail(w http.ResponseWriter, r *http.Request) {
	app, ok := s.loadApp(w, r)
	if !ok {
		return
	}
	if app.Kind == "proxy" {
		s.renderProxyDetail(w, r, app, "", r.URL.Query().Get("saved") == "1")
		return
	}
	provider, err := s.store.GetProviderByApplication(r.Context(), app.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.renderAppDetail(w, r, app, provider, "", r.URL.Query().Get("saved") == "1")
}

func (s *Server) handleAdminAppUpdate(w http.ResponseWriter, r *http.Request) {
	app, ok := s.loadApp(w, r)
	if !ok {
		return
	}
	if app.Kind == "proxy" {
		s.handleAdminProxyUpdate(w, r, app)
		return
	}
	provider, err := s.store.GetProviderByApplication(r.Context(), app.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	form := parseAppForm(r)
	form.Kind = "oidc"

	redirects, postLogout, err := form.validate()
	var accessTTL, refreshTTL, idTTL int64
	if err == nil {
		accessTTL, refreshTTL, idTTL, err = form.lifetimes()
	}
	if err != nil {
		app.Name, app.Slug, app.LaunchUrl = form.Name, form.Slug, form.LaunchURL
		w.WriteHeader(http.StatusUnprocessableEntity)
		s.renderAppDetail(w, r, app, provider, s.tErr(r, err), false)
		return
	}

	now := time.Now().UTC()
	if err := s.store.UpdateApplication(r.Context(), sqlcgen.UpdateApplicationParams{
		Name: form.Name, Slug: form.Slug, Description: form.Description, LaunchUrl: form.LaunchURL,
		ProxyHosts: app.ProxyHosts, UpdatedAt: now, ID: app.ID,
	}); err != nil {
		if isUniqueViolation(err) {
			s.renderAppDetail(w, r, app, provider, s.t(r, "An application with this slug already exists."), false)
			return
		}
		s.serverError(w, r, err)
		return
	}
	// Publish the key of the chosen algorithm before the application can
	// be issued a token signed with it.
	if err := s.oidcStore.EnsureSigningKey(r.Context(), form.IDTokenAlg); err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.store.UpdateProviderRedirects(r.Context(), sqlcgen.UpdateProviderRedirectsParams{
		RedirectUris: jsonList(redirects), PostLogoutRedirectUris: jsonList(postLogout),
		BackchannelLogoutUri:     form.BackchannelURI,
		IDTokenSignedResponseAlg: form.IDTokenAlg,
		AccessTokenTtlSeconds:    accessTTL, RefreshTokenTtlSeconds: refreshTTL,
		IDTokenTtlSeconds: idTTL, UpdatedAt: now, ID: provider.ID,
	}); err != nil {
		s.serverError(w, r, err)
		return
	}

	// Client type change: switching to public drops the secret (PKCE is
	// enforced instead); switching to confidential mints a fresh one,
	// visible in the Credentials section.
	if form.Public != provider.Public {
		var secretHash *string
		var secretEnc []byte
		if !form.Public {
			secret := randomHex(32)
			h := oidcserver.HashToken(secret)
			secretHash = &h
			if secretEnc, err = s.oidcStore.SealClientSecret(secret); err != nil {
				s.serverError(w, r, err)
				return
			}
		}
		if err := s.store.UpdateProviderType(r.Context(), sqlcgen.UpdateProviderTypeParams{
			Public: form.Public, ClientSecretHash: secretHash, ClientSecretEnc: secretEnc,
			UpdatedAt: now, ID: provider.ID,
		}); err != nil {
			s.serverError(w, r, err)
			return
		}
	}

	// Replace the group access policy.
	if err := s.replacePolicy(r, app.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit.Record(r.Context(), currentUser(r).Username, audit.ActionAppUpdate, app.Slug, "", s.clientIP(r))
	http.Redirect(w, r, "/admin/applications/"+app.ID+"?saved=1", http.StatusSeeOther)
}

func (s *Server) handleAdminAppRotateSecret(w http.ResponseWriter, r *http.Request) {
	app, provider, ok := s.loadAppAndProvider(w, r)
	if !ok {
		return
	}
	if provider.Public {
		s.renderError(w, r, http.StatusBadRequest, s.t(r, "No secret to rotate"),
			s.t(r, "This is a public client: it authenticates with PKCE and has no client secret."))
		return
	}
	secret := randomHex(32)
	h := oidcserver.HashToken(secret)
	enc, err := s.oidcStore.SealClientSecret(secret)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.store.UpdateProviderSecret(r.Context(), sqlcgen.UpdateProviderSecretParams{
		ClientSecretHash: &h, ClientSecretEnc: enc, UpdatedAt: time.Now().UTC(), ID: provider.ID,
	}); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit.Record(r.Context(), currentUser(r).Username, audit.ActionSecretRotate, app.Slug, "", s.clientIP(r))
	s.log.Info("client secret rotated", "app", app.Slug, "by", currentUser(r).Username)
	s.render(w, r, "admin_app_secret.html", pageData{
		Title: "Secret rotated", Active: "apps", CSRF: s.csrfToken(r.Context()),
		User: currentUser(r),
		Data: adminAppSecretData{
			App: app, ClientID: provider.ClientID, ClientSecret: secret, Issuer: s.issuer(), Rotated: true,
			Snippets: renderSetupSnippets(setupValues{Issuer: s.issuer(), ClientID: provider.ClientID, ClientSecret: secret}),
			Preset:   "generic",
		},
	})
}

func (s *Server) handleAdminAppDelete(w http.ResponseWriter, r *http.Request) {
	app, ok := s.loadApp(w, r)
	if !ok {
		return
	}
	if err := s.store.DeleteApplication(r.Context(), app.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit.Record(r.Context(), currentUser(r).Username, audit.ActionAppDelete, app.Slug, "", s.clientIP(r))
	s.log.Info("application deleted", "app", app.Slug, "by", currentUser(r).Username)
	http.Redirect(w, r, "/admin/applications?deleted=1", http.StatusSeeOther)
}

// --- Proxy (forward-auth) applications -------------------------------------

type adminProxyDetailData struct {
	App    sqlcgen.Application
	Form   appForm
	Groups []sqlcgen.Group
	Bound  map[string]bool
	OutURL string
	Error  string
	Saved  bool
}

func (s *Server) renderProxyDetail(w http.ResponseWriter, r *http.Request, app sqlcgen.Application, errMsg string, saved bool) {
	form := appForm{
		Name: app.Name, Slug: app.Slug, Kind: "proxy", Description: app.Description,
		LaunchURL: app.LaunchUrl, ProxyHosts: strings.Join(decodeList(app.ProxyHosts), "\n"),
	}
	groups, err := s.store.ListGroups(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	boundIDs, err := s.store.ListAppPolicyGroupIDs(r.Context(), app.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	bound := make(map[string]bool, len(boundIDs))
	for _, id := range boundIDs {
		bound[id] = true
	}
	s.render(w, r, "admin_proxy_detail.html", pageData{
		Title: app.Name, Active: "apps", CSRF: s.csrfToken(r.Context()),
		User: currentUser(r),
		Data: adminProxyDetailData{
			App: app, Form: form, Groups: groups, Bound: bound,
			OutURL: s.issuer() + "/outpost/auth", Error: errMsg, Saved: saved,
		},
	})
}

func (s *Server) handleAdminProxyUpdate(w http.ResponseWriter, r *http.Request, app sqlcgen.Application) {
	form := parseAppForm(r)
	form.Kind = "proxy"
	if _, _, err := form.validate(); err != nil {
		app.Name, app.Slug, app.Description = form.Name, form.Slug, form.Description
		app.LaunchUrl, app.ProxyHosts = form.LaunchURL, jsonList(parseHostList(form.ProxyHosts))
		w.WriteHeader(http.StatusUnprocessableEntity)
		s.renderProxyDetail(w, r, app, s.tErr(r, err), false)
		return
	}

	now := time.Now().UTC()
	if err := s.store.UpdateApplication(r.Context(), sqlcgen.UpdateApplicationParams{
		Name: form.Name, Slug: form.Slug, Description: form.Description, LaunchUrl: form.LaunchURL,
		ProxyHosts: jsonList(parseHostList(form.ProxyHosts)), UpdatedAt: now, ID: app.ID,
	}); err != nil {
		if isUniqueViolation(err) {
			s.renderProxyDetail(w, r, app, s.t(r, "An application with this slug already exists."), false)
			return
		}
		s.serverError(w, r, err)
		return
	}
	if err := s.replacePolicy(r, app.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit.Record(r.Context(), currentUser(r).Username, audit.ActionAppUpdate, app.Slug, "proxy", s.clientIP(r))
	http.Redirect(w, r, "/admin/applications/"+app.ID+"?saved=1", http.StatusSeeOther)
}

// replacePolicy resets an application's access settings from the submitted
// form — its two-factor requirement and its group policy: access=everyone opens it to every authenticated user,
// access=groups restricts it to the policy_groups values (possibly none,
// which locks it). Without an access field, any group restricts it.
func (s *Server) replacePolicy(r *http.Request, appID string) error {
	groups := r.PostForm["policy_groups"]
	restricted := len(groups) > 0
	switch r.PostFormValue("access") {
	case "everyone":
		restricted, groups = false, nil
	case "groups":
		restricted = true
	}
	tx, err := s.store.DB.BeginTx(r.Context(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	q := s.store.Queries.WithTx(tx)
	if err := q.DeleteAppPolicies(r.Context(), appID); err != nil {
		return err
	}
	for _, groupID := range groups {
		if err := q.AddAppPolicy(r.Context(), sqlcgen.AddAppPolicyParams{
			ApplicationID: appID, GroupID: groupID,
		}); err != nil {
			return err
		}
	}
	if err := q.SetApplicationRestricted(r.Context(), sqlcgen.SetApplicationRestrictedParams{
		Restricted: restricted, ID: appID,
	}); err != nil {
		return err
	}
	if err := q.SetApplicationRequireMFA(r.Context(), sqlcgen.SetApplicationRequireMFAParams{
		RequireMfa: r.PostFormValue("require_mfa") == "on", ID: appID,
	}); err != nil {
		return err
	}
	return tx.Commit()
}

// --- Icons -----------------------------------------------------------------

// handleAppIcon serves an application's tile: the uploaded icon framed in
// a square (see appicon). Pages link it with ?v=<updated_at> so a new
// icon or framing shows up at once despite the cache.
func (s *Server) handleAppIcon(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	row, err := s.store.GetApplicationIcon(r.Context(), id)
	if err != nil || len(row.Icon) == 0 || row.IconMime == nil {
		http.NotFound(w, r)
		return
	}
	tile := row.IconTile
	if len(tile) == 0 {
		// Uploaded before tiles existed: render it once and keep it. An
		// image that does not decode is served as uploaded.
		if tile, err = appicon.Render(row.Icon, row.IconFit, row.IconBg); err == nil {
			if err := s.store.SetApplicationIconTile(r.Context(), sqlcgen.SetApplicationIconTileParams{
				IconTile: tile, ID: id,
			}); err != nil {
				s.log.Warn("cache application icon tile", "app", id, "err", err)
			}
		}
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	if len(tile) == 0 {
		w.Header().Set("Content-Type", *row.IconMime)
		w.Write(row.Icon)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Write(tile)
}

func (s *Server) handleAppIconUpload(w http.ResponseWriter, r *http.Request) {
	app, ok := s.loadApp(w, r)
	if !ok {
		return
	}
	back := "/admin/applications/" + app.ID
	if err := r.ParseMultipartForm(maxUploadPhotoSize); err != nil {
		s.renderError(w, r, http.StatusRequestEntityTooLarge, s.t(r, "Icon too large"),
			s.t(r, "The icon must be smaller than 1 MB."))
		return
	}
	file, _, err := r.FormFile("icon")
	if err != nil {
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	}
	defer file.Close()
	icon, err := io.ReadAll(io.LimitReader(file, maxUploadPhotoSize+1))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	mime := http.DetectContentType(icon)
	var tile []byte
	if len(icon) <= maxUploadPhotoSize && slices.Contains(allowedPhotoTypes, mime) {
		// The tile keeps the application's framing settings. An image that
		// does not decode leaves it empty and is refused below.
		if rendered, err := appicon.Render(icon, app.IconFit, app.IconBg); err == nil {
			tile = rendered
		}
	}
	if len(tile) == 0 {
		s.renderError(w, r, http.StatusBadRequest, s.t(r, "Unsupported image"),
			s.t(r, "Use a JPEG, PNG, WebP or GIF up to 1 MB."))
		return
	}
	if err := s.store.UpdateApplicationIcon(r.Context(), sqlcgen.UpdateApplicationIconParams{
		Icon: icon, IconMime: &mime, IconTile: tile, UpdatedAt: time.Now().UTC(), ID: app.ID,
	}); err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// handleAppIconStyle saves how the icon is framed in its tile and renders
// the tile again from the original upload.
func (s *Server) handleAppIconStyle(w http.ResponseWriter, r *http.Request) {
	app, ok := s.loadApp(w, r)
	if !ok {
		return
	}
	fit, bg := r.PostFormValue("icon_fit"), r.PostFormValue("icon_bg")
	if !appicon.ValidFit(fit) || !appicon.ValidBackground(bg) {
		s.renderError(w, r, http.StatusBadRequest, s.t(r, "Invalid icon settings"),
			s.t(r, "Choose a framing and a background from the lists."))
		return
	}
	var tile []byte
	if len(app.Icon) > 0 {
		var err error
		if tile, err = appicon.Render(app.Icon, fit, bg); err != nil {
			// Kept as uploaded; handleAppIcon serves the original.
			s.log.Warn("render application icon", "app", app.Slug, "err", err)
		}
	}
	if err := s.store.UpdateApplicationIconStyle(r.Context(), sqlcgen.UpdateApplicationIconStyleParams{
		IconFit: fit, IconBg: bg, IconTile: tile, UpdatedAt: time.Now().UTC(), ID: app.ID,
	}); err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/admin/applications/"+app.ID+"?saved=1", http.StatusSeeOther)
}

func (s *Server) handleAppIconDelete(w http.ResponseWriter, r *http.Request) {
	app, ok := s.loadApp(w, r)
	if !ok {
		return
	}
	if err := s.store.UpdateApplicationIcon(r.Context(), sqlcgen.UpdateApplicationIconParams{
		Icon: nil, IconMime: nil, UpdatedAt: time.Now().UTC(), ID: app.ID,
	}); err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/admin/applications/"+app.ID, http.StatusSeeOther)
}

func (s *Server) issuer() string {
	return strings.TrimSuffix(s.cfg.BaseURL, "/")
}

func decodeList(raw string) []string {
	var out []string
	json.Unmarshal([]byte(raw), &out)
	return out
}

func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	// SQLite and PostgreSQL word this differently.
	return strings.Contains(msg, "UNIQUE constraint failed") ||
		strings.Contains(msg, "duplicate key value")
}
