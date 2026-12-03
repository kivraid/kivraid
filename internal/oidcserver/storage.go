// Package oidcserver implements the OpenID Connect provider on top of the
// SQLite store, using zitadel/oidc's op framework for protocol handling.
package oidcserver

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/kivraid/kivraid/internal/secrets"
	"github.com/kivraid/kivraid/internal/store"
	"github.com/kivraid/kivraid/internal/store/sqlcgen"
)

const (
	// authRequestTTL bounds how long a login flow may take before the
	// pending authorization request is garbage-collected.
	authRequestTTL = time.Hour

	ScopeGroups = "groups"
)

type Storage struct {
	store  *store.Store
	issuer string // base URL, used to build absolute claim URLs
	// clientSecretKey encrypts OAuth client secrets at rest so the admin
	// can display them again.
	clientSecretKey [32]byte
	// signingSealKey seals private signing keys at rest; kept so keys can
	// be rotated at runtime.
	signingSealKey [32]byte

	// defaultAlg is the instance algorithm (oidc.signing_algorithm), used
	// for applications without an id_token_signed_response_alg setting.
	defaultAlg jose.SignatureAlgorithm

	// keyMu guards the signing material, which rotation and the first use
	// of an algorithm swap out while the provider may be signing tokens
	// concurrently.
	keyMu sync.RWMutex
	// genMu serializes the creation of a key on first use of an algorithm.
	genMu sync.Mutex
	// signers holds the key tokens are signed with, per algorithm: the
	// instance default always, and every other algorithm that has a key
	// (generated when an application first asks for it).
	signers map[jose.SignatureAlgorithm]*signingKey
	keys    []op.Key // all active public keys, published in the JWKS

	// accessCheck, set by the web layer, decides whether a user may still
	// use a client: the account is active and the application's access
	// policy admits them. Refresh runs it, since policies change after a
	// refresh token is issued.
	accessCheck func(ctx context.Context, clientID, userID string) (bool, error)
}

// SetAccessCheck installs the policy check run on every refresh.
func (s *Storage) SetAccessCheck(check func(ctx context.Context, clientID, userID string) (bool, error)) {
	s.accessCheck = check
}

var _ op.Storage = (*Storage)(nil)
var _ op.CanSetUserinfoFromRequest = (*Storage)(nil)

// NewStorage loads the signing keys, generating the missing ones: a key for
// the instance algorithm alg, and one for each algorithm an application
// asks for, so its key is in the JWKS before the first token it signs.
func NewStorage(ctx context.Context, st *store.Store, sealKey, clientSecretKey [32]byte, issuer string, alg jose.SignatureAlgorithm) (*Storage, error) {
	want := []jose.SignatureAlgorithm{alg}
	used, err := st.ListClientSigningAlgorithms(ctx)
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	for _, u := range used {
		if a := clientAlgorithm(u); a != "" && !slices.Contains(want, a) {
			want = append(want, a)
		}
	}
	signers, all, err := loadSigningKeys(ctx, st, sealKey, want...)
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	return &Storage{
		store:           st,
		issuer:          issuer,
		clientSecretKey: clientSecretKey,
		signingSealKey:  sealKey,
		defaultAlg:      alg,
		signers:         signers,
		keys:            publicKeys(all),
	}, nil
}

// publicKeys wraps decrypted signing keys as JWKS entries.
func publicKeys(all []*signingKey) []op.Key {
	keys := make([]op.Key, len(all))
	for i, k := range all {
		keys[i] = publicKey{k}
	}
	return keys
}

// RotateSigningKey generates a fresh key for every algorithm in use and
// makes each the signer of its algorithm. Existing keys stay active and
// published in the JWKS, so tokens issued before the rotation keep
// verifying until they expire.
func (s *Storage) RotateSigningKey(ctx context.Context) error {
	for _, alg := range s.SigningAlgorithmsInUse() {
		if _, err := generateAndStoreKey(ctx, s.store, s.signingSealKey, jose.SignatureAlgorithm(alg)); err != nil {
			return err
		}
	}
	// Reload the full set; the just-created keys are the newest and become
	// the signers (GetActiveSigningKeys orders by created_at DESC).
	return s.reloadKeys(ctx)
}

// reloadKeys reads the active keys from the store again, generating a key
// for each algorithm of want that has none (the instance algorithm always).
// Reading first picks up a key another Kivraid instance sharing the
// database may have created.
func (s *Storage) reloadKeys(ctx context.Context, want ...jose.SignatureAlgorithm) error {
	signers, all, err := loadSigningKeys(ctx, s.store, s.signingSealKey, append(want, s.defaultAlg)...)
	if err != nil {
		return err
	}
	s.keyMu.Lock()
	s.signers = signers
	s.keys = publicKeys(all)
	s.keyMu.Unlock()
	return nil
}

// signer returns the key that signs with alg, creating it on first use.
// The new key joins the JWKS before any token it signs is handed out.
func (s *Storage) signer(ctx context.Context, alg jose.SignatureAlgorithm) (*signingKey, error) {
	s.keyMu.RLock()
	k := s.signers[alg]
	s.keyMu.RUnlock()
	if k != nil {
		return k, nil
	}
	// Serialize generation so concurrent first uses do not each mint a key.
	s.genMu.Lock()
	defer s.genMu.Unlock()
	s.keyMu.RLock()
	k = s.signers[alg]
	s.keyMu.RUnlock()
	if k != nil {
		return k, nil
	}
	if err := s.reloadKeys(ctx, alg); err != nil {
		return nil, err
	}
	s.keyMu.RLock()
	defer s.keyMu.RUnlock()
	return s.signers[alg], nil
}

// EnsureSigningKey makes sure a key for an application's ID token
// algorithm exists and is published, so relying parties can fetch it from
// the JWKS before the first token it signs. alg is "" (the instance
// default, always present), "ES256" or "RS256".
func (s *Storage) EnsureSigningKey(ctx context.Context, alg string) error {
	a, ok := ParseClientAlgorithm(alg)
	if !ok {
		return fmt.Errorf("unsupported ID token signing algorithm %q", alg)
	}
	if a == "" {
		return nil
	}
	_, err := s.signer(ctx, jose.SignatureAlgorithm(a))
	return err
}

// KeyRetirementGrace is how long previous keys stay published after the
// current signer took over. Tokens signed with them (ID and access tokens
// live at most one day) have long expired by then, and relying parties
// have refreshed their cached JWKS.
const KeyRetirementGrace = 7 * 24 * time.Hour

// MaintainSigningKeys rotates the signers once they are older than
// rotateEvery (0 disables automatic rotation) and unpublishes the previous
// keys of an algorithm once its signer has been in service for
// KeyRetirementGrace. Each algorithm is handled on its own: the signer of
// one never retires the keys of the other. It reports whether it rotated
// and how many keys it retired. Run it periodically.
func (s *Storage) MaintainSigningKeys(ctx context.Context, rotateEvery time.Duration, now time.Time) (rotated bool, retired int64, err error) {
	s.keyMu.RLock()
	current := make([]*signingKey, 0, len(s.signers))
	for _, k := range s.signers {
		current = append(current, k)
	}
	s.keyMu.RUnlock()

	if rotateEvery > 0 {
		for _, k := range current {
			if now.Sub(k.created) < rotateEvery {
				continue
			}
			if _, err := generateAndStoreKey(ctx, s.store, s.signingSealKey, k.alg); err != nil {
				return rotated, 0, err
			}
			rotated = true
		}
		if rotated {
			return true, 0, s.reloadKeys(ctx)
		}
	}
	for _, k := range current {
		if now.Sub(k.created) < KeyRetirementGrace {
			continue
		}
		n, err := s.store.RetireSigningKeysExcept(ctx, sqlcgen.RetireSigningKeysExceptParams{
			Alg: string(k.alg), ID: k.id,
		})
		if err != nil {
			return false, retired, err
		}
		retired += n
	}
	if retired == 0 {
		return false, 0, nil
	}
	return false, retired, s.reloadKeys(ctx)
}

// SigningKeyCreated reports when the oldest current signing key was
// generated: the next one due for rotation.
func (s *Storage) SigningKeyCreated() time.Time {
	s.keyMu.RLock()
	defer s.keyMu.RUnlock()
	var oldest time.Time
	for _, k := range s.signers {
		if oldest.IsZero() || k.created.Before(oldest) {
			oldest = k.created
		}
	}
	return oldest
}

// SealClientSecret encrypts a client secret for storage.
func (s *Storage) SealClientSecret(secret string) ([]byte, error) {
	return secrets.Seal(s.clientSecretKey, []byte(secret))
}

// OpenClientSecret decrypts a stored client secret; empty when absent
// (legacy hashed-only rows) or undecryptable.
func (s *Storage) OpenClientSecret(sealed []byte) string {
	if len(sealed) == 0 {
		return ""
	}
	plain, err := secrets.Open(s.clientSecretKey, sealed)
	if err != nil {
		return ""
	}
	return string(plain)
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return oidc.ErrInvalidRequest().WithDescription("not found")
	}
	return err
}

// --- Auth requests -------------------------------------------------------

func (s *Storage) CreateAuthRequest(ctx context.Context, r *oidc.AuthRequest, userID string) (op.AuthRequest, error) {
	// Only S256 is advertised. "plain" (also the default when the method is
	// omitted) puts the verifier itself in the authorization URL, so
	// whoever sees that URL can redeem the code.
	if r.CodeChallenge != "" && r.CodeChallengeMethod != oidc.CodeChallengeMethodS256 {
		return nil, oidc.ErrInvalidRequest().WithDescription("code_challenge_method must be S256")
	}
	now := time.Now().UTC()
	// Opportunistic cleanup keeps the table from growing without a
	// dedicated background job.
	_ = s.store.DeleteExpiredAuthRequests(ctx, now.Add(-authRequestTTL))

	req := newAuthRequest(uuid.NewString(), r, now)
	if userID != "" {
		req.UserID = userID
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if err := s.store.CreateAuthRequest(ctx, sqlcgen.CreateAuthRequestParams{
		ID: req.ID, Request: string(raw), CreatedAt: now,
	}); err != nil {
		return nil, err
	}
	return req, nil
}

func (s *Storage) authRequestFromRow(row sqlcgen.AuthRequest) (*authRequest, error) {
	var req authRequest
	if err := json.Unmarshal([]byte(row.Request), &req); err != nil {
		return nil, err
	}
	if time.Since(req.CreatedAt) > authRequestTTL {
		return nil, oidc.ErrInvalidRequest().WithDescription("authorization request expired")
	}
	return &req, nil
}

func (s *Storage) AuthRequestByID(ctx context.Context, id string) (op.AuthRequest, error) {
	row, err := s.store.GetAuthRequestByID(ctx, id)
	if err != nil {
		return nil, notFound(err)
	}
	return s.authRequestFromRow(row)
}

func (s *Storage) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	row, err := s.store.GetAuthRequestByCode(ctx, &code)
	if err != nil {
		return nil, notFound(err)
	}
	return s.authRequestFromRow(row)
}

func (s *Storage) SaveAuthCode(ctx context.Context, id string, code string) error {
	return s.store.SetAuthRequestCode(ctx, sqlcgen.SetAuthRequestCodeParams{Code: &code, ID: id})
}

func (s *Storage) DeleteAuthRequest(ctx context.Context, id string) error {
	return s.store.DeleteAuthRequest(ctx, id)
}

// ClientIDForAuthRequest returns the client a pending authorization
// request belongs to, so the web layer can enforce access policies
// before completing it.
func (s *Storage) ClientIDForAuthRequest(ctx context.Context, id string) (string, error) {
	row, err := s.store.GetAuthRequestByID(ctx, id)
	if err != nil {
		return "", notFound(err)
	}
	req, err := s.authRequestFromRow(row)
	if err != nil {
		return "", err
	}
	return req.ClientID, nil
}

// AuthRequestNeedsLogin reports whether a pending authorization request
// asks for a fresher sign-in than the session's (prompt=login, max_age).
func (s *Storage) AuthRequestNeedsLogin(ctx context.Context, id string, loginAt time.Time) (bool, error) {
	row, err := s.store.GetAuthRequestByID(ctx, id)
	if err != nil {
		return false, notFound(err)
	}
	req, err := s.authRequestFromRow(row)
	if err != nil {
		return false, err
	}
	return req.needsFreshLogin(loginAt, time.Now().UTC()), nil
}

// CompleteAuthRequest binds the authenticated user and their Kivraid
// session (sid, sign-in time and methods) to a pending authorization
// request, and records that the session signed in to the client for
// back-channel logout. Called by the web layer after login.
func (s *Storage) CompleteAuthRequest(ctx context.Context, id, userID, sid string, authTime time.Time, amr []string) error {
	row, err := s.store.GetAuthRequestByID(ctx, id)
	if err != nil {
		return notFound(err)
	}
	req, err := s.authRequestFromRow(row)
	if err != nil {
		return err
	}
	// A request is completed once, by one browser session: completing it
	// again would rebind it to whoever opened the resume link last.
	if req.IsDone {
		return oidc.ErrInvalidRequest().WithDescription("authorization request already completed")
	}
	now := time.Now().UTC()
	if authTime.IsZero() {
		authTime = now
	}
	req.UserID = userID
	req.AuthTime = authTime.UTC()
	req.IsDone = true
	req.SessionID = sid
	req.AMR = amr
	if req.AMR == nil {
		req.AMR = []string{}
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return err
	}
	if err := s.store.UpdateAuthRequest(ctx, sqlcgen.UpdateAuthRequestParams{Request: string(raw), ID: id}); err != nil {
		return err
	}
	if sid == "" {
		return nil
	}
	return s.store.RecordOIDCSession(ctx, sqlcgen.RecordOIDCSessionParams{
		Sid: sid, ClientID: req.ClientID, UserID: userID, CreatedAt: now,
	})
}

// AuthRequestSessionID returns the Kivraid session (sid) that completed an
// authorization request, or "" while it is pending. The web layer only
// hands the authorization response to that session.
func (s *Storage) AuthRequestSessionID(ctx context.Context, id string) (string, error) {
	row, err := s.store.GetAuthRequestByID(ctx, id)
	if err != nil {
		return "", notFound(err)
	}
	req, err := s.authRequestFromRow(row)
	if err != nil {
		return "", err
	}
	return req.SessionID, nil
}

// sessionIDOf returns the Kivraid session a token request belongs to, or
// "" for tokens issued before sessions were tracked.
func sessionIDOf(req any) string {
	if r, ok := req.(interface{ sessionID() string }); ok {
		return r.sessionID()
	}
	return ""
}

// --- Tokens --------------------------------------------------------------

func clientIDFromRequest(req op.TokenRequest) string {
	if r, ok := req.(interface{ GetClientID() string }); ok {
		return r.GetClientID()
	}
	if aud := req.GetAudience(); len(aud) > 0 {
		return aud[0]
	}
	return ""
}

func encodeJSONList(items []string) string {
	if items == nil {
		items = []string{}
	}
	raw, _ := json.Marshal(items)
	return string(raw)
}

func (s *Storage) CreateAccessToken(ctx context.Context, req op.TokenRequest) (string, time.Time, error) {
	clientID := clientIDFromRequest(req)
	id, exp, err := s.insertAccessToken(ctx, req, clientID, nil)
	return id, exp, err
}

func (s *Storage) insertAccessToken(ctx context.Context, req op.TokenRequest, clientID string, refreshTokenID *string) (string, time.Time, error) {
	provider, err := s.store.GetProviderByClientID(ctx, clientID)
	if err != nil {
		return "", time.Time{}, notFound(err)
	}
	now := time.Now().UTC()
	exp := now.Add(time.Duration(provider.AccessTokenTtlSeconds) * time.Second)
	id := uuid.NewString()
	err = s.store.CreateAccessToken(ctx, sqlcgen.CreateAccessTokenParams{
		ID:             id,
		UserID:         req.GetSubject(),
		ClientID:       clientID,
		Scopes:         encodeJSONList(req.GetScopes()),
		Audience:       encodeJSONList(req.GetAudience()),
		RefreshTokenID: refreshTokenID,
		ExpiresAt:      exp,
		CreatedAt:      now,
	})
	if err != nil {
		return "", time.Time{}, err
	}
	return id, exp, nil
}

func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (s *Storage) CreateAccessAndRefreshTokens(ctx context.Context, req op.TokenRequest, currentRefreshToken string) (string, string, time.Time, error) {
	clientID := clientIDFromRequest(req)
	now := time.Now().UTC()

	authTime := now
	var amr []string
	if r, ok := req.(interface{ GetAuthTime() time.Time }); ok && !r.GetAuthTime().IsZero() {
		authTime = r.GetAuthTime().UTC()
	}
	if r, ok := req.(interface{ GetAMR() []string }); ok {
		amr = r.GetAMR()
	}

	// Refresh token rotation: the presented token (and the access tokens
	// minted from it) die with the exchange.
	if currentRefreshToken != "" {
		oldID := HashToken(currentRefreshToken)
		if err := s.store.DeleteAccessTokensByRefreshToken(ctx, &oldID); err != nil {
			return "", "", time.Time{}, err
		}
		// Claim the presented token by deleting it: of two exchanges racing
		// with the same (possibly stolen) token, only the one that deleted
		// it gets new tokens.
		n, err := s.store.DeleteRefreshToken(ctx, oldID)
		if err != nil {
			return "", "", time.Time{}, err
		}
		if n == 0 {
			return "", "", time.Time{}, op.ErrInvalidRefreshToken
		}
	}

	provider, err := s.store.GetProviderByClientID(ctx, clientID)
	if err != nil {
		return "", "", time.Time{}, notFound(err)
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", time.Time{}, err
	}
	refreshValue := hex.EncodeToString(raw)
	refreshID := HashToken(refreshValue)

	if err := s.store.CreateRefreshToken(ctx, sqlcgen.CreateRefreshTokenParams{
		ID:        refreshID,
		UserID:    req.GetSubject(),
		ClientID:  clientID,
		Scopes:    encodeJSONList(req.GetScopes()),
		Audience:  encodeJSONList(req.GetAudience()),
		Amr:       encodeJSONList(amr),
		AuthTime:  authTime,
		ExpiresAt: now.Add(time.Duration(provider.RefreshTokenTtlSeconds) * time.Second),
		CreatedAt: now,
		SessionID: sessionIDOf(req),
	}); err != nil {
		return "", "", time.Time{}, err
	}

	accessID, exp, err := s.insertAccessToken(ctx, req, clientID, &refreshID)
	if err != nil {
		return "", "", time.Time{}, err
	}
	return accessID, refreshValue, exp, nil
}

// refreshTokenRequest adapts a refresh_tokens row to op.RefreshTokenRequest.
type refreshTokenRequest struct {
	row    sqlcgen.RefreshToken
	scopes []string
}

func (r *refreshTokenRequest) GetAMR() []string            { return decodeJSONList(r.row.Amr) }
func (r *refreshTokenRequest) GetAudience() []string       { return decodeJSONList(r.row.Audience) }
func (r *refreshTokenRequest) GetAuthTime() time.Time      { return r.row.AuthTime }
func (r *refreshTokenRequest) GetClientID() string         { return r.row.ClientID }
func (r *refreshTokenRequest) GetScopes() []string         { return r.scopes }
func (r *refreshTokenRequest) GetSubject() string          { return r.row.UserID }
func (r *refreshTokenRequest) SetCurrentScopes(s []string) { r.scopes = s }
func (r *refreshTokenRequest) sessionID() string           { return r.row.SessionID }

func (s *Storage) TokenRequestByRefreshToken(ctx context.Context, refreshToken string) (op.RefreshTokenRequest, error) {
	row, err := s.store.GetRefreshToken(ctx, HashToken(refreshToken))
	if err != nil || time.Now().UTC().After(row.ExpiresAt) {
		return nil, op.ErrInvalidRefreshToken
	}
	// A user removed from the application's groups (or an application
	// restricted since) must not keep refreshing: the token dies with the
	// access it no longer grants.
	if s.accessCheck != nil {
		allowed, err := s.accessCheck(ctx, row.ClientID, row.UserID)
		if err != nil {
			return nil, err
		}
		if !allowed {
			_ = s.store.DeleteAccessTokensByRefreshToken(ctx, &row.ID)
			_, _ = s.store.DeleteRefreshToken(ctx, row.ID)
			return nil, op.ErrInvalidRefreshToken
		}
	}
	return &refreshTokenRequest{row: row, scopes: decodeJSONList(row.Scopes)}, nil
}

func (s *Storage) GetRefreshTokenInfo(ctx context.Context, clientID string, token string) (string, string, error) {
	row, err := s.store.GetRefreshToken(ctx, HashToken(token))
	if err != nil || row.ClientID != clientID {
		return "", "", op.ErrInvalidRefreshToken
	}
	return row.UserID, row.ID, nil
}

// browserLogoutKey marks the context of an end_session request that ended
// the requesting user's Kivraid session in their browser.
type browserLogoutKey struct{}

// WithBrowserLogout tells TerminateSessionFromRequest that this end_session
// request signed userID out of their Kivraid session in this browser.
func WithBrowserLogout(ctx context.Context, userID string) context.Context {
	return context.WithValue(ctx, browserLogoutKey{}, userID)
}

// TerminateSessionFromRequest ends the application's tokens on an
// RP-initiated logout. When the user signed out in their browser, all of
// their tokens for the application go, as with TerminateSession. A request
// carrying only an id_token_hint (op accepts expired ones, as logout often
// comes after the ID token lapsed) proves possession of an ID token and
// nothing more: one leaked through a logged logout URL must not end the
// user's other sessions with the application, so only the tokens of the
// session that ID token was issued in go.
func (s *Storage) TerminateSessionFromRequest(ctx context.Context, req *op.EndSessionRequest) (string, error) {
	if req.UserID == "" || req.ClientID == "" {
		return req.RedirectURI, nil
	}
	if userID, _ := ctx.Value(browserLogoutKey{}).(string); userID == req.UserID {
		return req.RedirectURI, s.TerminateSession(ctx, req.UserID, req.ClientID)
	}
	if req.IDTokenHintClaims == nil || req.IDTokenHintClaims.SessionID == "" {
		return req.RedirectURI, nil
	}
	if err := s.store.DeleteAccessTokensBySession(ctx, sqlcgen.DeleteAccessTokensBySessionParams{
		UserID: req.UserID, ClientID: req.ClientID, SessionID: req.IDTokenHintClaims.SessionID,
	}); err != nil {
		return "", err
	}
	if err := s.store.DeleteRefreshTokensBySession(ctx, sqlcgen.DeleteRefreshTokensBySessionParams{
		UserID: req.UserID, ClientID: req.ClientID, SessionID: req.IDTokenHintClaims.SessionID,
	}); err != nil {
		return "", err
	}
	return req.RedirectURI, nil
}

func (s *Storage) TerminateSession(ctx context.Context, userID string, clientID string) error {
	if err := s.store.DeleteAccessTokensByUserClient(ctx, sqlcgen.DeleteAccessTokensByUserClientParams{
		UserID: userID, ClientID: clientID,
	}); err != nil {
		return err
	}
	return s.store.DeleteRefreshTokensByUserClient(ctx, sqlcgen.DeleteRefreshTokensByUserClientParams{
		UserID: userID, ClientID: clientID,
	})
}

func (s *Storage) RevokeToken(ctx context.Context, tokenOrTokenID string, userID string, clientID string) *oidc.Error {
	if userID != "" {
		// op passes a token ID with a subject in two cases: an access token
		// it decrypted, or a refresh token it resolved through
		// GetRefreshTokenInfo (whose ID is the token's hash). Look for an
		// access token first, then for a refresh token under that ID.
		row, err := s.store.GetAccessToken(ctx, tokenOrTokenID)
		if errors.Is(err, sql.ErrNoRows) {
			return s.revokeRefreshToken(ctx, tokenOrTokenID, clientID)
		}
		if err != nil {
			return oidc.ErrServerError().WithParent(err)
		}
		if row.ClientID != clientID {
			return oidc.ErrInvalidClient().WithDescription("token was not issued for this client")
		}
		if err := s.store.DeleteAccessToken(ctx, tokenOrTokenID); err != nil {
			return oidc.ErrServerError().WithParent(err)
		}
		return nil
	}

	// No subject: tokenOrTokenID is a raw refresh token value.
	return s.revokeRefreshToken(ctx, HashToken(tokenOrTokenID), clientID)
}

// revokeRefreshToken deletes the refresh token stored under id (the hash of
// its value) together with the access tokens minted from it. An unknown id
// is not an error: revocation is idempotent.
func (s *Storage) revokeRefreshToken(ctx context.Context, id, clientID string) *oidc.Error {
	row, err := s.store.GetRefreshToken(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return oidc.ErrServerError().WithParent(err)
	}
	if row.ClientID != clientID {
		return oidc.ErrInvalidClient().WithDescription("token was not issued for this client")
	}
	if err := s.store.DeleteAccessTokensByRefreshToken(ctx, &id); err != nil {
		return oidc.ErrServerError().WithParent(err)
	}
	if _, err := s.store.DeleteRefreshToken(ctx, id); err != nil {
		return oidc.ErrServerError().WithParent(err)
	}
	return nil
}

// SubjectFromIDTokenHint verifies an id_token_hint against the published
// signing keys and issuer, and returns its subject. Expiry is not checked:
// RP-initiated logout routinely sends an expired ID token as the hint.
func (s *Storage) SubjectFromIDTokenHint(hint string) (string, error) {
	jws, err := jose.ParseSignedCompact(hint, []jose.SignatureAlgorithm{jose.ES256, jose.RS256})
	if err != nil {
		return "", err
	}
	kid := jws.Signatures[0].Header.KeyID
	s.keyMu.RLock()
	keys := s.keys
	s.keyMu.RUnlock()
	for _, k := range keys {
		if k.ID() != kid {
			continue
		}
		payload, err := jws.Verify(k.Key())
		if err != nil {
			return "", err
		}
		var claims struct {
			Issuer  string `json:"iss"`
			Subject string `json:"sub"`
		}
		if err := json.Unmarshal(payload, &claims); err != nil {
			return "", err
		}
		if claims.Issuer != s.issuer || claims.Subject == "" {
			return "", errors.New("id_token_hint not issued here")
		}
		return claims.Subject, nil
	}
	return "", errors.New("id_token_hint signed with an unknown key")
}

// --- Signing keys --------------------------------------------------------

// SigningKey returns the key for the token being issued: the one of the
// requesting application's id_token_signed_response_alg, recorded in the
// request context by GetClientByClientID, or the instance key when the
// application has no setting or the client is not known (see clientalg.go).
func (s *Storage) SigningKey(ctx context.Context) (op.SigningKey, error) {
	alg := requestClientAlgorithm(ctx)
	if alg == "" {
		alg = s.defaultAlg
	}
	return s.signer(ctx, alg)
}

// SignatureAlgorithms feeds id_token_signing_alg_values_supported in the
// discovery document: every algorithm an application may choose, the
// instance default first.
func (s *Storage) SignatureAlgorithms(context.Context) ([]jose.SignatureAlgorithm, error) {
	algs := []jose.SignatureAlgorithm{s.defaultAlg}
	for _, a := range SupportedClientAlgorithms {
		if alg := jose.SignatureAlgorithm(a); alg != s.defaultAlg {
			algs = append(algs, alg)
		}
	}
	return algs, nil
}

func (s *Storage) KeySet(context.Context) ([]op.Key, error) {
	s.keyMu.RLock()
	defer s.keyMu.RUnlock()
	return s.keys, nil
}

// ActiveSigningAlgorithm reports the instance algorithm: the one ID tokens
// are signed with unless the application chose another.
func (s *Storage) ActiveSigningAlgorithm() string {
	return string(s.defaultAlg)
}

// SigningAlgorithmsInUse lists the algorithms that currently have a signing
// key, the instance default first.
func (s *Storage) SigningAlgorithmsInUse() []string {
	s.keyMu.RLock()
	defer s.keyMu.RUnlock()
	algs := []string{string(s.defaultAlg)}
	for _, a := range SupportedClientAlgorithms {
		if s.signers[jose.SignatureAlgorithm(a)] != nil && a != string(s.defaultAlg) {
			algs = append(algs, a)
		}
	}
	return algs
}

// PublishedKeyCount reports how many public keys the JWKS exposes (one per
// algorithm in use, plus previous keys after an algorithm switch or a key
// rotation, while tokens they signed still verify).
func (s *Storage) PublishedKeyCount() int {
	s.keyMu.RLock()
	defer s.keyMu.RUnlock()
	return len(s.keys)
}

// --- Clients & userinfo --------------------------------------------------

func (s *Storage) GetClientByClientID(ctx context.Context, clientID string) (op.Client, error) {
	provider, err := s.store.GetProviderByClientID(ctx, clientID)
	if err != nil {
		return nil, notFound(err)
	}
	// The token about to be signed for this client, if any, uses its
	// algorithm (see SigningKey).
	noteClientAlgorithm(ctx, clientAlgorithm(provider.IDTokenSignedResponseAlg))
	return client{p: provider}, nil
}

func (s *Storage) AuthorizeClientIDSecret(ctx context.Context, clientID, clientSecret string) error {
	provider, err := s.store.GetProviderByClientID(ctx, clientID)
	if err != nil {
		return notFound(err)
	}
	// Current secrets are encrypted at rest; rows created before the
	// switch only carry a hash and keep verifying until rotated.
	if stored := s.OpenClientSecret(provider.ClientSecretEnc); stored != "" {
		if subtle.ConstantTimeCompare([]byte(clientSecret), []byte(stored)) != 1 {
			return oidc.ErrInvalidClient().WithDescription("invalid client secret")
		}
		return nil
	}
	if provider.ClientSecretHash == nil {
		return oidc.ErrInvalidClient().WithDescription("client has no secret")
	}
	// Client secrets are 256-bit random values, so a fast hash comparison
	// is safe (unlike user passwords).
	if subtle.ConstantTimeCompare([]byte(HashToken(clientSecret)), []byte(*provider.ClientSecretHash)) != 1 {
		return oidc.ErrInvalidClient().WithDescription("invalid client secret")
	}
	return nil
}

// emailVerified is the email_verified claim for user: their own
// verification state, or for a directory user whether their directory's
// addresses are trusted (users who can edit their own mail attribute could
// otherwise claim someone else's address).
func (s *Storage) emailVerified(ctx context.Context, user sqlcgen.User) (bool, error) {
	if user.EmailVerified {
		return true, nil
	}
	if user.Source != "ldap" || user.LdapSourceID == nil {
		return false, nil
	}
	src, err := s.store.GetLdapSource(ctx, *user.LdapSourceID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return src.TrustEmail, nil
}

func (s *Storage) setUserinfo(ctx context.Context, ui *oidc.UserInfo, userID string, scopes []string) error {
	user, err := s.store.GetUserByID(ctx, userID)
	if err != nil {
		return notFound(err)
	}
	for _, scope := range scopes {
		switch scope {
		case oidc.ScopeOpenID:
			ui.Subject = user.ID
		case oidc.ScopeProfile:
			ui.Name = user.Name
			ui.PreferredUsername = user.Username
			ui.UpdatedAt = oidc.FromTime(user.UpdatedAt)
			// Expose the avatar as the standard `picture` claim (a URL),
			// but only when the user actually has a photo — otherwise the
			// claim is omitted rather than pointing at a 404.
			if user.PhotoMime != nil {
				ui.Picture = s.issuer + "/oidc/avatar/" + user.ID
			}
		case oidc.ScopeEmail:
			ui.Email = user.Email
			verified, err := s.emailVerified(ctx, user)
			if err != nil {
				return err
			}
			ui.EmailVerified = oidc.Bool(verified)
		case ScopeGroups:
			groups, err := s.store.ListUserGroups(ctx, user.ID)
			if err != nil {
				return err
			}
			names := make([]string, len(groups))
			for i, g := range groups {
				names[i] = g.Name
			}
			ui.AppendClaims(ScopeGroups, names)
		}
	}
	return nil
}

// SetUserinfoFromScopes is deprecated in op; SetUserinfoFromRequest is the
// implementation that matters.
func (s *Storage) SetUserinfoFromScopes(ctx context.Context, ui *oidc.UserInfo, userID, clientID string, scopes []string) error {
	return nil
}

// SetUserinfoFromRequest fills the ID token claims. It also adds the sid
// claim, which relying parties match against back-channel logout tokens.
func (s *Storage) SetUserinfoFromRequest(ctx context.Context, ui *oidc.UserInfo, req op.IDTokenRequest, scopes []string) error {
	if err := s.setUserinfo(ctx, ui, req.GetSubject(), scopes); err != nil {
		return err
	}
	if sid := sessionIDOf(req); sid != "" {
		ui.AppendClaims("sid", sid)
	}
	return nil
}

func (s *Storage) SetUserinfoFromToken(ctx context.Context, ui *oidc.UserInfo, tokenID, subject, origin string) error {
	token, err := s.store.GetAccessToken(ctx, tokenID)
	if err != nil {
		return notFound(err)
	}
	if time.Now().UTC().After(token.ExpiresAt) {
		return oidc.ErrInvalidRequest().WithDescription("token expired")
	}
	return s.setUserinfo(ctx, ui, token.UserID, decodeJSONList(token.Scopes))
}

func (s *Storage) SetIntrospectionFromToken(ctx context.Context, resp *oidc.IntrospectionResponse, tokenID, subject, clientID string) error {
	token, err := s.store.GetAccessToken(ctx, tokenID)
	if err != nil {
		return notFound(err)
	}
	// An error, not nil: op marks the token active whenever this returns
	// nil, so an expired token would have been reported active until the
	// periodic cleanup deleted it.
	if time.Now().UTC().After(token.ExpiresAt) {
		return oidc.ErrInvalidRequest().WithDescription("token expired")
	}
	// Only the audience may introspect a token.
	if !slices.Contains(decodeJSONList(token.Audience), clientID) && token.ClientID != clientID {
		return oidc.ErrInvalidClient().WithDescription("token was not issued for this client")
	}
	ui := new(oidc.UserInfo)
	if err := s.setUserinfo(ctx, ui, token.UserID, decodeJSONList(token.Scopes)); err != nil {
		return err
	}
	resp.SetUserInfo(ui)
	resp.Active = true
	resp.Scope = decodeJSONList(token.Scopes)
	resp.ClientID = token.ClientID
	resp.TokenType = oidc.BearerToken
	resp.Expiration = oidc.FromTime(token.ExpiresAt)
	resp.IssuedAt = oidc.FromTime(token.CreatedAt)
	resp.Audience = decodeJSONList(token.Audience)
	return nil
}

func (s *Storage) GetPrivateClaimsFromScopes(ctx context.Context, userID, clientID string, scopes []string) (map[string]any, error) {
	if !slices.Contains(scopes, ScopeGroups) {
		return nil, nil
	}
	groups, err := s.store.ListUserGroups(ctx, userID)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(groups))
	for i, g := range groups {
		names[i] = g.Name
	}
	return map[string]any{ScopeGroups: names}, nil
}

func (s *Storage) GetKeyByIDAndClientID(ctx context.Context, keyID, clientID string) (*jose.JSONWebKey, error) {
	return nil, errors.New("private_key_jwt is not supported")
}

func (s *Storage) ValidateJWTProfileScopes(ctx context.Context, userID string, scopes []string) ([]string, error) {
	return nil, errors.New("JWT profile grant is not supported")
}

func (s *Storage) Health(ctx context.Context) error {
	return s.store.DB.PingContext(ctx)
}

// CleanupExpired removes expired tokens; called periodically by the server.
func (s *Storage) CleanupExpired(ctx context.Context) error {
	now := time.Now().UTC()
	if err := s.store.DeleteExpiredAccessTokens(ctx, now); err != nil {
		return err
	}
	if err := s.store.DeleteExpiredRefreshTokens(ctx, now); err != nil {
		return err
	}
	if err := s.store.DeleteOIDCSessionsBefore(ctx, now.Add(-oidcSessionRetention)); err != nil {
		return err
	}
	return s.store.DeleteExpiredAuthRequests(ctx, now.Add(-authRequestTTL))
}
