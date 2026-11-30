# Configuration

Kivraid reads a single YAML file (`kivraid.yaml` by default; override with
`--config`). On first run `kivraid serve` generates one with a random
`secret_key` if it is missing — there is no separate init step. For scripted
setups, `kivraid config init` writes a commented starting point and
`kivraid user add` creates an account.

Every key has a `KIVRAID_*` environment override, which takes precedence
over the file.

| Key | Env | Default | Description |
|---|---|---|---|
| `listen` | `KIVRAID_LISTEN` | `127.0.0.1:9000` | HTTP listen address. |
| `base_url` | `KIVRAID_BASE_URL` | `http://localhost:9000` | Public URL; also the OIDC issuer. `https://` enables secure cookies. |
| `secret_key` | `KIVRAID_SECRET_KEY` | — | ≥ 32 chars; protects keys and directory credentials at rest. Changing it invalidates them. |
| `database.driver` | `KIVRAID_DB_DRIVER` | `sqlite` | `sqlite` or `postgres`. |
| `database.dsn` | `KIVRAID_DB_DSN` | `kivraid.db` | SQLite file path, or a `postgres://user:pass@host/db` URL. |
| `forward_auth.domains` | `KIVRAID_FORWARD_AUTH_DOMAINS` | `[]` | Hosts allowed for forward-auth post-login redirects (`.suffix` matches subdomains). |
| `session.lifetime` | `KIVRAID_SESSION_LIFETIME` | `168h` | Absolute maximum session age, measured from login. |
| `session.idle_timeout` | `KIVRAID_SESSION_IDLE_TIMEOUT` | `0s` | Inactivity timeout (sliding, capped by `lifetime`); `0s` disables it. |
| `trusted_proxies` | `KIVRAID_TRUSTED_PROXIES` | `[]` | Proxies (IPs or CIDRs) whose `X-Forwarded-For` is trusted for client IPs. |
| `oidc.signing_algorithm` | `KIVRAID_OIDC_SIGNING_ALGORITHM` | `es256` | Default ID token signature: `es256` or `rs256`. Each application can override it ([below](#id-token-signing-algorithm)). |
| `log_level` | `KIVRAID_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error`. |

Durations use Go's syntax (`168h`, `30m`, `90s`, `0s`).

## Sessions

`session.lifetime` is a hard ceiling from login — a session expires after
it no matter how active the user is. `session.idle_timeout`, when set to a
non-zero duration, adds an inactivity window that **slides**: every request
resets the countdown, but never beyond `lifetime`. So `idle_timeout: 30m`
with `lifetime: 168h` means "logged out after 30 minutes idle, and in any
case at most 7 days after signing in". `idle_timeout` may not exceed
`lifetime`.

Sessions are server-side and revocable regardless of these values: users
can end them from the portal and admins from the user page.

## TLS and the issuer

Run Kivraid behind a TLS-terminating reverse proxy in production and set
`base_url` to the public `https://` URL. The OIDC issuer is derived from
`base_url`, so it must match exactly what relying parties are configured
with, and `https://` is what flips session cookies to `Secure` and turns
on the `Strict-Transport-Security` header.

When behind a proxy, also set `trusted_proxies` to the proxy's address
(e.g. `["10.0.0.0/8"]` or the Docker network range). Client IPs — used
for login rate limiting, the audit log and the session list — are then
taken from `X-Forwarded-For`, walking the chain from the right past
trusted hops. Without it the header is ignored, since anyone reaching
Kivraid directly could spoof it.

## First run

1. `kivraid serve` starts the server and generates the config if absent.
2. Open the instance; the first visitor is prompted to register the
   administrator account (no seeding required).
3. From there, manage everything from the web UI.

## ID token signing algorithm

Kivraid signs OIDC ID tokens with **ES256** by default: modern, compact,
and understood by most clients. A few applications only accept **RS256**
(the universally supported OIDC baseline). The algorithm is chosen at two
levels:

- **Per application** (recommended for those few): on the application's
  page, set **ID token signing algorithm** to `RS256` (or `ES256`). This is
  the standard client metadata `id_token_signed_response_alg`. Only that
  application's tokens change; the others keep the instance algorithm.
- **Instance default**: `oidc.signing_algorithm: es256 | rs256` (or
  `KIVRAID_OIDC_SIGNING_ALGORITHM`). It applies to every application left
  on **Instance default**, which is what new and existing applications
  use until you pick something else.

The application's setting also applies to its ID tokens issued on refresh
and to the back-channel logout tokens Kivraid sends it.

Kivraid keeps one signing key per algorithm in use and publishes them all
in its JWKS (`/keys`). The discovery document announces both algorithms
(`id_token_signing_alg_values_supported: ["ES256", "RS256"]`, the instance
default first). The key for an algorithm is created the first time it is
needed (at startup for the instance default, or when you save an
application that asks for it), and it is published before any token
signed with it is issued. Changing an application's setting takes effect
on its next token, without a restart.

Changing the instance default is non-disruptive too: Kivraid creates the
new key on the next start and keeps the old public key in its JWKS, so
tokens issued before the switch still verify. The catch is any app where
you *pinned* the algorithm (e.g. Immich, SonarQube; see
[integrations](integrations/)): update its setting to match, or its next
sign-in fails signature verification. Setting the algorithm on the
application in Kivraid instead avoids this.

### Key rotation

The signing keys can be rotated by hand (**Settings → System → Rotate key**)
or automatically every 30, 90 or 180 days (**Settings → Security**). A
rotation replaces the key of every algorithm in use. After a rotation (or
an algorithm switch) the previous keys stay in the JWKS for 7 days, well
beyond the one-day maximum lifetime of ID and access tokens, then are
retired automatically. Each algorithm is handled on its own: the ES256 key
never causes the RS256 key that an application signs with to be retired,
and vice versa.

## Connecting an application

Create the application in **Admin → Applications** — the wizard issues the
client credentials (the secret is shown once) and lists every endpoint to
paste into the app. Request the scopes `openid profile email groups`.

Choose who may sign in in the application's **Access** section: *Everyone
signed in*, or *Only selected groups*. A restricted application fails
closed: if its groups are all deleted, nobody can sign in until you pick
new groups or open it to everyone.

The same section can **require two-factor authentication** for that
application alone.

Step-by-step recipes for common applications (Grafana, Nextcloud, Gitea,
Proxmox) and a generic OIDC reference live in
[docs/integrations](integrations/).

For apps without native OIDC support, use [forward auth](forward-auth.md).

### Application icon

Each application can have an icon (JPEG, PNG, WebP or GIF, up to 1 MB),
shown as a square tile in the launcher and the admin pages. Kivraid keeps
the uploaded image unchanged and renders the tile from it with two
settings, which you can change at any time without uploading again:

- **Framing**: *Fill (crop)* covers the tile and crops what overflows;
  *Fit (margins)* shows the whole image with a margin. *Automatic* (the
  default) fills with square images and fits wide or tall ones, such as a
  logo with its name beside it.
- **Background**, behind transparent pixels and the margin: *White*,
  *Dark*, *Transparent*, or *Automatic* (the default): the color of the
  image's border when it is opaque, otherwise white, or dark for a light
  logo meant for dark backgrounds.

An animated GIF shows its first frame.

### Back-channel logout

If the application supports [OpenID Connect Back-Channel
Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html), enter
its endpoint as the application's **Back-channel logout URI**. Kivraid then
posts a signed logout token to it whenever a session that signed in to the
application ends: the user signs out (of Kivraid, or of another application
through `end_session`), revokes the session from their sessions page, or an
administrator signs them out everywhere, deactivates or deletes the
account. The application can end its own session instead of waiting for it
to expire. ID tokens carry a `sid` claim that the logout token repeats, so
the application can tell the user's sessions apart.

Delivery happens in the background, once, with a 10-second timeout; a
failure is logged as a warning. A Kivraid session that simply expires
sends nothing. Kivraid remembers which applications a session signed in to
for 90 days.

## Two-factor requirements

**Admin → Settings → Security** sets who must sign in with a second
factor: nobody (optional, the default), administrators, or everyone. A
session counts as two-factor when it was opened with an authenticator code,
a passkey, or an upstream identity provider (federated users authenticate
there). Anyone required but not enrolled is sent to set up an authenticator
app before reaching any other page, continues right after, and can no
longer turn two-factor off. A user who is enrolled but holds an older,
password-only session is asked to sign in again. The policy covers applications
protected by forward auth too: a session without a second factor is sent
to set one up before the proxy lets it through.

An application can also require two-factor on its own (its **Access**
section); this applies to OIDC sign-ins and forward auth alike.

## Password policy

**Admin → Settings → Security** sets the minimum password length (8 to 16
characters, 8 by default) and can reject passwords found in known data
breaches. The policy applies to every password set through Kivraid — first
run, sign-up by invitation, password change and reset, accounts created by
an administrator or with `kivraid user` — for local and directory accounts
alike (a directory may enforce stricter rules of its own). Existing
passwords stay valid until they are changed.

The breach check uses the [Have I Been
Pwned](https://haveibeenpwned.com/API/v3#PwnedPasswords) range API: only the
first five characters of the password's SHA-1 hash leave the server, and
responses are padded. It needs outbound HTTPS; when the service cannot be
reached, the password is accepted and a warning is logged, so an outage
never blocks password changes.

## Sign-in alerts

With email delivery configured, **Admin → Settings → Security** can email
users whenever their account signs in from a new device — a browser that
has never signed in as them (Kivraid recognizes browsers by the encrypted
account-chooser cookie). The message gives the browser, IP address, time
and sign-in method, and links to the user's sessions page. An account's
very first sign-in sends nothing. The option is off by default: right
after it is turned on, each user's next sign-in on every browser counts as
new.
