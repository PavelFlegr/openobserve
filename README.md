# OpenObserve OSS + Native OIDC

A focused fork of [OpenObserve](https://github.com/openobserve/openobserve) (based on `v1.2.0`) that adds **native OpenID Connect (OIDC) authentication** to OSS builds and **removes Enterprise upsell CTAs and locked menus** from the web UI.

## What's Different from Upstream

- **Native OSS OIDC authentication**
  - Authorization Code flow with **S256 PKCE** and HMAC-SHA256–signed `HttpOnly` state cookies
  - Automatic OIDC Discovery (`/.well-known/openid-configuration`) with JWKS caching and automatic key-rotation retry
  - ID token verification + `/userinfo` email resolution, server-verified OpenObserve session cookies, and optional email allowlist enforcement
  - Login page **Sign in with SSO (OIDC)** button and optional automatic IdP redirect
- **Clean OSS UI**
  - Hides Enterprise upgrade banners/CTAs, locked navigation/rail items, and upsell placeholders when running OSS builds

## OIDC Configuration

Set the following `ZO_OIDC_*` environment variables on OpenObserve:

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `ZO_OIDC_ENABLED` | Yes | `false` | Enables native OIDC login when set to `true`. |
| `ZO_OIDC_ISSUER` | Yes | `""` | OIDC issuer URL (must match the `issuer` claim in `/.well-known/openid-configuration`). |
| `ZO_OIDC_CLIENT_ID` | Yes | `""` | OAuth2 / OIDC client ID registered with your IdP. |
| `ZO_OIDC_CLIENT_SECRET` | No | `""` | Client secret for confidential clients (supports `client_secret_basic` and `client_secret_post`; omit for public PKCE clients). |
| `ZO_OIDC_REDIRECT_URI` | Yes | `""` | Exact callback URL registered at the IdP (e.g. `https://openobserve.example.com/auth/oidc/callback`). |
| `ZO_OIDC_SCOPES` | No | `openid email profile` | Space-separated OIDC scopes requested during login. |
| `ZO_OIDC_ALLOWED_EMAILS` | No | `""` | Optional comma-separated, case-insensitive allowlist of email addresses permitted to sign in. Empty allows any authenticated IdP user with a valid email. |
| `ZO_OIDC_AUTO_REDIRECT` | No | `false` | When `true`, automatically redirects unauthenticated browser visits on the login screen to `/auth/oidc/login`. |

### Example Environment

```bash
ZO_OIDC_ENABLED=true
ZO_OIDC_ISSUER=https://idp.example.com/application/o/openobserve/
ZO_OIDC_CLIENT_ID=openobserve
ZO_OIDC_CLIENT_SECRET=replace-with-client-secret
ZO_OIDC_REDIRECT_URI=https://openobserve.example.com/auth/oidc/callback
ZO_OIDC_SCOPES="openid email profile"
ZO_OIDC_ALLOWED_EMAILS="alice@example.com,bob@example.com"
ZO_OIDC_AUTO_REDIRECT=false
```

### Auth & Session Routes

| Route | Method | Description |
| --- | --- | --- |
| `/auth/oidc/config` | `GET` | Returns `{ "enabled": bool, "auto_redirect": bool }` for the web login screen. |
| `/auth/oidc/login` | `GET` | Starts the Authorization Code + S256 PKCE flow and sets the signed `HttpOnly` state cookie. |
| `/auth/oidc/callback` | `GET` | Validates state & PKCE, exchanges the code, verifies the ID token via JWKS, enforces `ZO_OIDC_ALLOWED_EMAILS`, and mints native OpenObserve session cookies. |
| `/config/logout` | `GET` | Clears OpenObserve session and `refresh_token` cookies and redirects to `/`. |

## Quick Build

The Rust binary embeds the compiled frontend from `web/dist/`, so build the web UI first (Node.js >= 20 and Rust toolchain required):

```bash
# 1. Build the web UI (Vite)
cd web
npm ci
npm run build
cd ..

# 2. Build the OSS OpenObserve binary
cargo build --release
```

The resulting binary is placed at `target/release/openobserve`.

## Upstream & License

This repository is a fork of **[openobserve/openobserve](https://github.com/openobserve/openobserve)** (originally branched from `v1.2.0`). All upstream OpenObserve functionality, documentation, and credits belong to OpenObserve Inc. and its contributors.

Licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** — see [LICENSE](./LICENSE).
