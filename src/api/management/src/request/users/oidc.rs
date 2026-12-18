// Copyright 2026 OpenObserve Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

use std::{
    collections::HashMap,
    sync::{LazyLock, RwLock},
    time::{Duration, Instant},
};

use axum::{
    Json,
    body::Body,
    extract::Query,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use config::{
    Config, DEFAULT_ORG, META_ORG_ID, Oidc, get_config, ider,
    meta::user::{DBUser, UserOrg, UserRole},
    utils::{
        base64 as o2_base64, json, rand::random_bytes, str::constant_time_eq, time::now_micros,
    },
};
use hmac::{Hmac, Mac};
use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode, decode_header,
    jwk::{Jwk, JwkSet, KeyAlgorithm, PublicKeyUse},
};
use openobserve_api_common::auth::validator::ID_TOKEN_HEADER;
use openobserve_core::auth::{OIDC_SESSION_USER_PREFIX, is_valid_email};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::common::meta::user::{AuthTokens, UserOrgRole};

const OIDC_STATE_COOKIE: &str = "o2_oidc_state";
const REFRESH_TOKEN_COOKIE: &str = "refresh_token";
const OIDC_STATE_TTL_SECS: i64 = 600;
const CACHE_TTL: Duration = Duration::from_secs(600);

static DISCOVERY_CACHE: LazyLock<RwLock<HashMap<String, CachedEntry<OidcDiscovery>>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));
static JWKS_CACHE: LazyLock<RwLock<HashMap<String, CachedEntry<JwkSet>>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));
static STRICT_HTTP_CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
    reqwest::Client::builder()
        .user_agent("OpenObserve-OIDC")
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("OIDC HTTP client initializes")
});
static INSECURE_HTTP_CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
    reqwest::Client::builder()
        .user_agent("OpenObserve-OIDC")
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true)
        .build()
        .expect("OIDC insecure HTTP client initializes")
});

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OidcConfigResponse {
    pub enabled: bool,
    pub auto_redirect: bool,
}

#[derive(Debug, Default, Deserialize)]
pub struct OidcCallbackParams {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct OidcDiscovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    userinfo_endpoint: Option<String>,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct OidcStatePayload {
    state: String,
    nonce: String,
    code_verifier: String,
    issued_at: i64,
}

#[derive(Debug, Deserialize)]
struct OidcTokenResponse {
    access_token: String,
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct OidcClaims {
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: Option<bool>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    given_name: Option<String>,
    #[serde(default)]
    family_name: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
}

#[derive(Debug, Clone)]
struct VerifiedOidcIdentity {
    email: String,
    full_name: String,
    given_name: String,
    family_name: String,
}

#[derive(Debug, Clone)]
struct CachedEntry<T> {
    value: T,
    fetched_at: Instant,
}

impl<T: Clone> CachedEntry<T> {
    fn get_fresh(&self) -> Option<T> {
        (self.fetched_at.elapsed() < CACHE_TTL).then(|| self.value.clone())
    }
}

#[derive(Debug)]
struct OidcHttpError {
    status: StatusCode,
    message: String,
}

impl OidcHttpError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, message)
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }

    fn bad_gateway(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_GATEWAY, message)
    }

    fn into_response_clearing_state(self, cfg: &Config) -> Response {
        let body = json::to_string(&json::json!({
            "code": self.status.as_u16(),
            "message": self.message,
        }))
        .unwrap_or_else(|_| "\"OIDC authentication failed\"".to_string());
        Response::builder()
            .status(self.status)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::SET_COOKIE, clear_state_cookie(cfg).to_string())
            .body(Body::from(body))
            .unwrap()
    }
}

pub async fn get_oidc_config() -> impl IntoResponse {
    let cfg = get_config();
    Json(OidcConfigResponse {
        enabled: cfg.oidc.enabled,
        auto_redirect: cfg.oidc.enabled && cfg.oidc.auto_redirect,
    })
}

pub async fn oidc_login() -> Response {
    let cfg = get_config();
    match start_login(&cfg).await {
        Ok(resp) => resp,
        Err(err) => err.into_response_clearing_state(&cfg),
    }
}

pub async fn oidc_callback(
    cookies: CookieJar,
    Query(params): Query<OidcCallbackParams>,
) -> Response {
    let cfg = get_config();
    match finish_callback(&cfg, &cookies, &params).await {
        Ok(resp) => resp,
        Err(err) => err.into_response_clearing_state(&cfg),
    }
}

fn http_client(cfg: &Config) -> &'static reqwest::Client {
    if cfg.http.tls_skip_verify {
        &INSECURE_HTTP_CLIENT
    } else {
        &STRICT_HTTP_CLIENT
    }
}

async fn start_login(cfg: &Config) -> Result<Response, OidcHttpError> {
    if !cfg.oidc.enabled {
        return Err(OidcHttpError::new(
            StatusCode::NOT_FOUND,
            "OIDC login is not enabled",
        ));
    }
    if !cfg.oidc.is_configured() {
        return Err(OidcHttpError::bad_request(
            "OIDC configuration is incomplete (issuer, client_id, and redirect_uri are required)",
        ));
    }
    let discovery = fetch_discovery(http_client(cfg), &cfg.oidc.issuer).await?;
    let state = random_b64url(32);
    let nonce = random_b64url(32);
    let code_verifier = random_b64url(32);
    let code_challenge = pkce_challenge_s256(&code_verifier);

    let mut auth_url = Url::parse(&discovery.authorization_endpoint).map_err(|e| {
        OidcHttpError::bad_gateway(format!("Invalid OIDC authorization_endpoint: {e}"))
    })?;
    auth_url
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", cfg.oidc.client_id.trim())
        .append_pair("redirect_uri", cfg.oidc.redirect_uri.trim())
        .append_pair("scope", cfg.oidc.effective_scopes())
        .append_pair("state", &state)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &code_challenge)
        .append_pair("code_challenge_method", "S256");

    let payload = OidcStatePayload {
        state,
        nonce,
        code_verifier,
        issued_at: unix_now_secs(),
    };
    let signing_key = derive_state_hmac_key(&config::get_ext_auth_salt(), &cfg.oidc.client_secret);
    let sealed = seal_state_cookie(&payload, &signing_key)?;
    let cookie = build_state_cookie(&sealed, cfg);

    Ok(Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, auth_url.as_str())
        .header(header::SET_COOKIE, cookie.to_string())
        .body(Body::empty())
        .unwrap())
}

async fn finish_callback(
    cfg: &Config,
    cookies: &CookieJar,
    params: &OidcCallbackParams,
) -> Result<Response, OidcHttpError> {
    if !cfg.oidc.enabled || !cfg.oidc.is_configured() {
        return Err(OidcHttpError::new(
            StatusCode::NOT_FOUND,
            "OIDC login is not enabled",
        ));
    }
    if let Some(err_code) = params.error.as_deref().filter(|s| !s.is_empty()) {
        let detail = params.error_description.as_deref().unwrap_or(err_code);
        return Err(OidcHttpError::unauthorized(format!(
            "OIDC provider rejected login: {detail}"
        )));
    }
    let code = params
        .code
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OidcHttpError::bad_request("Missing authorization code"))?;
    let query_state = params
        .state
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OidcHttpError::bad_request("Missing OIDC state parameter"))?;
    let raw_cookie = cookies
        .get(OIDC_STATE_COOKIE)
        .map(Cookie::value)
        .ok_or_else(|| OidcHttpError::unauthorized("Missing OIDC state cookie"))?;

    let signing_key = derive_state_hmac_key(&config::get_ext_auth_salt(), &cfg.oidc.client_secret);
    let state_payload = open_state_cookie(raw_cookie, &signing_key, unix_now_secs())?;
    if !constant_time_eq(state_payload.state.as_bytes(), query_state.as_bytes()) {
        return Err(OidcHttpError::unauthorized("OIDC state mismatch"));
    }

    let client = http_client(cfg);
    let discovery = fetch_discovery(client, &cfg.oidc.issuer).await?;
    let token_resp = exchange_code(
        client,
        &discovery,
        &cfg.oidc,
        code,
        &state_payload.code_verifier,
    )
    .await?;
    let identity = resolve_identity(
        client,
        &discovery,
        &cfg.oidc,
        &token_resp,
        &state_payload.nonce,
    )
    .await?;

    if !cfg.oidc.is_email_allowed(&identity.email) {
        log::warn!(
            "OIDC login denied by ZO_OIDC_ALLOWED_EMAILS: {}",
            identity.email
        );
        return Err(OidcHttpError::forbidden("Email is not allowed to sign in"));
    }

    let role = ensure_oidc_user(cfg, &identity).await?;
    mint_session_redirect(
        cfg,
        &identity,
        role,
        token_resp.refresh_token.unwrap_or_default(),
    )
    .await
}

async fn fetch_discovery(
    client: &reqwest::Client,
    issuer: &str,
) -> Result<OidcDiscovery, OidcHttpError> {
    let key = normalize_issuer(issuer);
    if let Ok(cache) = DISCOVERY_CACHE.read()
        && let Some(fresh) = cache.get(&key).and_then(CachedEntry::get_fresh)
    {
        return Ok(fresh);
    }

    let discovery_url = format!("{key}/.well-known/openid-configuration");
    let resp = client.get(&discovery_url).send().await.map_err(|e| {
        OidcHttpError::bad_gateway(format!("Failed to fetch OIDC discovery document: {e}"))
    })?;
    if !resp.status().is_success() {
        return Err(OidcHttpError::bad_gateway(format!(
            "OIDC discovery returned HTTP {}",
            resp.status()
        )));
    }
    let discovery: OidcDiscovery = resp
        .json()
        .await
        .map_err(|e| OidcHttpError::bad_gateway(format!("Invalid OIDC discovery JSON: {e}")))?;
    if normalize_issuer(&discovery.issuer) != key {
        return Err(OidcHttpError::bad_gateway(
            "OIDC discovery issuer does not match ZO_OIDC_ISSUER",
        ));
    }
    if let Ok(mut cache) = DISCOVERY_CACHE.write() {
        cache.insert(
            key,
            CachedEntry {
                value: discovery.clone(),
                fetched_at: Instant::now(),
            },
        );
    }
    Ok(discovery)
}

async fn fetch_jwks(
    client: &reqwest::Client,
    jwks_uri: &str,
    force_refresh: bool,
) -> Result<JwkSet, OidcHttpError> {
    if !force_refresh
        && let Ok(cache) = JWKS_CACHE.read()
        && let Some(fresh) = cache.get(jwks_uri).and_then(CachedEntry::get_fresh)
    {
        return Ok(fresh);
    }

    let resp = client
        .get(jwks_uri)
        .send()
        .await
        .map_err(|e| OidcHttpError::bad_gateway(format!("Failed to fetch OIDC JWKS: {e}")))?;
    if !resp.status().is_success() {
        return Err(OidcHttpError::bad_gateway(format!(
            "OIDC JWKS endpoint returned HTTP {}",
            resp.status()
        )));
    }
    let jwks: JwkSet = resp
        .json()
        .await
        .map_err(|e| OidcHttpError::bad_gateway(format!("Invalid OIDC JWKS JSON: {e}")))?;
    if let Ok(mut cache) = JWKS_CACHE.write() {
        cache.insert(
            jwks_uri.to_string(),
            CachedEntry {
                value: jwks.clone(),
                fetched_at: Instant::now(),
            },
        );
    }
    Ok(jwks)
}

async fn exchange_code(
    client: &reqwest::Client,
    discovery: &OidcDiscovery,
    oidc_cfg: &Oidc,
    code: &str,
    code_verifier: &str,
) -> Result<OidcTokenResponse, OidcHttpError> {
    let client_id = oidc_cfg.client_id.trim();
    let client_secret = oidc_cfg.client_secret.trim();
    let use_post_secret = !client_secret.is_empty()
        && !discovery.token_endpoint_auth_methods_supported.is_empty()
        && !discovery
            .token_endpoint_auth_methods_supported
            .iter()
            .any(|m| m == "client_secret_basic")
        && discovery
            .token_endpoint_auth_methods_supported
            .iter()
            .any(|m| m == "client_secret_post");

    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", oidc_cfg.redirect_uri.trim()),
        ("client_id", client_id),
        ("code_verifier", code_verifier),
    ];
    if use_post_secret {
        form.push(("client_secret", client_secret));
    }

    let mut req = client.post(&discovery.token_endpoint).form(&form);
    if !client_secret.is_empty() && !use_post_secret {
        req = req.basic_auth(client_id, Some(client_secret));
    }

    let resp = req.send().await.map_err(|e| {
        OidcHttpError::bad_gateway(format!("OIDC token exchange request failed: {e}"))
    })?;
    if !resp.status().is_success() {
        return Err(OidcHttpError::unauthorized(format!(
            "OIDC token exchange rejected with HTTP {}",
            resp.status()
        )));
    }
    resp.json::<OidcTokenResponse>()
        .await
        .map_err(|e| OidcHttpError::bad_gateway(format!("Invalid OIDC token response: {e}")))
}

async fn resolve_identity(
    client: &reqwest::Client,
    discovery: &OidcDiscovery,
    oidc_cfg: &Oidc,
    token_resp: &OidcTokenResponse,
    expected_nonce: &str,
) -> Result<VerifiedOidcIdentity, OidcHttpError> {
    let mut claims = if let Some(id_token) = token_resp.id_token.as_deref() {
        let jwks = fetch_jwks(client, &discovery.jwks_uri, false).await?;
        match verify_id_token(
            id_token,
            &jwks,
            &oidc_cfg.issuer,
            oidc_cfg.client_id.trim(),
            expected_nonce,
        ) {
            Ok(verified) => verified,
            Err(_) => {
                // Re-fetch JWKS once so an IdP signing-key rotation does not fail logins for 10m.
                let refreshed = fetch_jwks(client, &discovery.jwks_uri, true).await?;
                verify_id_token(
                    id_token,
                    &refreshed,
                    &oidc_cfg.issuer,
                    oidc_cfg.client_id.trim(),
                    expected_nonce,
                )?
            }
        }
    } else {
        OidcClaims::default()
    };

    let needs_userinfo = token_resp.id_token.is_none()
        || claims.email.as_deref().unwrap_or("").trim().is_empty()
        || (claims.name.is_none() && claims.given_name.is_none());
    if needs_userinfo {
        if let Some(userinfo_url) = discovery
            .userinfo_endpoint
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            let info = fetch_userinfo(client, userinfo_url, &token_resp.access_token).await?;
            if claims.email.as_deref().unwrap_or("").trim().is_empty() {
                claims.email = info.email;
            }
            if claims.email_verified.is_none() {
                claims.email_verified = info.email_verified;
            }
            if claims.name.is_none() {
                claims.name = info.name;
            }
            if claims.given_name.is_none() {
                claims.given_name = info.given_name;
            }
            if claims.family_name.is_none() {
                claims.family_name = info.family_name;
            }
        } else if token_resp.id_token.is_none() {
            return Err(OidcHttpError::unauthorized(
                "OIDC provider returned neither id_token nor userinfo_endpoint",
            ));
        }
    }

    if claims.email_verified == Some(false) {
        return Err(OidcHttpError::forbidden(
            "OIDC email address is not verified",
        ));
    }
    let email = claims
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OidcHttpError::unauthorized("OIDC identity does not include an email"))?
        .to_lowercase();
    if !is_valid_email(&email) {
        return Err(OidcHttpError::unauthorized("OIDC email claim is invalid"));
    }

    let raw_full_name = claims.name.unwrap_or_default().trim().to_string();
    let (mut given_name, mut family_name) = (
        claims.given_name.unwrap_or_default().trim().to_string(),
        claims.family_name.unwrap_or_default().trim().to_string(),
    );
    if given_name.is_empty() && family_name.is_empty() && !raw_full_name.is_empty() {
        let (first, last) = split_full_name(&raw_full_name);
        given_name = first;
        family_name = last;
    }
    if given_name.is_empty() {
        given_name = email.split('@').next().unwrap_or(&email).to_string();
    }
    let full_name = if !raw_full_name.is_empty() {
        raw_full_name
    } else if family_name.is_empty() {
        given_name.clone()
    } else {
        format!("{given_name} {family_name}")
    };

    Ok(VerifiedOidcIdentity {
        email,
        full_name,
        given_name,
        family_name,
    })
}

fn verify_id_token(
    id_token: &str,
    jwks: &JwkSet,
    expected_issuer: &str,
    expected_client_id: &str,
    expected_nonce: &str,
) -> Result<OidcClaims, OidcHttpError> {
    let header = decode_header(id_token)
        .map_err(|e| OidcHttpError::unauthorized(format!("Invalid ID token header: {e}")))?;
    // Refuse symmetric algorithms against public JWKS material to prevent alg-confusion attacks.
    if !is_asymmetric_jwt_alg(header.alg) {
        return Err(OidcHttpError::unauthorized(
            "Unsupported ID token signing algorithm",
        ));
    }
    let jwk = select_signing_jwk(jwks, header.kid.as_deref())?;
    if let Some(jwk_alg) = jwk.common.key_algorithm.as_ref()
        && asymmetric_jwk_algorithm(jwk_alg) != Some(header.alg)
    {
        return Err(OidcHttpError::unauthorized(
            "ID token algorithm does not match JWK algorithm",
        ));
    }
    let decoding_key = DecodingKey::from_jwk(jwk)
        .map_err(|e| OidcHttpError::unauthorized(format!("Invalid signing JWK: {e}")))?;

    let mut validation = Validation::new(header.alg);
    validation.validate_exp = true;
    validation.set_audience(&[expected_client_id]);
    let token_data = decode::<serde_json::Value>(id_token, &decoding_key, &validation)
        .map_err(|e| OidcHttpError::unauthorized(format!("ID token verification failed: {e}")))?;

    let token_iss = token_data
        .claims
        .get("iss")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    if normalize_issuer(token_iss) != normalize_issuer(expected_issuer) {
        return Err(OidcHttpError::unauthorized("ID token issuer mismatch"));
    }

    let claims: OidcClaims = serde_json::from_value(token_data.claims)
        .map_err(|e| OidcHttpError::unauthorized(format!("Malformed ID token claims: {e}")))?;
    let Some(token_nonce) = claims.nonce.as_deref() else {
        return Err(OidcHttpError::unauthorized("Missing nonce in ID token"));
    };
    if !constant_time_eq(token_nonce.as_bytes(), expected_nonce.as_bytes()) {
        return Err(OidcHttpError::unauthorized("ID token nonce mismatch"));
    }
    Ok(claims)
}

fn select_signing_jwk<'a>(jwks: &'a JwkSet, kid: Option<&str>) -> Result<&'a Jwk, OidcHttpError> {
    if let Some(kid) = kid {
        return jwks
            .find(kid)
            .ok_or_else(|| OidcHttpError::unauthorized("Signing key kid not found in JWKS"));
    }
    let signing_keys: Vec<&Jwk> = jwks
        .keys
        .iter()
        .filter(|k| k.common.public_key_use != Some(PublicKeyUse::Encryption))
        .collect();
    if signing_keys.len() == 1 {
        Ok(signing_keys[0])
    } else {
        Err(OidcHttpError::unauthorized(
            "Missing kid in ID token header with multiple JWKS keys",
        ))
    }
}

fn asymmetric_jwk_algorithm(key_alg: &KeyAlgorithm) -> Option<Algorithm> {
    match key_alg {
        KeyAlgorithm::RS256 => Some(Algorithm::RS256),
        KeyAlgorithm::RS384 => Some(Algorithm::RS384),
        KeyAlgorithm::RS512 => Some(Algorithm::RS512),
        KeyAlgorithm::ES256 => Some(Algorithm::ES256),
        KeyAlgorithm::ES384 => Some(Algorithm::ES384),
        KeyAlgorithm::PS256 => Some(Algorithm::PS256),
        KeyAlgorithm::PS384 => Some(Algorithm::PS384),
        KeyAlgorithm::PS512 => Some(Algorithm::PS512),
        KeyAlgorithm::EdDSA => Some(Algorithm::EdDSA),
        _ => None,
    }
}

fn is_asymmetric_jwt_alg(alg: Algorithm) -> bool {
    matches!(
        alg,
        Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::ES256
            | Algorithm::ES384
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512
            | Algorithm::EdDSA
    )
}

async fn fetch_userinfo(
    client: &reqwest::Client,
    userinfo_url: &str,
    access_token: &str,
) -> Result<OidcClaims, OidcHttpError> {
    let resp = client
        .get(userinfo_url)
        .bearer_auth(access_token)
        .send()
        .await
        .map_err(|e| OidcHttpError::bad_gateway(format!("OIDC userinfo request failed: {e}")))?;
    if !resp.status().is_success() {
        return Err(OidcHttpError::unauthorized(format!(
            "OIDC userinfo rejected with HTTP {}",
            resp.status()
        )));
    }
    resp.json::<OidcClaims>()
        .await
        .map_err(|e| OidcHttpError::bad_gateway(format!("Invalid OIDC userinfo JSON: {e}")))
}

async fn ensure_oidc_user(
    cfg: &Config,
    identity: &VerifiedOidcIdentity,
) -> Result<UserRole, OidcHttpError> {
    let _ = openobserve_core::organization::check_and_create_org(DEFAULT_ORG).await;
    if let Ok(existing) = db::user::get_db_user(&identity.email).await {
        if existing
            .organizations
            .iter()
            .any(|org| org.role.is_service_account())
        {
            return Err(OidcHttpError::unauthorized(
                "Service accounts are not allowed to sign in interactively",
            ));
        }
        if db::user::is_root_user(&identity.email) {
            return Ok(UserRole::Root);
        }
        if existing.organizations.is_empty() {
            let _ = openobserve_core::users::add_user_to_org(
                DEFAULT_ORG,
                &identity.email,
                UserOrgRole {
                    base_role: UserRole::Admin,
                    custom_role: None,
                },
                &cfg.auth.root_user_email,
            )
            .await;
            return Ok(UserRole::Admin);
        }
        let primary_role = existing
            .organizations
            .iter()
            .find(|o| o.name == DEFAULT_ORG)
            .or_else(|| existing.organizations.first())
            .map(|o| o.role.clone())
            .unwrap_or(UserRole::Admin);
        return Ok(primary_role);
    }

    let mut organizations = vec![UserOrg {
        role: UserRole::Admin,
        name: DEFAULT_ORG.to_string(),
        org_name: DEFAULT_ORG.to_string(),
        token: String::new(),
        rum_token: None,
    }];
    if openobserve_core::organization::get_org(META_ORG_ID)
        .await
        .is_some()
    {
        organizations.push(UserOrg {
            role: UserRole::Admin,
            name: META_ORG_ID.to_string(),
            org_name: META_ORG_ID.to_string(),
            token: String::new(),
            rum_token: None,
        });
    }
    let new_user = DBUser {
        email: identity.email.clone(),
        password: String::new(),
        salt: String::new(),
        first_name: identity.given_name.clone(),
        last_name: identity.family_name.clone(),
        is_external: true,
        organizations,
        password_ext: None,
    };
    openobserve_core::users::create_new_user(new_user)
        .await
        .map_err(|e| {
            log::error!("Failed to provision OIDC user {}: {e}", identity.email);
            OidcHttpError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to provision OIDC user",
            )
        })?;
    Ok(UserRole::Admin)
}

fn split_full_name(full_name: &str) -> (String, String) {
    match full_name.trim().split_once(char::is_whitespace) {
        Some((first, rest)) => (first.trim().to_string(), rest.trim().to_string()),
        None => (full_name.trim().to_string(), String::new()),
    }
}

async fn mint_session_redirect(
    cfg: &Config,
    identity: &VerifiedOidcIdentity,
    role: UserRole,
    oidc_refresh_token: String,
) -> Result<Response, OidcHttpError> {
    let max_age_secs = db::password_policy::cookie_max_age_secs().await;
    let session_id = ider::uuid();
    let expires_at_micros = now_micros() + max_age_secs.saturating_mul(1_000_000);
    let session_val = format!("{OIDC_SESSION_USER_PREFIX}{}", identity.email);

    db::session::set_with_expiry(&session_id, &session_val, expires_at_micros)
        .await
        .map_err(|e| {
            log::error!("Failed to store OIDC session {session_id}: {e}");
            OidcHttpError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to establish user session",
            )
        })?;

    let tokens_json = json::to_string(&AuthTokens {
        access_token: format!("session {session_id}"),
        refresh_token: oidc_refresh_token.clone(),
    })
    .unwrap();
    let auth_cookie = build_session_cookie(
        "auth_tokens",
        o2_base64::encode(&tokens_json),
        max_age_secs,
        cfg,
    );
    let refresh_cookie =
        build_session_cookie(REFRESH_TOKEN_COOKIE, oidc_refresh_token, max_age_secs, cfg);

    let now_secs = unix_now_secs();
    let ui_claims = json::to_string(&json::json!({
        "oidc": true,
        "is_valid": true,
        "email": identity.email,
        "name": identity.full_name,
        "given_name": identity.given_name,
        "family_name": identity.family_name,
        "role": role.to_string(),
        "auth_time": now_secs,
        "exp": now_secs.saturating_add(max_age_secs),
    }))
    .unwrap();
    let encoded_claims = URL_SAFE_NO_PAD.encode(ui_claims.as_bytes());
    let base_uri = cfg.common.base_uri.trim_end_matches('/');
    // Relative path keeps the redirect on the exact origin that served the callback.
    let callback_location =
        format!("{base_uri}/web/cb#id_token={ID_TOKEN_HEADER}.{encoded_claims}.oidc");

    Ok(Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, callback_location)
        .header(header::SET_COOKIE, auth_cookie.to_string())
        .header(header::SET_COOKIE, refresh_cookie.to_string())
        .header(header::SET_COOKIE, clear_state_cookie(cfg).to_string())
        .body(Body::empty())
        .unwrap())
}

fn build_session_cookie(
    name: &'static str,
    value: String,
    max_age_secs: i64,
    cfg: &Config,
) -> Cookie<'static> {
    let mut cookie = Cookie::new(name, value);
    cookie.set_expires(time::OffsetDateTime::now_utc() + time::Duration::seconds(max_age_secs));
    cookie.set_http_only(true);
    cookie.set_secure(cfg.auth.cookie_secure_only);
    cookie.set_path("/");
    if cfg.auth.cookie_same_site_lax {
        cookie.set_same_site(SameSite::Lax);
    } else {
        cookie.set_same_site(SameSite::None);
    }
    cookie
}

fn build_state_cookie(value: &str, cfg: &Config) -> Cookie<'static> {
    let mut cookie = Cookie::new(OIDC_STATE_COOKIE, value.to_string());
    cookie.set_max_age(time::Duration::seconds(OIDC_STATE_TTL_SECS));
    cookie.set_http_only(true);
    cookie.set_secure(
        cfg.auth.cookie_secure_only || cfg.oidc.redirect_uri.trim().starts_with("https://"),
    );
    cookie.set_path("/");
    // Must ride the top-level GET back from the IdP, so Lax rather than Strict.
    if cfg.auth.cookie_same_site_lax {
        cookie.set_same_site(SameSite::Lax);
    } else {
        cookie.set_same_site(SameSite::None);
    }
    cookie
}

fn clear_state_cookie(cfg: &Config) -> Cookie<'static> {
    let mut cookie = build_state_cookie("", cfg);
    cookie.set_max_age(time::Duration::ZERO);
    cookie
}

fn derive_state_hmac_key(ext_auth_salt: &str, client_secret: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"o2-oidc-state-v1:");
    hasher.update(ext_auth_salt.as_bytes());
    hasher.update(b":");
    hasher.update(client_secret.as_bytes());
    hasher.finalize().into()
}

fn seal_state_cookie(
    payload: &OidcStatePayload,
    signing_key: &[u8; 32],
) -> Result<String, OidcHttpError> {
    let json_bytes = serde_json::to_vec(payload)
        .map_err(|e| OidcHttpError::bad_request(format!("Failed to encode OIDC state: {e}")))?;
    let encoded_payload = URL_SAFE_NO_PAD.encode(&json_bytes);
    let mut mac = <Hmac<Sha256>>::new_from_slice(signing_key).expect("HMAC accepts 32-byte key");
    mac.update(encoded_payload.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("{encoded_payload}.{sig}"))
}

fn open_state_cookie(
    cookie_val: &str,
    signing_key: &[u8; 32],
    now_secs: i64,
) -> Result<OidcStatePayload, OidcHttpError> {
    let Some((encoded_payload, encoded_sig)) = cookie_val.split_once('.') else {
        return Err(OidcHttpError::unauthorized("Malformed OIDC state cookie"));
    };
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(encoded_sig)
        .map_err(|_| OidcHttpError::unauthorized("Invalid OIDC state signature encoding"))?;
    let mut mac = <Hmac<Sha256>>::new_from_slice(signing_key).expect("HMAC accepts 32-byte key");
    mac.update(encoded_payload.as_bytes());
    mac.verify_slice(&sig_bytes)
        .map_err(|_| OidcHttpError::unauthorized("Invalid OIDC state cookie signature"))?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(encoded_payload)
        .map_err(|_| OidcHttpError::unauthorized("Invalid OIDC state payload encoding"))?;
    let payload: OidcStatePayload = serde_json::from_slice(&payload_bytes)
        .map_err(|_| OidcHttpError::unauthorized("Invalid OIDC state payload"))?;

    let age = now_secs.saturating_sub(payload.issued_at);
    if !(0..=OIDC_STATE_TTL_SECS).contains(&age) {
        return Err(OidcHttpError::unauthorized("OIDC login session expired"));
    }
    Ok(payload)
}

fn pkce_challenge_s256(code_verifier: &str) -> String {
    let digest = Sha256::digest(code_verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

fn random_b64url(num_bytes: usize) -> String {
    URL_SAFE_NO_PAD.encode(random_bytes(num_bytes))
}

fn normalize_issuer(issuer: &str) -> String {
    issuer.trim().trim_end_matches('/').to_string()
}

fn unix_now_secs() -> i64 {
    chrono::Utc::now().timestamp()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{
        Router,
        extract::Form,
        http::HeaderMap,
        routing::{get, post},
    };
    use jsonwebtoken::{EncodingKey, Header, encode};
    use tokio::net::TcpListener;

    use super::*;

    const TEST_PRIV_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDGTBNl8SrAdlAU
fsXuDA7mAVAOd9et3zx5zxaPCxGbHCUyMfBxPTUiBgJVfZw82PEGZW/nIBg0Jh9y
oVxfPZI8IjBTWyhv+pjewe2a8sIquEeeK1ke6INUhTP98P2xeabw+LeTtuBOVVxy
84+wIrSOMpytyiW+PPRpfUZ6odTBnV1lPVesI/z3eodmVBrGApEK1mRo+zCRboh7
N6ZgWJLNcp94ChHN0EkKktyBLaFQFd/6n3ZZGO9BrlaUNTIMa2cw4W6TZgQ44Pg2
XEudkr9nIPIQSkiW1BapnB2bWufFO7Qa5XQv1i1jA7FjOMiFLM04hJtVNKsEqdTD
zNTAvgIVAgMBAAECggEAevmE8iyM6cy1vvAbyZP6zVM1FbPmsrKFq7js8YrYwUvE
GYv05BUkVVRKsD/025tiZigULM6vk++sgwdk5L+nZ9mABMG8oy1TDppPw08XcSzV
ZVbWrx9dCtaMtsh0XFLoX/quxlGca5fufG9lxcLQHHtwxSpfG8prfNwvEDA6ZFMe
Rsovk/4UCLWDSA6TDzjl/rgMiiqHPUe2bZn4Dmz6dB75JGqDUlRrHzYf0EpbirXN
sHqVmCTN5coQ9YEbVxO5YvvCA2VIzaOV/vtjsxVo6AW0Su6Q1zG95e6B+dHT8gq3
23zdDDyhvuLZZDuJxMjTzYrdKa6Cbj5cxRMARY1HhQKBgQDugLVcmrmD+a+CyROb
QLJkFpLks6u9mIR88i1GofCdswcic77DFm9dJ08Qf38+liWL8hCr1WJdJgPLXxNp
h3gseKn6RL1p2dwFAkSRMO88vxVc4PYMFds7PfJC/tuN2Sc1/03o05mwBkeEX9On
dhhFqJWcCRmPI9nf4L5OL98LfwKBgQDU2EVZqvTTDvqXr7oh7DJ7YD/GUNuEop2K
1L4fnrq+HVCKZ8wzTh8yjKfO6fpZf4wWZGETBWbg87nexpap8BDzQxwBIJzmEE7H
qbgoyb1kWbXN7r4Zz9KMK/lrmaH9Uzr/W1ZJNdDhyuJBna7s3Y5BZFEdXTPoB0ez
tgdHqCXMawKBgQCF9n9oC3RGX9moYV8E5jsNIuzRTuYZMXDBaZnqwY0QVv2b6V1t
4M0eirTLNIH5Woaua4HXspx0a6TX94hEzxW+DOyUqUWnDfqaSaLP1qeZ/E54g9dQ
BHrGdM39uX8C1sVCfCt7qlb52x0Simys9BVAEygto6Lalq2LJYZfDl5+6wKBgFao
k1vVwgZos9isgHEtVMRsxKp+41GWT+Rlh98h5lBfaRpg9n/xD7yqDeyt0PM9fhDj
36455dAzC3tLia45Av24Vh+TYq4894ZNcKCSutyvtdjZmmax+bx+bvfDPnQAviWX
z4LROXGlBAfJJp5j+nZfXLNC7k5LIINn2oDvUixvAoGBAMhtnO1d8ufI9swV2i3T
f65K5EUUYygLm1AXgFCenb6L9golR0XCtibdEI8lCBK7mGjrLAbV0z9gNVoc7uZ7
plzPFc/u57aR2ej7TOIVdtH4o5dfd55UJFwocNvfSBAAoGHaUlQ19/JZpu1g+LVk
CN5lTowpVXP2OIiiNTGa75Fj
-----END PRIVATE KEY-----";

    fn test_jwks_json() -> &'static str {
        r#"{"keys":[{"kty":"RSA","kid":"test-key","alg":"RS256","use":"sig","n":"xkwTZfEqwHZQFH7F7gwO5gFQDnfXrd88ec8WjwsRmxwlMjHwcT01IgYCVX2cPNjxBmVv5yAYNCYfcqFcXz2SPCIwU1sob_qY3sHtmvLCKrhHnitZHuiDVIUz_fD9sXmm8Pi3k7bgTlVccvOPsCK0jjKcrcolvjz0aX1GeqHUwZ1dZT1XrCP893qHZlQaxgKRCtZkaPswkW6IezemYFiSzXKfeAoRzdBJCpLcgS2hUBXf-p92WRjvQa5WlDUyDGtnMOFuk2YEOOD4NlxLnZK_ZyDyEEpIltQWqZwdm1rnxTu0GuV0L9YtYwOxYzjIhSzNOISbVTSrBKnUw8zUwL4CFQ","e":"AQAB"}]}"#
    }

    fn test_jwk_set() -> JwkSet {
        serde_json::from_str(test_jwks_json()).expect("valid test JWKS")
    }

    fn mint_id_token(
        iss: &str,
        aud: &str,
        nonce: &str,
        email: Option<&str>,
        email_verified: Option<bool>,
        exp_offset_secs: i64,
    ) -> String {
        let now = unix_now_secs();
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("test-key".to_string());
        let mut claims = serde_json::json!({
            "sub": "user-123",
            "iss": iss,
            "aud": aud,
            "nonce": nonce,
            "iat": now - 10,
            "exp": now + exp_offset_secs,
        });
        if let Some(e) = email {
            claims["email"] = serde_json::Value::String(e.to_string());
        }
        if let Some(ev) = email_verified {
            claims["email_verified"] = serde_json::Value::Bool(ev);
        }
        encode(
            &header,
            &claims,
            &EncodingKey::from_rsa_pem(TEST_PRIV_KEY_PEM.as_bytes()).expect("valid RSA key"),
        )
        .expect("token encodes")
    }

    #[test]
    fn pkce_s256_matches_rfc7636_appendix_b_vector() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(
            pkce_challenge_s256(verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn state_cookie_roundtrip_tamper_and_expiry() {
        let key = derive_state_hmac_key("salt-abc", "client-secret-xyz");
        let payload = OidcStatePayload {
            state: "state-1".to_string(),
            nonce: "nonce-1".to_string(),
            code_verifier: "verifier-1".to_string(),
            issued_at: 1_700_000_000,
        };
        let sealed = seal_state_cookie(&payload, &key).expect("seals");
        let opened = open_state_cookie(&sealed, &key, 1_700_000_120).expect("opens");
        assert_eq!(opened, payload);

        let wrong_key = derive_state_hmac_key("salt-abc", "wrong-secret");
        assert!(open_state_cookie(&sealed, &wrong_key, 1_700_000_120).is_err());

        let mut tampered = sealed.clone();
        tampered.push('a');
        assert!(open_state_cookie(&tampered, &key, 1_700_000_120).is_err());

        assert!(open_state_cookie(&sealed, &key, 1_700_000_601).is_err());
    }

    #[test]
    fn verify_id_token_enforces_iss_aud_exp_and_nonce() {
        let jwks = test_jwk_set();
        // Authentik issuers frequently carry a trailing slash while env vars omit it.
        let token = mint_id_token(
            "https://bastion.flegr.me/application/o/openobserve/",
            "o2-client",
            "nonce-ok",
            Some("pavel@flegr.me"),
            Some(true),
            300,
        );
        let claims = verify_id_token(
            &token,
            &jwks,
            "https://bastion.flegr.me/application/o/openobserve",
            "o2-client",
            "nonce-ok",
        )
        .expect("valid ID token");
        assert_eq!(claims.email.as_deref(), Some("pavel@flegr.me"));

        assert!(
            verify_id_token(
                &token,
                &jwks,
                "https://evil.example.com",
                "o2-client",
                "nonce-ok",
            )
            .is_err()
        );
        assert!(
            verify_id_token(
                &token,
                &jwks,
                "https://bastion.flegr.me/application/o/openobserve",
                "other-client",
                "nonce-ok",
            )
            .is_err()
        );
        assert!(
            verify_id_token(
                &token,
                &jwks,
                "https://bastion.flegr.me/application/o/openobserve",
                "o2-client",
                "wrong-nonce",
            )
            .is_err()
        );

        let expired = mint_id_token(
            "https://bastion.flegr.me",
            "o2-client",
            "nonce-ok",
            Some("pavel@flegr.me"),
            Some(true),
            -120,
        );
        assert!(
            verify_id_token(
                &expired,
                &jwks,
                "https://bastion.flegr.me",
                "o2-client",
                "nonce-ok"
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn full_oidc_discovery_login_token_exchange_and_userinfo_flow() {
        #[derive(Clone)]
        struct MockIdpState {
            issuer: String,
            expected_challenge: Arc<RwLock<String>>,
            expected_nonce: Arc<RwLock<String>>,
        }

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock idp");
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");
        let state = MockIdpState {
            issuer: issuer.clone(),
            expected_challenge: Arc::new(RwLock::new(String::new())),
            expected_nonce: Arc::new(RwLock::new(String::new())),
        };

        let app = Router::new()
            .route(
                "/.well-known/openid-configuration",
                get({
                    let s = state.clone();
                    move || {
                        let iss = s.issuer.clone();
                        async move {
                            Json(serde_json::json!({
                                "issuer": format!("{iss}/"),
                                "authorization_endpoint": format!("{iss}/authorize"),
                                "token_endpoint": format!("{iss}/token"),
                                "jwks_uri": format!("{iss}/jwks"),
                                "userinfo_endpoint": format!("{iss}/userinfo"),
                                "token_endpoint_auth_methods_supported": ["client_secret_basic"]
                            }))
                        }
                    }
                }),
            )
            .route(
                "/jwks",
                get(|| async {
                    (
                        [(header::CONTENT_TYPE, "application/json")],
                        test_jwks_json(),
                    )
                }),
            )
            .route(
                "/token",
                post({
                    let s = state.clone();
                    move |headers: HeaderMap, Form(form): Form<HashMap<String, String>>| {
                        let s = s.clone();
                        async move {
                            let auth = headers
                                .get(header::AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            let expected_basic =
                                format!("Basic {}", o2_base64::encode("o2-client:o2-secret"));
                            assert_eq!(auth, expected_basic);
                            assert_eq!(form.get("code").map(String::as_str), Some("good-code"));
                            let verifier = form.get("code_verifier").expect("verifier sent");
                            assert_eq!(
                                pkce_challenge_s256(verifier),
                                *s.expected_challenge.read().unwrap()
                            );
                            let nonce = s.expected_nonce.read().unwrap().clone();
                            // Omit email from ID token so resolve_identity exercises
                            // userinfo_endpoint too.
                            let id_token =
                                mint_id_token(&s.issuer, "o2-client", &nonce, None, None, 300);
                            Json(serde_json::json!({
                                "access_token": "idp-access-token",
                                "id_token": id_token,
                                "refresh_token": "idp-refresh-token",
                                "token_type": "Bearer",
                                "expires_in": 300
                            }))
                        }
                    }
                }),
            )
            .route(
                "/userinfo",
                get(|headers: HeaderMap| async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    assert_eq!(auth, "Bearer idp-access-token");
                    Json(serde_json::json!({
                        "sub": "user-123",
                        "email": "Pavel@Flegr.me",
                        "email_verified": true,
                        "name": "Pavel Flegr"
                    }))
                }),
            );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cfg = Config {
            oidc: Oidc {
                enabled: true,
                issuer: issuer.clone(),
                client_id: "o2-client".to_string(),
                client_secret: "o2-secret".to_string(),
                redirect_uri: "https://obs.flegr.me/auth/oidc/callback".to_string(),
                scopes: "openid email profile".to_string(),
                allowed_emails: "pavel@flegr.me".to_string(),
                auto_redirect: false,
            },
            ..Default::default()
        };

        let login_resp = start_login(&cfg).await.expect("start_login succeeds");
        assert_eq!(login_resp.status(), StatusCode::FOUND);
        let location = login_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        let parsed = Url::parse(location).expect("valid redirect URL");
        let qp: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
        assert_eq!(qp.get("client_id").map(String::as_str), Some("o2-client"));
        assert_eq!(
            qp.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
        *state.expected_challenge.write().unwrap() = qp["code_challenge"].clone();
        *state.expected_nonce.write().unwrap() = qp["nonce"].clone();

        let set_cookie = login_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(set_cookie.contains("HttpOnly"));
        let parsed_cookie = Cookie::parse(set_cookie.to_string()).expect("cookie parses");
        let signing_key =
            derive_state_hmac_key(&config::get_ext_auth_salt(), &cfg.oidc.client_secret);
        let state_payload = open_state_cookie(parsed_cookie.value(), &signing_key, unix_now_secs())
            .expect("state cookie verifies");
        assert_eq!(state_payload.state, qp["state"]);

        let discovery = fetch_discovery(&STRICT_HTTP_CLIENT, &cfg.oidc.issuer)
            .await
            .expect("discovery cached");
        let token_resp = exchange_code(
            &STRICT_HTTP_CLIENT,
            &discovery,
            &cfg.oidc,
            "good-code",
            &state_payload.code_verifier,
        )
        .await
        .expect("code exchanges");
        assert_eq!(
            token_resp.refresh_token.as_deref(),
            Some("idp-refresh-token")
        );

        let identity = resolve_identity(
            &STRICT_HTTP_CLIENT,
            &discovery,
            &cfg.oidc,
            &token_resp,
            &state_payload.nonce,
        )
        .await
        .expect("identity resolves");
        assert_eq!(identity.email, "pavel@flegr.me");
        assert_eq!(identity.given_name, "Pavel");
        assert_eq!(identity.family_name, "Flegr");
        assert!(cfg.oidc.is_email_allowed(&identity.email));

        let mut blocked_cfg = cfg.oidc.clone();
        blocked_cfg.allowed_emails = "someone-else@flegr.me".to_string();
        assert!(!blocked_cfg.is_email_allowed(&identity.email));
    }
}
