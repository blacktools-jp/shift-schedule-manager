use std::error::Error;
use std::fmt::{Display, Formatter};
use std::future::Future;
use std::io::Write;
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand_core::{OsRng, RngCore};
use rsa::RsaPublicKey;
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::signature::Verifier;
use rsa::traits::PublicKeyParts;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use subtle::ConstantTimeEq;
use tokio::sync::{RwLock, Semaphore};
use url::Url;

use crate::auth::{
    AuthenticatedSession, NewSession, SessionError, create_session,
    link_google_identity_for_session, resolve_or_bootstrap_google_staff_id,
};

const GOOGLE_AUTHORIZATION_ENDPOINT: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
const GOOGLE_JWKS_ENDPOINT: &str = "https://www.googleapis.com/oauth2/v3/certs";
const GOOGLE_ISSUER: &str = "https://accounts.google.com";
const GOOGLE_ALT_ISSUER: &str = "accounts.google.com";
const OIDC_TRANSACTION_TTL_SECONDS: i64 = 5 * 60;
const OIDC_JWKS_TTL_SECONDS: i64 = 60 * 60;
const OIDC_MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const OIDC_HTTP_CONCURRENCY: usize = 4;
const OIDC_RANDOM_BYTES: usize = 32;

static OIDC_HTTP_SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();

pub type OidcHttpFuture<'a> =
    Pin<Box<dyn Future<Output = Result<OidcHttpResponse, OidcHttpError>> + Send + 'a>>;

/// A provider request always targets one of the fixed Google HTTPS endpoints.
pub struct OidcHttpRequest {
    method: OidcHttpMethod,
    url: &'static str,
    body: Option<Vec<u8>>,
}

enum OidcHttpMethod {
    Get,
    PostForm,
}

pub struct OidcHttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OidcHttpError;

impl Display for OidcHttpError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Google identity provider request failed")
    }
}

impl Error for OidcHttpError {}

/// Injectable only at the HTTPS provider boundary, for contract tests.
pub trait OidcHttpClient: Send + Sync {
    fn send<'a>(&'a self, request: OidcHttpRequest) -> OidcHttpFuture<'a>;
}

impl OidcHttpRequest {
    fn get(url: &'static str) -> Self {
        Self {
            method: OidcHttpMethod::Get,
            url,
            body: None,
        }
    }

    fn post_form(url: &'static str, body: Vec<u8>) -> Self {
        Self {
            method: OidcHttpMethod::PostForm,
            url,
            body: Some(body),
        }
    }
}

/// Google client configuration. The client secret is never exposed by Debug or Display.
#[derive(Clone)]
pub struct GoogleOidcConfig {
    client_id: String,
    client_secret: String,
    redirect_uri: Url,
}

impl GoogleOidcConfig {
    pub fn new(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_uri: &str,
    ) -> Result<Self, OidcConfigError> {
        let client_id = client_id.into();
        let client_secret = client_secret.into();
        if !valid_config_string(&client_id) || !valid_config_string(&client_secret) {
            return Err(OidcConfigError::Invalid);
        }
        let redirect_uri = Url::parse(redirect_uri).map_err(|_| OidcConfigError::Invalid)?;
        let loopback_http = redirect_uri.scheme() == "http"
            && redirect_uri
                .host_str()
                .is_some_and(|host| matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1"));
        if (redirect_uri.scheme() != "https" && !loopback_http)
            || redirect_uri.host_str().is_none()
            || !redirect_uri.username().is_empty()
            || redirect_uri.password().is_some()
            || redirect_uri.path() != "/api/auth/google/callback"
            || redirect_uri.query().is_some()
            || redirect_uri.fragment().is_some()
        {
            return Err(OidcConfigError::Invalid);
        }
        Ok(Self {
            client_id,
            client_secret,
            redirect_uri,
        })
    }

    pub fn from_env() -> Option<Self> {
        Self::new(
            std::env::var("PALLOG_GOOGLE_CLIENT_ID").ok()?,
            std::env::var("PALLOG_GOOGLE_CLIENT_SECRET").ok()?,
            &std::env::var("PALLOG_GOOGLE_REDIRECT_URI").ok()?,
        )
        .ok()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OidcConfigError {
    Invalid,
}

impl Display for OidcConfigError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Google OIDC configuration is invalid")
    }
}

impl Error for OidcConfigError {}

/// Internal error class; provider details and credentials never reach a browser or log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoogleOidcError {
    InvalidRequest,
    Database,
    Provider,
    Session,
    Clock,
}

impl Display for GoogleOidcError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Google login could not be completed")
    }
}

impl Error for GoogleOidcError {}

/// Result of a login callback that was processed without an internal failure.
pub enum GoogleLoginOutcome {
    SignedIn(NewSession),
    /// The state, PKCE verifier or code is unusable, or the login transaction is gone.
    InvalidTransaction,
    /// Google verified the account, but no active staff member can use it.
    NoStaffForAccount,
}

/// Login methods configured for this process. Google availability is combined with its
/// persisted global preference by the request handlers.
#[derive(Clone)]
pub struct LoginMethods {
    passcode_enabled: bool,
    google: Option<Arc<GoogleOidcService>>,
}

impl Default for LoginMethods {
    fn default() -> Self {
        Self {
            passcode_enabled: true,
            google: None,
        }
    }
}

impl LoginMethods {
    pub fn new(passcode_enabled: bool, google: Option<Arc<GoogleOidcService>>) -> Self {
        Self {
            passcode_enabled,
            google,
        }
    }

    pub fn from_env() -> Self {
        let configured =
            std::env::var("PALLOG_AUTH_METHODS").unwrap_or_else(|_| "passcode".to_owned());
        let methods = configured.split(',').map(str::trim).collect::<Vec<_>>();
        let passcode_enabled = methods.contains(&"passcode");
        let google_requested = methods.contains(&"google");
        let google = if google_requested && CurlOidcHttpClient::is_available() {
            GoogleOidcConfig::from_env().map(|config| {
                Arc::new(GoogleOidcService::new(config, Arc::new(CurlOidcHttpClient)))
            })
        } else {
            None
        };
        Self {
            passcode_enabled,
            google,
        }
    }

    pub fn passcode_enabled(&self) -> bool {
        self.passcode_enabled
    }

    pub fn google_enabled(&self) -> bool {
        self.google.is_some()
    }

    pub(crate) fn google_service(&self) -> Option<Arc<GoogleOidcService>> {
        self.google.clone()
    }
}

/// Configured Google OIDC flow and a short-lived JWKS cache.
pub struct GoogleOidcService {
    config: GoogleOidcConfig,
    http: Arc<dyn OidcHttpClient>,
    jwks: RwLock<Option<CachedJwks>>,
}

impl GoogleOidcService {
    pub fn new(config: GoogleOidcConfig, http: Arc<dyn OidcHttpClient>) -> Self {
        Self {
            config,
            http,
            jwks: RwLock::new(None),
        }
    }

    pub async fn begin_login(
        &self,
        pool: &SqlitePool,
    ) -> Result<AuthorizationStart, GoogleOidcError> {
        begin_login(pool, &self.config).await
    }

    pub async fn begin_identity_link(
        &self,
        pool: &SqlitePool,
        session: &AuthenticatedSession,
    ) -> Result<AuthorizationStart, GoogleOidcError> {
        begin_identity_link(pool, &self.config, session).await
    }

    pub async fn complete_login(
        &self,
        pool: &SqlitePool,
        state: &str,
        state_cookie: &str,
        verifier_cookie: &str,
        code: &str,
    ) -> Result<GoogleLoginOutcome, GoogleOidcError> {
        if !state_cookie_matches(state, state_cookie)
            || !valid_code_verifier(verifier_cookie)
            || code.is_empty()
            || code.len() > 4096
            || state.len() > 128
        {
            return Ok(GoogleLoginOutcome::InvalidTransaction);
        }
        let Some(transaction) = consume_login_transaction(pool, state).await? else {
            return Ok(GoogleLoginOutcome::InvalidTransaction);
        };

        let claims = self
            .verify_code(&transaction.nonce, verifier_cookie, code)
            .await?;
        let Some(staff_id) = resolve_or_bootstrap_google_staff_id(
            pool,
            &claims.sub,
            claims.email.as_deref(),
            claims.email_verified,
        )
        .await
        .map_err(|_| GoogleOidcError::Database)?
        else {
            return Ok(GoogleLoginOutcome::NoStaffForAccount);
        };
        match create_session(pool, &staff_id).await {
            Ok(session) => Ok(GoogleLoginOutcome::SignedIn(session)),
            Err(SessionError::StaffUnavailable) => Ok(GoogleLoginOutcome::NoStaffForAccount),
            Err(_) => Err(GoogleOidcError::Session),
        }
    }

    pub async fn complete_identity_link(
        &self,
        pool: &SqlitePool,
        session: &AuthenticatedSession,
        state: &str,
        state_cookie: &str,
        verifier_cookie: &str,
        code: &str,
    ) -> Result<bool, GoogleOidcError> {
        if !state_cookie_matches(state, state_cookie) {
            return Ok(false);
        }
        let Some(transaction) = consume_identity_link_transaction(pool, state).await? else {
            return Ok(false);
        };
        if !valid_code_verifier(verifier_cookie) || code.is_empty() || code.len() > 4096 {
            return Ok(false);
        }
        let same_staff = transaction.staff_id == session.staff_id();
        let same_session = transaction.session_hash.len() == session.session_hash().len()
            && bool::from(
                transaction
                    .session_hash
                    .as_slice()
                    .ct_eq(session.session_hash().as_slice()),
            );
        if !same_staff || !same_session {
            return Ok(false);
        }
        let claims = self
            .verify_code(&transaction.nonce, verifier_cookie, code)
            .await?;
        Ok(link_google_identity_for_session(pool, session, &claims.sub)
            .await
            .is_ok())
    }

    async fn verify_code(
        &self,
        expected_nonce: &str,
        verifier_cookie: &str,
        code: &str,
    ) -> Result<GoogleIdTokenClaims, GoogleOidcError> {
        let token_request = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", code)
            .append_pair("redirect_uri", self.config.redirect_uri.as_str())
            .append_pair("client_id", &self.config.client_id)
            .append_pair("client_secret", &self.config.client_secret)
            .append_pair("code_verifier", verifier_cookie)
            .finish()
            .into_bytes();
        let token_response = self
            .http
            .send(OidcHttpRequest::post_form(
                GOOGLE_TOKEN_ENDPOINT,
                token_request,
            ))
            .await
            .map_err(|_| GoogleOidcError::Provider)?;
        if token_response.status != 200 || token_response.body.len() > OIDC_MAX_RESPONSE_BYTES {
            return Err(GoogleOidcError::Provider);
        }
        let token: GoogleTokenResponse =
            serde_json::from_slice(&token_response.body).map_err(|_| GoogleOidcError::Provider)?;
        if token.id_token.len() > 16 * 1024 {
            return Err(GoogleOidcError::Provider);
        }
        let now = unix_now()?;
        let jwks = self.load_jwks(now, false).await?;
        match validate_id_token(&token.id_token, &jwks, &self.config, expected_nonce, now) {
            Ok(claims) => Ok(claims),
            Err(TokenValidationError::UnknownKey) => {
                let refreshed = self.load_jwks(now, true).await?;
                validate_id_token(
                    &token.id_token,
                    &refreshed,
                    &self.config,
                    expected_nonce,
                    now,
                )
                .map_err(|_| GoogleOidcError::Provider)
            }
            Err(_) => Err(GoogleOidcError::Provider),
        }
    }

    async fn load_jwks(&self, now: i64, refresh: bool) -> Result<GoogleJwks, GoogleOidcError> {
        if !refresh
            && let Some(cache) = self.jwks.read().await.as_ref()
            && cache.expires_at > now
        {
            return Ok(cache.value.clone());
        }
        let response = self
            .http
            .send(OidcHttpRequest::get(GOOGLE_JWKS_ENDPOINT))
            .await
            .map_err(|_| GoogleOidcError::Provider)?;
        if response.status != 200 || response.body.len() > OIDC_MAX_RESPONSE_BYTES {
            return Err(GoogleOidcError::Provider);
        }
        let value: GoogleJwks =
            serde_json::from_slice(&response.body).map_err(|_| GoogleOidcError::Provider)?;
        if value.keys.is_empty() || value.keys.len() > 32 {
            return Err(GoogleOidcError::Provider);
        }
        *self.jwks.write().await = Some(CachedJwks {
            expires_at: now.saturating_add(OIDC_JWKS_TTL_SECONDS),
            value: value.clone(),
        });
        Ok(value)
    }
}

#[derive(Clone)]
pub struct AuthorizationStart {
    pub authorization_url: String,
    pub state_cookie: String,
    pub verifier_cookie: String,
}

struct LoginTransaction {
    nonce: String,
}

struct IdentityLinkTransaction {
    staff_id: String,
    session_hash: Vec<u8>,
    nonce: String,
}

async fn begin_login(
    pool: &SqlitePool,
    config: &GoogleOidcConfig,
) -> Result<AuthorizationStart, GoogleOidcError> {
    let now = unix_now()?;
    let state = random_url_token()?;
    let nonce = random_url_token()?;
    let verifier = random_url_token()?;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    sqlx::query("DELETE FROM oidc_login_transactions WHERE expires_at <= ?")
        .bind(now)
        .execute(pool)
        .await
        .map_err(|_| GoogleOidcError::Database)?;
    sqlx::query(
        "INSERT INTO oidc_login_transactions (state_hash, nonce, expires_at) VALUES (?, ?, ?)",
    )
    .bind(Sha256::digest(state.as_bytes()).as_slice())
    .bind(&nonce)
    .bind(now.saturating_add(OIDC_TRANSACTION_TTL_SECONDS))
    .execute(pool)
    .await
    .map_err(|_| GoogleOidcError::Database)?;

    let mut authorization_url =
        Url::parse(GOOGLE_AUTHORIZATION_ENDPOINT).map_err(|_| GoogleOidcError::Provider)?;
    authorization_url.query_pairs_mut().extend_pairs([
        ("client_id", config.client_id.as_str()),
        ("redirect_uri", config.redirect_uri.as_str()),
        ("response_type", "code"),
        ("scope", "openid email profile"),
        ("state", state.as_str()),
        ("nonce", nonce.as_str()),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ]);
    Ok(AuthorizationStart {
        authorization_url: authorization_url.into(),
        state_cookie: state,
        verifier_cookie: verifier,
    })
}

async fn begin_identity_link(
    pool: &SqlitePool,
    config: &GoogleOidcConfig,
    session: &AuthenticatedSession,
) -> Result<AuthorizationStart, GoogleOidcError> {
    let now = unix_now()?;
    let state = random_url_token()?;
    let nonce = random_url_token()?;
    let verifier = random_url_token()?;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| GoogleOidcError::Database)?;
    sqlx::query("DELETE FROM google_identity_link_transactions WHERE expires_at <= ?")
        .bind(now)
        .execute(&mut *transaction)
        .await
        .map_err(|_| GoogleOidcError::Database)?;
    let active_session: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM sessions INNER JOIN staff ON staff.staff_id = sessions.staff_id WHERE sessions.session_hash = ? AND sessions.staff_id = ? AND sessions.expires_at > ? AND staff.status = 'active')",
    )
    .bind(session.session_hash().as_slice())
    .bind(session.staff_id())
    .bind(now)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| GoogleOidcError::Database)?;
    if !active_session {
        return Err(GoogleOidcError::Session);
    }
    sqlx::query(
        "INSERT INTO google_identity_link_transactions (state_hash, staff_id, session_hash, nonce, expires_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(Sha256::digest(state.as_bytes()).as_slice())
    .bind(session.staff_id())
    .bind(session.session_hash().as_slice())
    .bind(&nonce)
    .bind(now.saturating_add(OIDC_TRANSACTION_TTL_SECONDS))
    .execute(&mut *transaction)
    .await
    .map_err(|_| GoogleOidcError::Database)?;
    transaction
        .commit()
        .await
        .map_err(|_| GoogleOidcError::Database)?;

    let mut authorization_url =
        Url::parse(GOOGLE_AUTHORIZATION_ENDPOINT).map_err(|_| GoogleOidcError::Provider)?;
    authorization_url.query_pairs_mut().extend_pairs([
        ("client_id", config.client_id.as_str()),
        ("redirect_uri", config.redirect_uri.as_str()),
        ("response_type", "code"),
        ("scope", "openid email profile"),
        ("state", state.as_str()),
        ("nonce", nonce.as_str()),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("prompt", "select_account"),
    ]);
    Ok(AuthorizationStart {
        authorization_url: authorization_url.into(),
        state_cookie: state,
        verifier_cookie: verifier,
    })
}

async fn consume_login_transaction(
    pool: &SqlitePool,
    state: &str,
) -> Result<Option<LoginTransaction>, GoogleOidcError> {
    if state.len() != 43
        || !state
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return Ok(None);
    }
    let now = unix_now()?;
    let nonce = sqlx::query_scalar::<_, String>(
        "DELETE FROM oidc_login_transactions WHERE state_hash = ? AND expires_at > ? RETURNING nonce",
    )
    .bind(Sha256::digest(state.as_bytes()).as_slice())
    .bind(now)
    .fetch_optional(pool)
    .await
    .map_err(|_| GoogleOidcError::Database)?;
    Ok(nonce.map(|nonce| LoginTransaction { nonce }))
}

async fn consume_identity_link_transaction(
    pool: &SqlitePool,
    state: &str,
) -> Result<Option<IdentityLinkTransaction>, GoogleOidcError> {
    if state.len() != 43
        || !state
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return Ok(None);
    }
    let now = unix_now()?;
    let row = sqlx::query_as::<_, (String, Vec<u8>, String)>(
        "DELETE FROM google_identity_link_transactions WHERE state_hash = ? AND expires_at > ? RETURNING staff_id, session_hash, nonce",
    )
    .bind(Sha256::digest(state.as_bytes()).as_slice())
    .bind(now)
    .fetch_optional(pool)
    .await
    .map_err(|_| GoogleOidcError::Database)?;
    Ok(
        row.map(|(staff_id, session_hash, nonce)| IdentityLinkTransaction {
            staff_id,
            session_hash,
            nonce,
        }),
    )
}

pub(crate) fn state_cookie_matches(state: &str, cookie: &str) -> bool {
    state.len() == 43 && cookie.len() == 43 && bool::from(state.as_bytes().ct_eq(cookie.as_bytes()))
}

fn random_url_token() -> Result<String, GoogleOidcError> {
    let mut bytes = [0_u8; OIDC_RANDOM_BYTES];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| GoogleOidcError::Provider)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn valid_code_verifier(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
}

#[derive(Deserialize)]
struct GoogleTokenResponse {
    id_token: String,
}

#[derive(Clone, Deserialize)]
struct GoogleJwks {
    keys: Vec<GoogleJwk>,
}

#[derive(Clone, Deserialize)]
struct GoogleJwk {
    kty: String,
    kid: String,
    n: String,
    e: String,
    #[serde(rename = "use")]
    key_use: Option<String>,
    alg: Option<String>,
}

struct CachedJwks {
    expires_at: i64,
    value: GoogleJwks,
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    kid: String,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct GoogleIdTokenClaims {
    iss: String,
    aud: TokenAudience,
    sub: String,
    exp: i64,
    iat: i64,
    nbf: Option<i64>,
    nonce: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: bool,
    azp: Option<String>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
enum TokenAudience {
    One(String),
    Many(Vec<String>),
}

impl TokenAudience {
    fn contains(&self, client_id: &str) -> bool {
        match self {
            Self::One(value) => value == client_id,
            Self::Many(values) => values.iter().any(|value| value == client_id),
        }
    }

    fn requires_authorized_party(&self) -> bool {
        matches!(self, Self::Many(values) if values.len() > 1)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenValidationError {
    Invalid,
    UnknownKey,
}

fn validate_id_token(
    token: &str,
    jwks: &GoogleJwks,
    config: &GoogleOidcConfig,
    expected_nonce: &str,
    now: i64,
) -> Result<GoogleIdTokenClaims, TokenValidationError> {
    let mut parts = token.split('.');
    let (Some(encoded_header), Some(encoded_claims), Some(encoded_signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(TokenValidationError::Invalid);
    };
    let header_bytes = URL_SAFE_NO_PAD
        .decode(encoded_header)
        .map_err(|_| TokenValidationError::Invalid)?;
    let header: JwtHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| TokenValidationError::Invalid)?;
    if header.alg != "RS256" || header.kid.is_empty() || header.kid.len() > 128 {
        return Err(TokenValidationError::Invalid);
    }
    let Some(jwk) = jwks.keys.iter().find(|key| key.kid == header.kid) else {
        return Err(TokenValidationError::UnknownKey);
    };
    if jwk.kty != "RSA"
        || jwk.key_use.as_deref().is_some_and(|value| value != "sig")
        || jwk.alg.as_deref().is_some_and(|value| value != "RS256")
    {
        return Err(TokenValidationError::Invalid);
    }
    let modulus = URL_SAFE_NO_PAD
        .decode(&jwk.n)
        .map_err(|_| TokenValidationError::Invalid)?;
    let exponent = URL_SAFE_NO_PAD
        .decode(&jwk.e)
        .map_err(|_| TokenValidationError::Invalid)?;
    let public_key = RsaPublicKey::new(
        rsa::BigUint::from_bytes_be(&modulus),
        rsa::BigUint::from_bytes_be(&exponent),
    )
    .map_err(|_| TokenValidationError::Invalid)?;
    if !(2048..=8192).contains(&public_key.n().bits()) || public_key.e().to_bytes_be() != [1, 0, 1]
    {
        return Err(TokenValidationError::Invalid);
    }
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(encoded_signature)
        .map_err(|_| TokenValidationError::Invalid)?;
    let signature = Signature::try_from(signature_bytes.as_slice())
        .map_err(|_| TokenValidationError::Invalid)?;
    let signing_input = format!("{encoded_header}.{encoded_claims}");
    VerifyingKey::<Sha256>::new(public_key)
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| TokenValidationError::Invalid)?;

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(encoded_claims)
        .map_err(|_| TokenValidationError::Invalid)?;
    let claims: GoogleIdTokenClaims =
        serde_json::from_slice(&claims_bytes).map_err(|_| TokenValidationError::Invalid)?;
    let nonce_matches = claims.nonce.len() == expected_nonce.len()
        && bool::from(claims.nonce.as_bytes().ct_eq(expected_nonce.as_bytes()));
    let audience_valid = claims.aud.contains(&config.client_id)
        && (!claims.aud.requires_authorized_party()
            || claims.azp.as_deref() == Some(config.client_id.as_str()))
        && claims
            .azp
            .as_deref()
            .is_none_or(|authorized_party| authorized_party == config.client_id);
    if !matches!(claims.iss.as_str(), GOOGLE_ISSUER | GOOGLE_ALT_ISSUER)
        || !audience_valid
        || claims.exp <= now
        || claims.iat > now.saturating_add(60)
        || claims.nbf.is_some_and(|not_before| not_before > now)
        || !nonce_matches
        || !claims.email_verified
        || !valid_subject(&claims.sub)
    {
        return Err(TokenValidationError::Invalid);
    }
    Ok(claims)
}

#[derive(Clone, Copy)]
pub struct CurlOidcHttpClient;

impl CurlOidcHttpClient {
    fn is_available() -> bool {
        Command::new("curl")
            .args(["-q", "--version"])
            .output()
            .is_ok_and(|output| output.status.success())
    }
}

impl OidcHttpClient for CurlOidcHttpClient {
    fn send<'a>(&'a self, request: OidcHttpRequest) -> OidcHttpFuture<'a> {
        Box::pin(async move {
            let slots =
                OIDC_HTTP_SLOTS.get_or_init(|| Arc::new(Semaphore::new(OIDC_HTTP_CONCURRENCY)));
            let permit = slots
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| OidcHttpError)?;
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                curl_request(request)
            })
            .await
            .map_err(|_| OidcHttpError)?
        })
    }
}

fn curl_request(request: OidcHttpRequest) -> Result<OidcHttpResponse, OidcHttpError> {
    let mut command = Command::new("curl");
    command.args([
        "-q",
        "--silent",
        "--show-error",
        "--connect-timeout",
        "5",
        "--max-time",
        "12",
        "--max-filesize",
        "1048576",
        "--proto",
        "=https",
        "--tlsv1.2",
        "--write-out",
        "\n%{http_code}",
    ]);
    match request.method {
        OidcHttpMethod::Get => {
            command.args(["--request", "GET"]);
            command.stdin(Stdio::null());
        }
        OidcHttpMethod::PostForm => {
            command.args([
                "--request",
                "POST",
                "--header",
                "content-type: application/x-www-form-urlencoded",
                "--data-binary",
                "@-",
            ]);
            command.stdin(Stdio::piped());
        }
    }
    command
        .arg("--url")
        .arg(request.url)
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().map_err(|_| OidcHttpError)?;
    if let Some(body) = request.body {
        let mut input = child.stdin.take().ok_or(OidcHttpError)?;
        input.write_all(&body).map_err(|_| OidcHttpError)?;
    }
    let output = child.wait_with_output().map_err(|_| OidcHttpError)?;
    if !output.status.success() || output.stdout.len() > OIDC_MAX_RESPONSE_BYTES + 8 {
        return Err(OidcHttpError);
    }
    let Some(status_separator) = output.stdout.iter().rposition(|byte| *byte == b'\n') else {
        return Err(OidcHttpError);
    };
    let status = std::str::from_utf8(&output.stdout[status_separator + 1..])
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or(OidcHttpError)?;
    let body = output.stdout[..status_separator].to_vec();
    if body.len() > OIDC_MAX_RESPONSE_BYTES {
        return Err(OidcHttpError);
    }
    Ok(OidcHttpResponse { status, body })
}

fn unix_now() -> Result<i64, GoogleOidcError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| GoogleOidcError::Clock)?
        .as_secs()
        .try_into()
        .map_err(|_| GoogleOidcError::Clock)
}

fn valid_config_string(value: &str) -> bool {
    !value.trim().is_empty()
        && value == value.trim()
        && value.len() <= 512
        && !value.chars().any(char::is_control)
}

fn valid_subject(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value == value.trim()
        && !value.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::{
        GoogleIdTokenClaims, GoogleJwk, GoogleJwks, GoogleOidcConfig, GoogleOidcService,
        OidcHttpClient, OidcHttpError, OidcHttpFuture, OidcHttpRequest, OidcHttpResponse,
        TokenValidationError, begin_login, consume_login_transaction, state_cookie_matches,
        validate_id_token,
    };
    use crate::auth::link_google_identity;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use rand_core::OsRng;
    use rsa::RsaPrivateKey;
    use rsa::pkcs1v15::Pkcs1v15Sign;
    use rsa::traits::PublicKeyParts;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use sqlx::SqlitePool;
    use std::collections::VecDeque;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    static NEXT_DATABASE_ID: AtomicU64 = AtomicU64::new(0);

    async fn test_database() -> (SqlitePool, PathBuf) {
        let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "pallog-google-oidc-test-{}-{id}.sqlite3",
            std::process::id()
        ));
        // Windows reuses process ids, so a file left by an earlier failed run may exist.
        for stale in [
            path.clone(),
            path.with_extension("sqlite3-wal"),
            path.with_extension("sqlite3-shm"),
        ] {
            let _ = std::fs::remove_file(stale);
        }
        let pool = crate::db::connect_and_migrate(&path)
            .await
            .expect("test database should connect and migrate");
        (pool, path)
    }

    async fn remove_database(pool: SqlitePool, path: PathBuf) {
        pool.close().await;
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite3-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite3-shm"));
    }

    fn test_config() -> GoogleOidcConfig {
        GoogleOidcConfig::new(
            "test-client.apps.googleusercontent.com",
            "test-secret",
            "https://pallog.example.test/api/auth/google/callback",
        )
        .unwrap()
    }

    fn test_key() -> RsaPrivateKey {
        RsaPrivateKey::new(&mut OsRng, 2048).expect("test RSA key should generate")
    }

    fn base64_uint(value: &rsa::BigUint) -> String {
        URL_SAFE_NO_PAD.encode(value.to_bytes_be())
    }

    fn sign_token(private_key: &RsaPrivateKey, claims: Value) -> (String, GoogleJwks) {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","kid":"test-key"}"#);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let signing_input = format!("{header}.{payload}");
        let signature = private_key
            .sign(
                Pkcs1v15Sign::new::<Sha256>(),
                &Sha256::digest(signing_input.as_bytes()),
            )
            .expect("fixture token should sign");
        let public_key = private_key.to_public_key();
        let jwks = GoogleJwks {
            keys: vec![GoogleJwk {
                kty: "RSA".to_owned(),
                kid: "test-key".to_owned(),
                n: base64_uint(public_key.n()),
                e: base64_uint(public_key.e()),
                key_use: Some("sig".to_owned()),
                alg: Some("RS256".to_owned()),
            }],
        };
        (
            format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature)),
            jwks,
        )
    }

    struct MockOidcHttpClient {
        responses: Mutex<VecDeque<OidcHttpResponse>>,
        requests: Mutex<Vec<OidcHttpRequest>>,
    }

    impl MockOidcHttpClient {
        fn new(responses: Vec<OidcHttpResponse>) -> Self {
            Self {
                responses: Mutex::new(responses.into()),
                requests: Mutex::new(Vec::new()),
            }
        }
    }

    impl OidcHttpClient for MockOidcHttpClient {
        fn send<'a>(&'a self, request: OidcHttpRequest) -> OidcHttpFuture<'a> {
            Box::pin(async move {
                self.requests.lock().unwrap().push(request);
                self.responses
                    .lock()
                    .unwrap()
                    .pop_front()
                    .ok_or(OidcHttpError)
            })
        }
    }

    #[test]
    fn google_callback_requires_https_except_loopback_development() {
        assert!(
            GoogleOidcConfig::new(
                "client",
                "secret",
                "https://app.example/api/auth/google/callback"
            )
            .is_ok()
        );
        assert!(
            GoogleOidcConfig::new(
                "client",
                "secret",
                "http://localhost:3000/api/auth/google/callback"
            )
            .is_ok()
        );
        for redirect in [
            "http://app.example/api/auth/google/callback",
            "https://user:password@app.example/api/auth/google/callback",
            "https://app.example/api/auth/google/callback?next=https://attacker.example",
            "https://app.example/api/auth/google/callback#fragment",
            "https://app.example/other-callback",
        ] {
            assert!(GoogleOidcConfig::new("client", "secret", redirect).is_err());
        }
        assert!(
            GoogleOidcConfig::new(
                " ",
                "secret",
                "https://app.example/api/auth/google/callback"
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn authorization_request_uses_state_nonce_and_pkce_s256_and_state_is_single_use() {
        let (pool, path) = test_database().await;
        let start = begin_login(&pool, &test_config()).await.unwrap();
        let url = url::Url::parse(&start.authorization_url).unwrap();
        let query = url
            .query_pairs()
            .collect::<std::collections::HashMap<_, _>>();
        let state = query.get("state").unwrap().to_string();
        let nonce = query.get("nonce").unwrap();
        let verifier = &start.verifier_cookie;
        assert_eq!(state, start.state_cookie);
        assert_eq!(nonce.len(), 43);
        assert_eq!(verifier.len(), 43);
        assert_eq!(query.get("response_type").unwrap(), "code");
        assert_eq!(query.get("code_challenge_method").unwrap(), "S256");
        assert_eq!(
            query.get("code_challenge").unwrap(),
            &URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
        );
        assert!(state_cookie_matches(&state, &start.state_cookie));
        assert!(!state_cookie_matches(&state, "attacker-state"));

        assert!(
            consume_login_transaction(&pool, &state)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            consume_login_transaction(&pool, &state)
                .await
                .unwrap()
                .is_none()
        );
        remove_database(pool, path).await;
    }

    #[tokio::test]
    async fn expired_oidc_state_cannot_be_consumed() {
        let (pool, path) = test_database().await;
        let start = begin_login(&pool, &test_config()).await.unwrap();
        let url = url::Url::parse(&start.authorization_url).unwrap();
        let state = url
            .query_pairs()
            .find_map(|(key, value)| (key == "state").then_some(value.into_owned()))
            .unwrap();
        sqlx::query("UPDATE oidc_login_transactions SET expires_at = 1")
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            consume_login_transaction(&pool, &state)
                .await
                .unwrap()
                .is_none()
        );
        remove_database(pool, path).await;
    }

    #[tokio::test]
    async fn google_callback_validates_token_maps_only_sub_and_issues_one_session() {
        let (pool, path) = test_database().await;
        sqlx::query(
            "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff 1', 'staff', 'active', '2024-01-01')",
        )
        .execute(&pool)
        .await
        .unwrap();
        link_google_identity(&pool, "U1", "google-sub-1")
            .await
            .unwrap();

        let callback_start = begin_login(&pool, &test_config()).await.unwrap();
        let callback_url = url::Url::parse(&callback_start.authorization_url).unwrap();
        let callback_state = callback_url
            .query_pairs()
            .find_map(|(key, value)| (key == "state").then_some(value.into_owned()))
            .unwrap();
        let callback_nonce = callback_url
            .query_pairs()
            .find_map(|(key, value)| (key == "nonce").then_some(value.into_owned()))
            .unwrap();
        let now = super::unix_now().unwrap();
        let callback_claims = json!({
            "iss":"https://accounts.google.com",
            "aud":"test-client.apps.googleusercontent.com",
            "sub":"google-sub-1",
            "email":"someone-else@example.test",
            "exp":now + 300,
            "iat":now,
            "nonce":callback_nonce,
            "email_verified":true
        });
        let (callback_token, callback_jwks) = sign_token(&test_key(), callback_claims);
        let jwk = &callback_jwks.keys[0];
        let callback_jwks_body = serde_json::to_vec(&json!({"keys":[{
            "kty":jwk.kty,"kid":jwk.kid,"n":jwk.n,"e":jwk.e,"use":"sig","alg":"RS256"
        }]}))
        .unwrap();
        let http = Arc::new(MockOidcHttpClient::new(vec![
            OidcHttpResponse {
                status: 200,
                body: serde_json::to_vec(&json!({"id_token":callback_token})).unwrap(),
            },
            OidcHttpResponse {
                status: 200,
                body: callback_jwks_body,
            },
        ]));
        let service = GoogleOidcService::new(test_config(), http.clone());
        let session = service
            .complete_login(
                &pool,
                &callback_state,
                &callback_start.state_cookie,
                &callback_start.verifier_cookie,
                "authorization-code",
            )
            .await
            .unwrap();
        let super::GoogleLoginOutcome::SignedIn(session) = session else {
            panic!("linked Google subject should resolve to U1");
        };
        assert_eq!(session.staff_id, "U1");
        assert_eq!(http.requests.lock().unwrap().len(), 2);
        let request = http.requests.lock().unwrap().remove(0);
        assert!(request.body.as_deref().is_some_and(|body| {
            String::from_utf8_lossy(body).contains("code_verifier=")
                && String::from_utf8_lossy(body).contains("client_secret=")
        }));
        assert!(matches!(
            service
                .complete_login(
                    &pool,
                    &callback_state,
                    &callback_start.state_cookie,
                    &callback_start.verifier_cookie,
                    "authorization-code",
                )
                .await
                .unwrap(),
            super::GoogleLoginOutcome::InvalidTransaction
        ));
        let session_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM sessions WHERE staff_id='U1'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(session_count, 1);
        remove_database(pool, path).await;
    }

    #[test]
    fn id_token_signature_and_standard_claims_are_all_verified() {
        let config = test_config();
        let private_key = test_key();
        let now = 1_800_000_000_i64;
        let valid = json!({
            "iss":"https://accounts.google.com",
            "aud":"test-client.apps.googleusercontent.com",
            "sub":"google-sub-1",
            "exp":now + 300,
            "iat":now,
            "nonce":"expected-nonce",
            "email_verified":true
        });
        let (token, jwks) = sign_token(&private_key, valid.clone());
        let claims: GoogleIdTokenClaims =
            validate_id_token(&token, &jwks, &config, "expected-nonce", now).unwrap();
        assert_eq!(claims.sub, "google-sub-1");

        for invalid_claims in [
            json!({"iss":"https://attacker.example","aud":"test-client.apps.googleusercontent.com","sub":"s","exp":now+300,"nonce":"expected-nonce","email_verified":true}),
            json!({"iss":"https://accounts.google.com","aud":"other-client","sub":"s","exp":now+300,"nonce":"expected-nonce","email_verified":true}),
            json!({"iss":"https://accounts.google.com","aud":"test-client.apps.googleusercontent.com","sub":"s","exp":now-1,"nonce":"expected-nonce","email_verified":true}),
            json!({"iss":"https://accounts.google.com","aud":"test-client.apps.googleusercontent.com","sub":"s","exp":now+300,"nonce":"wrong-nonce","email_verified":true}),
            json!({"iss":"https://accounts.google.com","aud":"test-client.apps.googleusercontent.com","sub":"s","exp":now+300,"nonce":"expected-nonce","email_verified":false}),
            json!({"iss":"https://accounts.google.com","aud":"test-client.apps.googleusercontent.com","azp":"other-client","sub":"s","exp":now+300,"nonce":"expected-nonce","email_verified":true}),
            json!({"iss":"https://accounts.google.com","aud":["test-client.apps.googleusercontent.com","another-client"],"sub":"s","exp":now+300,"nonce":"expected-nonce","email_verified":true}),
        ] {
            let (token, jwks) = sign_token(&private_key, invalid_claims);
            assert_eq!(
                validate_id_token(&token, &jwks, &config, "expected-nonce", now),
                Err(TokenValidationError::Invalid)
            );
        }

        let (token, jwks) = sign_token(&private_key, valid);
        let mut token_parts = token.split('.');
        let header = token_parts.next().unwrap();
        let payload = token_parts.next().unwrap();
        let mut signature = URL_SAFE_NO_PAD.decode(token_parts.next().unwrap()).unwrap();
        signature[0] ^= 1;
        let tampered_token = format!("{header}.{payload}.{}", URL_SAFE_NO_PAD.encode(signature));
        assert_eq!(
            validate_id_token(&tampered_token, &jwks, &config, "expected-nonce", now),
            Err(TokenValidationError::Invalid)
        );
        let (token, _) = sign_token(
            &private_key,
            json!({
                "iss":"https://accounts.google.com","aud":"test-client.apps.googleusercontent.com",
                "sub":"s","exp":now+300,"nonce":"expected-nonce","email_verified":true
            }),
        );
        assert_eq!(
            validate_id_token(
                &token,
                &GoogleJwks { keys: vec![] },
                &config,
                "expected-nonce",
                now
            ),
            Err(TokenValidationError::UnknownKey)
        );
        assert_ne!(
            TokenValidationError::UnknownKey,
            TokenValidationError::Invalid
        );
    }
}
