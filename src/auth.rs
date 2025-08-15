use crate::config::AuthConfig;
use axum::{extract::Request, http::StatusCode, middleware::Next, response::Response};
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use thiserror::Error;
use tracing::{debug, error, info, warn};

#[derive(Error, Debug)]
pub enum AuthError {
    #[error("JWT token missing")]
    TokenMissing,
    #[error("JWT token invalid: {0}")]
    TokenInvalid(String),
    #[error("JWT algorithm not supported")]
    AlgorithmNotSupported,
    #[error("Failed to fetch JWKS: {0}")]
    JwksFetchFailed(String),
    #[error("No authentication required")]
    NoAuthRequired,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Claims {
    pub sub: String,
    pub exp: usize,
    pub iat: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuthManager {
    config: AuthConfig,
    client: Client,
}

impl AuthManager {
    #[must_use]
    pub fn new(config: AuthConfig) -> Self {
        Self {
            config,
            client: Client::new(),
        }
    }

    #[allow(clippy::missing_errors_doc)]
    pub async fn validate_token(&self, token: &str) -> Result<Claims, AuthError> {
        match self.config.mode.as_str() {
            "none" => Err(AuthError::NoAuthRequired),
            "jwt" => self.validate_jwt(token).await,
            _ => Err(AuthError::AlgorithmNotSupported),
        }
    }

    async fn validate_jwt(&self, token: &str) -> Result<Claims, AuthError> {
        let algorithm = match self.config.algorithm.as_deref() {
            Some("HS256") => Algorithm::HS256,
            Some("RS256") => Algorithm::RS256,
            _ => {
                warn!("🚫 Unsupported JWT algorithm: {:?}", self.config.algorithm);
                return Err(AuthError::AlgorithmNotSupported);
            }
        };

        debug!("🔑 Validating JWT with algorithm: {:?}", algorithm);

        let decoding_key = match algorithm {
            Algorithm::HS256 => {
                let secret = self.config.secret.as_ref().ok_or_else(|| {
                    warn!("🚫 HS256 algorithm configured but no secret provided");
                    AuthError::TokenInvalid("HS256 requires a secret".to_string())
                })?;
                debug!("🔑 Using HS256 with secret (length: {})", secret.len());
                DecodingKey::from_secret(secret.as_ref())
            }
            Algorithm::RS256 => {
                let jwks_uri = self.config.jwks_uri.as_ref().ok_or_else(|| {
                    warn!("🚫 RS256 algorithm configured but no JWKS URI provided");
                    AuthError::TokenInvalid("RS256 requires a JWKS URI".to_string())
                })?;
                debug!("🔑 Using RS256 with JWKS URI: {}", jwks_uri);
                self.get_jwks_key(jwks_uri).await?
            }
            _ => {
                warn!(
                    "🚫 Unsupported algorithm in JWT validation: {:?}",
                    algorithm
                );
                return Err(AuthError::AlgorithmNotSupported);
            }
        };

        let validation = Validation::new(algorithm);

        match decode::<Claims>(token, &decoding_key, &validation) {
            Ok(token_data) => {
                debug!(
                    "✅ JWT validation successful - Subject: {}, Expires: {}, Issued: {}",
                    token_data.claims.sub, token_data.claims.exp, token_data.claims.iat
                );
                Ok(token_data.claims)
            }
            Err(e) => {
                warn!("❌ JWT validation failed: {}", e);
                match e.kind() {
                    jsonwebtoken::errors::ErrorKind::ExpiredSignature => {
                        warn!("⏰ JWT token has expired");
                    }
                    jsonwebtoken::errors::ErrorKind::InvalidSignature => {
                        warn!("🔏 JWT signature is invalid");
                    }
                    jsonwebtoken::errors::ErrorKind::InvalidToken => {
                        warn!("🚫 JWT token format is invalid");
                    }
                    jsonwebtoken::errors::ErrorKind::InvalidIssuer => {
                        warn!("🏢 JWT issuer is invalid");
                    }
                    jsonwebtoken::errors::ErrorKind::InvalidAudience => {
                        warn!("👥 JWT audience is invalid");
                    }
                    _ => {
                        warn!(
                            "❓ JWT validation failed with unknown error: {:?}",
                            e.kind()
                        );
                    }
                }
                Err(AuthError::TokenInvalid(e.to_string()))
            }
        }
    }

    async fn get_jwks_key(&self, jwks_uri: &str) -> Result<DecodingKey, AuthError> {
        debug!("🔑 Fetching JWKS from: {}", jwks_uri);

        let response = match self.client.get(jwks_uri).send().await {
            Ok(resp) => {
                debug!("✅ JWKS response received with status: {}", resp.status());
                resp
            }
            Err(e) => {
                warn!("❌ Failed to fetch JWKS from {}: {}", jwks_uri, e);
                return Err(AuthError::JwksFetchFailed(e.to_string()));
            }
        };

        let jwks: Value = match response.json().await {
            Ok(jwks) => {
                debug!("✅ JWKS JSON parsed successfully");
                jwks
            }
            Err(e) => {
                warn!("❌ Failed to parse JWKS JSON from {}: {}", jwks_uri, e);
                return Err(AuthError::JwksFetchFailed(e.to_string()));
            }
        };

        // For simplicity, we'll use the first key in the JWKS
        // In a production environment, you'd want to match the key ID (kid) from the JWT
        if let Some(keys) = jwks["keys"].as_array() {
            debug!("🔑 Found {} keys in JWKS", keys.len());
            if let Some(first_key) = keys.first() {
                if let Some(_n) = first_key["n"].as_str() {
                    if let Some(_e) = first_key["e"].as_str() {
                        // This is a simplified implementation
                        // In production, you'd want to properly construct the RSA public key
                        warn!("🚫 RSA key construction not implemented for JWKS");
                        return Err(AuthError::JwksFetchFailed(
                            "RSA key construction not implemented".to_string(),
                        ));
                    }
                }
            }
        } else {
            warn!("🚫 No 'keys' array found in JWKS response");
        }

        warn!("🚫 No valid keys found in JWKS from {}", jwks_uri);
        Err(AuthError::JwksFetchFailed(
            "No valid keys found in JWKS".to_string(),
        ))
    }

    #[must_use]
    pub fn is_auth_required(&self) -> bool {
        self.config.mode != "none"
    }
}

#[derive(Debug, Clone)]
pub struct UserContext {
    pub user_id: Option<String>,
    pub authenticated: bool,
}

impl Default for UserContext {
    fn default() -> Self {
        Self::new()
    }
}

impl UserContext {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            user_id: None,
            authenticated: false,
        }
    }

    #[must_use]
    pub fn with_user(mut self, user_id: String) -> Self {
        self.user_id = Some(user_id);
        self.authenticated = true;
        self
    }
}

/// Extract client information from request headers
#[must_use]
fn extract_client_info(request: &Request) -> (String, String) {
    let client_ip = request
        .headers()
        .get("x-forwarded-for")
        .or_else(|| request.headers().get("x-real-ip"))
        .and_then(|h| h.to_str().ok())
        .unwrap_or("unknown");

    let user_agent = request
        .headers()
        .get("user-agent")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("unknown");

    (client_ip.to_string(), user_agent.to_string())
}

/// Extract and validate the authorization header
fn extract_auth_header(
    request: &Request,
    client_ip: &str,
    user_agent: &str,
    method: &str,
    path: &str,
) -> Result<String, (StatusCode, String)> {
    let Some(auth_header) = request.headers().get("Authorization") else {
        warn!(
            "🚫 Missing Authorization header for {} {} from {} (User-Agent: {})",
            method, path, client_ip, user_agent
        );
        return Err((
            StatusCode::UNAUTHORIZED,
            "Authorization header required".to_string(),
        ));
    };

    let Ok(auth_header_str) = auth_header.to_str() else {
        warn!(
            "🚫 Invalid Authorization header format for {} {} from {} (User-Agent: {})",
            method, path, client_ip, user_agent
        );
        return Err((
            StatusCode::UNAUTHORIZED,
            "Invalid Authorization header format".to_string(),
        ));
    };

    let Some(token) = auth_header_str.strip_prefix("Bearer ") else {
        warn!(
            "🚫 Missing Bearer prefix in Authorization header for {} {} from {} (Header: '{}')",
            method, path, client_ip, auth_header_str
        );
        return Err((
            StatusCode::UNAUTHORIZED,
            "Bearer token required".to_string(),
        ));
    };

    Ok(token.to_string())
}

/// Authentication middleware that validates JWT tokens for all endpoints
///
/// # Errors
///
/// Returns an error tuple `(StatusCode, String)` in the following cases:
/// - Internal server error if auth manager is not found
/// - Unauthorized if missing or invalid authorization header
/// - Unauthorized if JWT validation fails
pub async fn auth_middleware(
    mut request: Request,
    next: Next,
) -> Result<Response, (StatusCode, String)> {
    let (client_ip, user_agent) = extract_client_info(&request);
    let path = request.uri().path();
    let method = request.method().as_str();

    info!(
        "🔐 Authentication attempt - {} {} from {} (User-Agent: {})",
        method, path, client_ip, user_agent
    );

    // Extract the auth manager from the request extensions
    let Some(auth_manager) = request.extensions().get::<Arc<AuthManager>>() else {
        error!(
            "❌ Auth manager not found in request extensions for {} {} from {}",
            method, path, client_ip
        );
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "Auth manager not found in request extensions".to_string(),
        ));
    };

    // Skip authentication if not required
    if !auth_manager.is_auth_required() {
        debug!(
            "✅ Authentication skipped (not required) for {} {} from {}",
            method, path, client_ip
        );
        request.extensions_mut().insert(UserContext::new());
        return Ok(next.run(request).await);
    }

    // Extract and validate authorization header
    let token = extract_auth_header(&request, &client_ip, &user_agent, method, path)?;

    // Log token attempt (without exposing the full token)
    let token_preview = if token.len() > 10 {
        format!("{}...", &token[..10])
    } else {
        "short_token".to_string()
    };

    debug!(
        "🔑 Validating JWT token {} for {} {} from {}",
        token_preview, method, path, client_ip
    );

    // Validate token
    match auth_manager.validate_token(&token).await {
        Ok(claims) => {
            info!(
                "✅ Authentication successful for {} {} from {} (Subject: {}, Expires: {})",
                method, path, client_ip, claims.sub, claims.exp
            );

            // Add user ID to request headers for audit logging
            debug!("🔑 Setting X-User-ID header to: {}", claims.sub);
            if let Ok(header_value) = claims.sub.parse() {
                request.headers_mut().insert("X-User-ID", header_value);
                debug!("✅ Successfully set X-User-ID header");
            } else {
                warn!(
                    "❌ Failed to parse user ID '{}' as header value",
                    claims.sub
                );
            }

            // Store the claims in request extensions for handlers to access
            request
                .extensions_mut()
                .insert(UserContext::new().with_user(claims.sub.clone()));

            Ok(next.run(request).await)
        }
        Err(e) => {
            warn!(
                "❌ Authentication failed for {} {} from {} (User-Agent: {}) - Error: {}",
                method, path, client_ip, user_agent, e
            );
            Err((
                StatusCode::UNAUTHORIZED,
                format!("Authentication failed: {e}"),
            ))
        }
    }
}
