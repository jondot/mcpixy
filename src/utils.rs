use serde_json::Value;
use std::collections::HashMap;
use std::env;
use std::hash::BuildHasher;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum InterpolationError {
    #[error("Environment variable not found: {0}")]
    EnvVarNotFound(String),
    #[error("Invalid interpolation syntax: {0}")]
    InvalidSyntax(String),
}

/// Interpolate environment variables in a string
/// Supports {{`env.VAR_NAME`}} syntax
#[allow(clippy::missing_errors_doc)]
pub fn interpolate_env_vars(text: &str) -> Result<String, InterpolationError> {
    let mut result = text.to_string();

    // Find all {{env.VAR_NAME}} patterns
    let mut start = 0;
    while let Some(env_start) = result[start..].find("{{env.") {
        let env_start = start + env_start;
        if let Some(env_end) = result[env_start..].find("}}") {
            let env_end = env_start + env_end;
            let env_var = &result[env_start + 6..env_end]; // Skip "{{env."

            // Get environment variable value
            let env_value = env::var(env_var)
                .map_err(|_| InterpolationError::EnvVarNotFound(env_var.to_string()))?;

            // Replace the pattern with the environment variable value
            result.replace_range(env_start..env_end + 2, &env_value);

            // Continue searching from the end of the replacement
            start = env_start + env_value.len();
        } else {
            return Err(InterpolationError::InvalidSyntax(format!(
                "Unclosed {{env.}} pattern in: {text}",
            )));
        }
    }

    Ok(result)
}

/// Interpolate environment variables in a `HashMap` of strings
#[allow(clippy::missing_errors_doc)]
pub fn interpolate_headers(
    headers: &HashMap<String, String, impl BuildHasher>,
) -> Result<HashMap<String, String>, InterpolationError> {
    let mut result = HashMap::new();

    for (key, value) in headers {
        let interpolated_key = interpolate_env_vars(key)?;
        let interpolated_value = interpolate_env_vars(value)?;
        result.insert(interpolated_key, interpolated_value);
    }

    Ok(result)
}

/// Interpolate environment variables in a JSON Value
#[allow(clippy::missing_errors_doc)]
pub fn interpolate_json_value(value: &Value) -> Result<Value, InterpolationError> {
    match value {
        Value::String(s) => {
            let interpolated = interpolate_env_vars(s)?;
            Ok(Value::String(interpolated))
        }
        Value::Object(obj) => {
            let mut result = serde_json::Map::new();
            for (key, val) in obj {
                let interpolated_key = interpolate_env_vars(key)?;
                let interpolated_value = interpolate_json_value(val)?;
                result.insert(interpolated_key, interpolated_value);
            }
            Ok(Value::Object(result))
        }
        Value::Array(arr) => {
            let mut result = Vec::new();
            for item in arr {
                let interpolated_item = interpolate_json_value(item)?;
                result.push(interpolated_item);
            }
            Ok(Value::Array(result))
        }
        _ => Ok(value.clone()),
    }
}

/// Interpolate environment variables in authentication configuration
#[allow(clippy::missing_errors_doc)]
pub fn interpolate_auth(
    auth: &crate::tool::HttpAuth,
) -> Result<crate::tool::HttpAuth, InterpolationError> {
    match auth {
        crate::tool::HttpAuth::Bearer { token } => {
            let interpolated_token = interpolate_env_vars(token)?;
            Ok(crate::tool::HttpAuth::Bearer {
                token: interpolated_token,
            })
        }
        crate::tool::HttpAuth::Basic { username, password } => {
            let interpolated_username = interpolate_env_vars(username)?;
            let interpolated_password = interpolate_env_vars(password)?;
            Ok(crate::tool::HttpAuth::Basic {
                username: interpolated_username,
                password: interpolated_password,
            })
        }
        crate::tool::HttpAuth::ApiKey { key, location } => {
            let interpolated_key = interpolate_env_vars(key)?;
            Ok(crate::tool::HttpAuth::ApiKey {
                key: interpolated_key,
                location: location.clone(),
            })
        }
        crate::tool::HttpAuth::OAuth2 {
            client_id,
            client_secret,
            token_url,
            scope,
        } => {
            let interpolated_client_id = interpolate_env_vars(client_id)?;
            let interpolated_client_secret = interpolate_env_vars(client_secret)?;
            let interpolated_token_url = interpolate_env_vars(token_url)?;
            let interpolated_scope = if let Some(s) = scope {
                Some(interpolate_env_vars(s)?)
            } else {
                None
            };
            Ok(crate::tool::HttpAuth::OAuth2 {
                client_id: interpolated_client_id,
                client_secret: interpolated_client_secret,
                token_url: interpolated_token_url,
                scope: interpolated_scope,
            })
        }
    }
}

/// Interpolate environment variables in proxy configuration
#[allow(clippy::missing_errors_doc)]
pub fn interpolate_proxy(
    proxy: &crate::tool::HttpProxy,
) -> Result<crate::tool::HttpProxy, InterpolationError> {
    let interpolated_url = interpolate_env_vars(&proxy.url)?;
    let interpolated_username = if let Some(username) = &proxy.username {
        Some(interpolate_env_vars(username)?)
    } else {
        None
    };
    let interpolated_password = if let Some(password) = &proxy.password {
        Some(interpolate_env_vars(password)?)
    } else {
        None
    };

    Ok(crate::tool::HttpProxy {
        url: interpolated_url,
        username: interpolated_username,
        password: interpolated_password,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn test_interpolate_env_vars() {
        // Set test environment variables
        env::set_var("TEST_VAR", "test_value");
        env::set_var("API_KEY", "secret_key_123");

        // Test basic interpolation
        let result = interpolate_env_vars("Hello {{env.TEST_VAR}}!").unwrap();
        assert_eq!(result, "Hello test_value!");

        // Test multiple interpolations
        let result = interpolate_env_vars("API: {{env.API_KEY}}, Test: {{env.TEST_VAR}}").unwrap();
        assert_eq!(result, "API: secret_key_123, Test: test_value");

        // Test no interpolation
        let result = interpolate_env_vars("No env vars here").unwrap();
        assert_eq!(result, "No env vars here");

        // Test missing environment variable
        let result = interpolate_env_vars("{{env.MISSING_VAR}}");
        assert!(result.is_err());

        // Clean up
        env::remove_var("TEST_VAR");
        env::remove_var("API_KEY");
    }

    #[test]
    fn test_interpolate_headers() {
        env::set_var("HEADERS_API_KEY", "secret_key");

        let mut headers = HashMap::new();
        headers.insert(
            "Authorization".to_string(),
            "Bearer {{env.HEADERS_API_KEY}}".to_string(),
        );
        headers.insert("Content-Type".to_string(), "application/json".to_string());

        let result = interpolate_headers(&headers).unwrap();

        assert_eq!(result.get("Authorization").unwrap(), "Bearer secret_key");
        assert_eq!(result.get("Content-Type").unwrap(), "application/json");

        env::remove_var("HEADERS_API_KEY");
    }

    #[test]
    fn test_interpolate_json_value() {
        // Set test environment variable
        env::set_var("JSON_API_KEY", "secret_key");

        let json = serde_json::json!({
            "url": "https://api.example.com/{{env.JSON_API_KEY}}",
            "headers": {
                "Authorization": "Bearer {{env.JSON_API_KEY}}"
            },
            "data": ["item1", "{{env.JSON_API_KEY}}"]
        });

        let result = interpolate_json_value(&json).unwrap();

        assert_eq!(result["url"], "https://api.example.com/secret_key");
        assert_eq!(result["headers"]["Authorization"], "Bearer secret_key");
        assert_eq!(result["data"][1], "secret_key");

        // Clean up
        env::remove_var("JSON_API_KEY");
    }
}
