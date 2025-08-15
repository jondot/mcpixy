use crate::tool::{HttpAuth, HttpTool, ToolError, ToolExecutor};
use crate::tool_config::ApiKeyLocation;
use crate::utils::interpolate_env_vars;
use reqwest::{Client, ClientBuilder, Proxy};
use serde_json::Value;
use std::collections::HashMap;
use std::time::Duration;

pub struct HttpToolExecutor {
    tool: HttpTool,
    client: Client,
}

impl HttpToolExecutor {
    #[allow(clippy::missing_errors_doc)]
    pub fn new(tool: HttpTool) -> Result<Self, ToolError> {
        // Interpolate environment variables in configuration
        let url = crate::utils::interpolate_env_vars(&tool.url)
            .map_err(|e| ToolError::ExecutionFailed(format!("URL interpolation failed: {e}")))?;

        let headers = if let Some(headers) = &tool.headers {
            Some(crate::utils::interpolate_headers(headers).map_err(|e| {
                ToolError::ExecutionFailed(format!("Headers interpolation failed: {e}"))
            })?)
        } else {
            None
        };

        let body_template = if let Some(body_template) = &tool.body_template {
            Some(
                crate::utils::interpolate_json_value(body_template).map_err(|e| {
                    ToolError::ExecutionFailed(format!("Body template interpolation failed: {e}"))
                })?,
            )
        } else {
            None
        };

        let auth = if let Some(auth) = &tool.auth {
            Some(crate::utils::interpolate_auth(auth).map_err(|e| {
                ToolError::ExecutionFailed(format!("Auth interpolation failed: {e}"))
            })?)
        } else {
            None
        };

        let proxy = if let Some(proxy) = &tool.proxy {
            Some(crate::utils::interpolate_proxy(proxy).map_err(|e| {
                ToolError::ExecutionFailed(format!("Proxy interpolation failed: {e}"))
            })?)
        } else {
            None
        };

        // Build HTTP client with advanced configuration
        let client = Self::build_client(&tool)?;

        Ok(Self {
            tool: HttpTool {
                url,
                method: tool.method,
                headers,
                body_template,
                auth,
                proxy,
                timeout: tool.timeout,
                retries: tool.retries,
                base: tool.base,
            },
            client,
        })
    }

    fn build_client(tool: &HttpTool) -> Result<Client, ToolError> {
        let mut builder = ClientBuilder::new();

        // Set timeout
        if let Some(timeout) = tool.timeout {
            builder = builder.timeout(Duration::from_secs(timeout));
        }

        // Set proxy if configured
        if let Some(proxy_config) = &tool.proxy {
            let proxy = if let (Some(username), Some(password)) = (
                proxy_config.username.as_deref(),
                proxy_config.password.as_deref(),
            ) {
                Proxy::http(&proxy_config.url)
                    .map_err(|e| ToolError::ExecutionFailed(format!("Invalid proxy URL: {e}")))?
                    .basic_auth(username, password)
            } else {
                Proxy::http(&proxy_config.url)
                    .map_err(|e| ToolError::ExecutionFailed(format!("Invalid proxy URL: {e}")))?
            };
            builder = builder.proxy(proxy);
        }

        builder
            .build()
            .map_err(|e| ToolError::ExecutionFailed(format!("Failed to build HTTP client: {e}")))
    }

    #[allow(clippy::unused_self)]
    fn substitute_template(&self, template: &str, parameters: &Value) -> Result<String, ToolError> {
        let mut result = template.to_string();

        // Substitute input parameters
        if let Some(input_params) = parameters.get("input").and_then(|v| v.as_object()) {
            for (key, value) in input_params {
                let placeholder = format!("{{{{input.{key}}}}}");
                let value_str = match value {
                    Value::String(s) => s.clone(),
                    Value::Number(n) => n.to_string(),
                    Value::Bool(b) => b.to_string(),
                    _ => value.to_string(),
                };
                result = result.replace(&placeholder, &value_str);
            }
        }

        // Interpolate environment variables
        result = interpolate_env_vars(&result).map_err(|e| {
            ToolError::ExecutionFailed(format!("Template interpolation failed: {e}"))
        })?;

        Ok(result)
    }

    fn substitute_headers(
        &self,
        headers: &HashMap<String, String>,
        parameters: &Value,
    ) -> Result<HashMap<String, String>, ToolError> {
        let mut result = HashMap::new();

        for (key, value) in headers {
            let substituted_value = self.substitute_template(value, parameters)?;
            result.insert(key.clone(), substituted_value);
        }

        Ok(result)
    }

    fn substitute_body(
        &self,
        body_template: &Value,
        parameters: &Value,
    ) -> Result<Value, ToolError> {
        let body_str = serde_json::to_string(body_template).unwrap_or_default();
        let substituted_body = self.substitute_template(&body_str, parameters)?;
        serde_json::from_str(&substituted_body)
            .map_err(|e| ToolError::ExecutionFailed(format!("Invalid JSON in body template: {e}")))
    }

    fn apply_authentication(
        request_builder: reqwest::RequestBuilder,
        auth: &HttpAuth,
        _parameters: &Value,
    ) -> Result<reqwest::RequestBuilder, ToolError> {
        match auth {
            HttpAuth::Bearer { token } => {
                let interpolated_token = interpolate_env_vars(token).map_err(|e| {
                    ToolError::ExecutionFailed(format!("Token interpolation failed: {e}"))
                })?;
                Ok(request_builder.bearer_auth(interpolated_token))
            }
            HttpAuth::Basic { username, password } => {
                let interpolated_username = interpolate_env_vars(username).map_err(|e| {
                    ToolError::ExecutionFailed(format!("Username interpolation failed: {e}"))
                })?;
                let interpolated_password = interpolate_env_vars(password).map_err(|e| {
                    ToolError::ExecutionFailed(format!("Password interpolation failed: {e}"))
                })?;
                Ok(request_builder.basic_auth(interpolated_username, Some(interpolated_password)))
            }
            HttpAuth::ApiKey { key, location } => {
                let interpolated_key = interpolate_env_vars(key).map_err(|e| {
                    ToolError::ExecutionFailed(format!("API key interpolation failed: {e}"))
                })?;

                match location {
                    ApiKeyLocation::Header { name } => {
                        Ok(request_builder.header(name, interpolated_key))
                    }
                    ApiKeyLocation::Query { name: _ } => {
                        // Note: This would need to be handled differently as reqwest doesn't support
                        // adding query parameters to existing URLs easily. For now, we'll return the original builder
                        Ok(request_builder)
                    }
                    ApiKeyLocation::Body { name: _ } => {
                        // Body parameters are handled in the body template
                        // This is just a placeholder - actual implementation would need to modify the body
                        Ok(request_builder)
                    }
                }
            }
            HttpAuth::OAuth2 {
                client_id,
                client_secret,
                token_url: _,
                scope: _,
            } => {
                // OAuth2 is complex and would require a full implementation
                // For now, we'll use basic auth with client credentials
                let interpolated_client_id = interpolate_env_vars(client_id).map_err(|e| {
                    ToolError::ExecutionFailed(format!("Client ID interpolation failed: {e}"))
                })?;
                let interpolated_client_secret =
                    interpolate_env_vars(client_secret).map_err(|e| {
                        ToolError::ExecutionFailed(format!(
                            "Client secret interpolation failed: {e}"
                        ))
                    })?;
                Ok(request_builder
                    .basic_auth(interpolated_client_id, Some(interpolated_client_secret)))
            }
        }
    }

    async fn execute_with_retries(
        request_builder: reqwest::RequestBuilder,
        max_retries: u32,
    ) -> Result<reqwest::Response, ToolError> {
        let mut last_error = None;

        for attempt in 0..=max_retries {
            let cloned_builder = request_builder.try_clone();
            if let Some(builder) = cloned_builder {
                match builder.send().await {
                    Ok(response) => return Ok(response),
                    Err(e) => {
                        last_error = Some(e);
                        if attempt < max_retries {
                            // Wait before retrying (exponential backoff)
                            let delay =
                                std::time::Duration::from_millis(100 * (2_u64.pow(attempt)));
                            tokio::time::sleep(delay).await;
                        }
                    }
                }
            } else {
                // If we can't clone, try with the original builder (but this will consume it)
                match request_builder.send().await {
                    Ok(response) => return Ok(response),
                    Err(e) => {
                        last_error = Some(e);
                        if attempt < max_retries {
                            // Wait before retrying (exponential backoff)
                            let delay =
                                std::time::Duration::from_millis(100 * (2_u64.pow(attempt)));
                            tokio::time::sleep(delay).await;
                        }
                    }
                }
                // If we get here, the builder was consumed, so we can't retry
                break;
            }
        }

        Err(ToolError::ExecutionFailed(format!(
            "Request failed after {} retries: {}",
            max_retries,
            last_error.unwrap()
        )))
    }
}

#[async_trait::async_trait]
impl ToolExecutor for HttpToolExecutor {
    async fn execute(&self, parameters: Value) -> Result<Value, ToolError> {
        // Validate parameters
        self.tool.base.validate_parameters(&parameters)?;

        // Substitute URL template
        let url = self.substitute_template(&self.tool.url, &parameters)?;

        // Build request
        let mut request_builder = match self.tool.method.to_uppercase().as_str() {
            "GET" => self.client.get(&url),
            "POST" => self.client.post(&url),
            "PUT" => self.client.put(&url),
            "DELETE" => self.client.delete(&url),
            "PATCH" => self.client.patch(&url),
            _ => {
                return Err(ToolError::ExecutionFailed(format!(
                    "Unsupported HTTP method: {}",
                    self.tool.method
                )))
            }
        };

        // Add authentication
        if let Some(auth) = &self.tool.auth {
            request_builder = Self::apply_authentication(request_builder, auth, &parameters)?;
        }

        // Add headers
        if let Some(headers) = &self.tool.headers {
            let substituted_headers = self.substitute_headers(headers, &parameters)?;
            for (key, value) in substituted_headers {
                request_builder = request_builder.header(key, value);
            }
        }

        // Add body for POST/PUT/PATCH
        if matches!(
            self.tool.method.to_uppercase().as_str(),
            "POST" | "PUT" | "PATCH"
        ) {
            if let Some(body_template) = &self.tool.body_template {
                let body = self.substitute_body(body_template, &parameters)?;
                request_builder = request_builder.json(&body);
            }
        }

        // Execute request with retries
        let response =
            Self::execute_with_retries(request_builder, self.tool.retries.unwrap_or(0)).await?;

        // Parse response
        let status = response.status();
        let headers: HashMap<String, String> = response
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
            .collect();

        let text = response.text().await.unwrap_or_default();
        let body = serde_json::from_str::<Value>(&text).unwrap_or(Value::String(text));

        // Return structured response
        let result = serde_json::json!({
            "status": status.as_u16(),
            "headers": headers,
            "body": body
        });

        Ok(result)
    }
}
