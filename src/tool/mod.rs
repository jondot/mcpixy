pub mod cli;
pub mod http;
pub mod web;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum HttpAuth {
    #[serde(rename = "bearer")]
    Bearer { token: String },
    #[serde(rename = "basic")]
    Basic { username: String, password: String },
    #[serde(rename = "api_key")]
    ApiKey {
        key: String,
        location: ApiKeyLocation,
    },
    #[serde(rename = "oauth2")]
    OAuth2 {
        client_id: String,
        client_secret: String,
        token_url: String,
        scope: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ApiKeyLocation {
    #[serde(rename = "header")]
    Header { name: String },
    #[serde(rename = "query")]
    Query { name: String },
    #[serde(rename = "body")]
    Body { name: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpProxy {
    pub url: String,
    pub username: Option<String>,
    pub password: Option<String>,
}

#[derive(Error, Debug)]
pub enum ToolError {
    #[error("Tool not found: {0}")]
    NotFound(String),
    #[error("Invalid parameters: {0}")]
    InvalidParameters(String),
    #[error("Execution failed: {0}")]
    ExecutionFailed(String),
    #[error("Tool type not supported: {0}")]
    UnsupportedType(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tool {
    pub id: String,
    pub r#type: String,
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpTool {
    #[serde(flatten)]
    pub base: Tool,
    pub method: String,
    pub url: String,
    pub headers: Option<HashMap<String, String>>,
    pub body_template: Option<Value>,
    pub auth: Option<HttpAuth>,
    pub timeout: Option<u64>,
    pub retries: Option<u32>,
    pub proxy: Option<HttpProxy>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebTool {
    #[serde(flatten)]
    pub base: Tool,
    pub method: String,
    pub url: String,
    pub scrape_strategy: String,
    pub user_agent: Option<String>,
    pub headers: Option<HashMap<String, String>>,
    pub timeout: Option<u64>,
    pub retries: Option<u32>,
    pub proxy: Option<HttpProxy>,
    pub wait_time: Option<u64>,
    pub javascript: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliTool {
    #[serde(flatten)]
    pub base: Tool,
    pub command: String,
}

#[async_trait::async_trait]
pub trait ToolExecutor {
    async fn execute(&self, parameters: Value) -> Result<Value, ToolError>;
}

impl Tool {
    #[allow(clippy::missing_errors_doc)]
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    #[allow(clippy::missing_errors_doc)]
    pub fn validate_parameters(&self, parameters: &Value) -> Result<(), ToolError> {
        // Basic validation - in a real implementation, you'd use a proper JSON Schema validator
        if !parameters.is_object() {
            return Err(ToolError::InvalidParameters(
                "Parameters must be an object".to_string(),
            ));
        }
        Ok(())
    }
}
