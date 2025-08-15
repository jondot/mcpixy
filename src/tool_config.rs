use crate::signature::ToolSignature;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use thiserror::Error;
use tracing::{error, info, warn};

#[derive(Error, Debug)]
pub enum ToolConfigError {
    #[error("Failed to read tool config file: {0}")]
    FileReadError(String),
    #[error("Failed to parse YAML: {0}")]
    YamlParseError(String),
    #[error("Tool not found: {0}")]
    ToolNotFound(String),
    #[error("Invalid tool type: {0}")]
    InvalidToolType(String),
    #[error("Failed to read directory: {0}")]
    DirectoryReadError(String),
    #[error("Signature verification failed: {0}")]
    SignatureError(#[from] crate::signature::SignatureError),
    #[error("JSON serialization error: {0}")]
    JsonError(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolConfig {
    pub tools: Vec<ToolDefinition>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDefinition {
    pub id: String,
    pub r#type: String,
    pub name: String,
    pub description: String,
    pub input_schema: Value,

    // HTTP-specific fields
    pub method: Option<String>,
    pub url: Option<String>,
    pub headers: Option<HashMap<String, String>>,
    pub body_template: Option<Value>,
    pub auth: Option<HttpAuth>,
    pub timeout: Option<u64>,
    pub retries: Option<u32>,
    pub proxy: Option<HttpProxy>,

    // Web-specific fields
    pub scrape_strategy: Option<String>,
    pub user_agent: Option<String>,
    pub wait_time: Option<u64>,
    pub javascript: Option<bool>,

    // CLI-specific fields
    pub command: Option<String>,

    // Signature field
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<ToolSignature>,
}

// Re-export types from the tool module
pub use crate::tool::{ApiKeyLocation, HttpAuth, HttpProxy};

impl ToolConfig {
    #[allow(clippy::missing_errors_doc)]
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self, ToolConfigError> {
        let content = fs::read_to_string(path.as_ref())
            .map_err(|e| ToolConfigError::FileReadError(e.to_string()))?;

        serde_yaml::from_str(&content).map_err(|e| ToolConfigError::YamlParseError(e.to_string()))
    }

    #[allow(clippy::missing_errors_doc)]
    pub fn from_directory<P: AsRef<Path>>(dir_path: P) -> Result<Self, ToolConfigError> {
        let dir_path = dir_path.as_ref();

        if !dir_path.exists() {
            return Err(ToolConfigError::DirectoryReadError(format!(
                "Directory does not exist: {}",
                dir_path.display()
            )));
        }

        if !dir_path.is_dir() {
            return Err(ToolConfigError::DirectoryReadError(format!(
                "Path is not a directory: {}",
                dir_path.display()
            )));
        }

        let mut all_tools = Vec::new();
        let mut loaded_files = 0;

        // Read all YAML files in the directory
        for entry in fs::read_dir(dir_path)
            .map_err(|e| ToolConfigError::DirectoryReadError(e.to_string()))?
        {
            let entry = entry.map_err(|e| ToolConfigError::DirectoryReadError(e.to_string()))?;
            let path = entry.path();

            // Only process YAML files
            if let Some(extension) = path.extension() {
                if extension == "yaml" || extension == "yml" {
                    match Self::from_file(&path) {
                        Ok(config) => {
                            all_tools.extend(config.tools);
                            loaded_files += 1;
                        }
                        Err(e) => {
                            // Log error but continue loading other files
                            eprintln!("Warning: Failed to load {}: {}", path.display(), e);
                        }
                    }
                }
            }
        }

        if loaded_files == 0 {
            return Err(ToolConfigError::DirectoryReadError(format!(
                "No YAML files found in directory: {}",
                dir_path.display()
            )));
        }

        Ok(Self { tools: all_tools })
    }

    #[allow(clippy::cognitive_complexity, clippy::missing_errors_doc)]
    pub fn from_directory_with_verification<P: AsRef<Path>>(
        dir_path: P,
        signature_manager: &crate::signature::SignatureManager,
        allow_unsigned: bool,
    ) -> Result<Self, ToolConfigError> {
        let mut config = Self::from_directory(dir_path)?;

        // Verify signatures for all tools
        let mut verified_tools = Vec::new();
        let mut unsigned_tools = Vec::new();
        let mut failed_tools = Vec::new();

        for tool in &config.tools {
            if tool.signature.is_some() {
                match signature_manager
                    .verify_tool_signature(&serde_json::to_value(tool)?, &tool.id)
                {
                    Ok(true) => {
                        verified_tools.push(tool.id.clone());
                        info!("✅ Tool verified: {}", tool.id);
                    }
                    Ok(false) => {
                        failed_tools
                            .push((tool.id.clone(), "Signature verification failed".to_string()));
                        error!("❌ Tool verification failed: {}", tool.id);
                    }
                    Err(e) => {
                        failed_tools.push((tool.id.clone(), e.to_string()));
                        error!("❌ Tool verification error: {} - {}", tool.id, e);
                    }
                }
            } else {
                unsigned_tools.push(tool.id.clone());
                if allow_unsigned {
                    warn!("⚠️  Unsigned tool loaded (--allow-unsigned): {}", tool.id);
                } else {
                    failed_tools.push((tool.id.clone(), "Tool is not signed".to_string()));
                    error!("❌ Unsigned tool rejected: {}", tool.id);
                }
            }
        }

        // Filter out failed tools
        config.tools.retain(|tool| {
            !failed_tools
                .iter()
                .any(|(failed_id, _)| failed_id == &tool.id)
        });

        // Print summary
        info!("=== Tool Verification Summary ===");
        info!("✅ Verified tools: {}", verified_tools.len());
        for tool_id in &verified_tools {
            info!("  ✓ {}", tool_id);
        }

        if !unsigned_tools.is_empty() {
            if allow_unsigned {
                info!("⚠️  Unsigned tools (allowed): {}", unsigned_tools.len());
                for tool_id in &unsigned_tools {
                    info!("  ⚠ {}", tool_id);
                }
            } else {
                info!("❌ Unsigned tools (rejected): {}", unsigned_tools.len());
                for tool_id in &unsigned_tools {
                    info!("  ✗ {}", tool_id);
                }
            }
        }

        if !failed_tools.is_empty() {
            error!("❌ Failed tools: {}", failed_tools.len());
            for (tool_id, reason) in &failed_tools {
                error!("  ✗ {}: {}", tool_id, reason);
            }
        }

        info!("================================");

        Ok(config)
    }

    #[must_use]
    pub fn get_tool(&self, id: &str) -> Option<&ToolDefinition> {
        self.tools.iter().find(|tool| tool.id == id)
    }

    #[must_use]
    pub fn get_tools_by_type(&self, tool_type: &str) -> Vec<&ToolDefinition> {
        self.tools
            .iter()
            .filter(|tool| tool.r#type == tool_type)
            .collect()
    }

    #[allow(clippy::missing_errors_doc)]
    pub fn validate(&self) -> Result<(), ToolConfigError> {
        for tool in &self.tools {
            // Validate required fields based on tool type
            match tool.r#type.as_str() {
                "http" => {
                    if tool.method.is_none() || tool.url.is_none() {
                        return Err(ToolConfigError::InvalidToolType(format!(
                            "HTTP tool {} missing required fields (method, url)",
                            tool.id
                        )));
                    }
                }
                "web" => {
                    if tool.method.is_none() || tool.url.is_none() || tool.scrape_strategy.is_none()
                    {
                        return Err(ToolConfigError::InvalidToolType(format!(
                            "Web tool {} missing required fields (method, url, scrape_strategy)",
                            tool.id
                        )));
                    }
                }
                "cli" => {
                    if tool.command.is_none() {
                        return Err(ToolConfigError::InvalidToolType(format!(
                            "CLI tool {} missing required field (command)",
                            tool.id
                        )));
                    }
                }
                _ => {
                    return Err(ToolConfigError::InvalidToolType(format!(
                        "Unknown tool type: {}",
                        tool.r#type
                    )));
                }
            }
        }
        Ok(())
    }
}

impl ToolDefinition {
    #[allow(clippy::missing_errors_doc)]
    pub fn to_http_tool(&self) -> Result<crate::tool::HttpTool, ToolConfigError> {
        if self.r#type != "http" {
            return Err(ToolConfigError::InvalidToolType(format!(
                "Tool {} is not an HTTP tool",
                self.id
            )));
        }

        Ok(crate::tool::HttpTool {
            base: crate::tool::Tool {
                id: self.id.clone(),
                r#type: self.r#type.clone(),
                name: self.name.clone(),
                description: self.description.clone(),
                input_schema: self.input_schema.clone(),
            },
            method: self.method.clone().unwrap_or_else(|| "GET".to_string()),
            url: self.url.clone().unwrap_or_default(),
            headers: self.headers.clone(),
            body_template: self.body_template.clone(),
            auth: self.auth.clone(),
            timeout: self.timeout,
            retries: self.retries,
            proxy: self.proxy.clone(),
        })
    }

    #[allow(clippy::missing_errors_doc)]
    pub fn to_web_tool(&self) -> Result<crate::tool::WebTool, ToolConfigError> {
        if self.r#type != "web" {
            return Err(ToolConfigError::InvalidToolType(format!(
                "Tool {} is not a web tool",
                self.id
            )));
        }

        Ok(crate::tool::WebTool {
            base: crate::tool::Tool {
                id: self.id.clone(),
                r#type: self.r#type.clone(),
                name: self.name.clone(),
                description: self.description.clone(),
                input_schema: self.input_schema.clone(),
            },
            method: self.method.clone().unwrap_or_else(|| "GET".to_string()),
            url: self.url.clone().unwrap_or_default(),
            scrape_strategy: self.scrape_strategy.clone().unwrap_or_default(),
            user_agent: self.user_agent.clone(),
            headers: self.headers.clone(),
            timeout: self.timeout,
            retries: self.retries,
            proxy: self.proxy.clone(),
            wait_time: self.wait_time,
            javascript: self.javascript,
        })
    }

    #[allow(clippy::missing_errors_doc)]
    pub fn to_cli_tool(&self) -> Result<crate::tool::CliTool, ToolConfigError> {
        if self.r#type != "cli" {
            return Err(ToolConfigError::InvalidToolType(format!(
                "Tool {} is not a CLI tool",
                self.id
            )));
        }

        Ok(crate::tool::CliTool {
            base: crate::tool::Tool {
                id: self.id.clone(),
                r#type: self.r#type.clone(),
                name: self.name.clone(),
                description: self.description.clone(),
                input_schema: self.input_schema.clone(),
            },
            command: self.command.clone().unwrap_or_default(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_tool_config() {
        // Create a simple test YAML configuration
        let yaml_content = r#"
tools:
  - id: test_http_tool
    type: http
    name: Test HTTP Tool
    description: A test HTTP tool
    method: GET
    url: https://api.example.com/test
    input_schema:
      type: object
      properties: {}
      required: []
  - id: test_web_tool
    type: web
    name: Test Web Tool
    description: A test web tool
    method: GET
    url: https://example.com
    scrape_strategy: text
    input_schema:
      type: object
      properties: {}
      required: []
  - id: test_cli_tool
    type: cli
    name: Test CLI Tool
    description: A test CLI tool
    command: echo "test"
    input_schema:
      type: object
      properties: {}
      required: []
"#;

        // Parse the YAML content
        let tool_config: ToolConfig = serde_yaml::from_str(yaml_content).unwrap();

        // Verify the configuration
        assert_eq!(tool_config.tools.len(), 3);

        // Check HTTP tool
        let http_tool = tool_config.get_tool("test_http_tool").unwrap();
        assert_eq!(http_tool.r#type, "http");
        assert_eq!(http_tool.name, "Test HTTP Tool");
        assert_eq!(http_tool.method, Some("GET".to_string()));
        assert_eq!(
            http_tool.url,
            Some("https://api.example.com/test".to_string())
        );

        // Check web tool
        let web_tool = tool_config.get_tool("test_web_tool").unwrap();
        assert_eq!(web_tool.r#type, "web");
        assert_eq!(web_tool.name, "Test Web Tool");
        assert_eq!(web_tool.scrape_strategy, Some("text".to_string()));

        // Check CLI tool
        let cli_tool = tool_config.get_tool("test_cli_tool").unwrap();
        assert_eq!(cli_tool.r#type, "cli");
        assert_eq!(cli_tool.name, "Test CLI Tool");
        assert_eq!(cli_tool.command, Some("echo \"test\"".to_string()));

        // Test validation
        assert!(tool_config.validate().is_ok());
    }

    #[test]
    fn test_tool_conversion() {
        let yaml_content = r#"
tools:
  - id: test_http_tool
    type: http
    name: Test HTTP Tool
    description: A test HTTP tool
    method: POST
    url: https://api.example.com/test
    headers:
      Content-Type: application/json
    body_template:
      data: "{{input.data}}"
    auth:
      type: bearer
      token: "{{env.TEST_TOKEN}}"
    timeout: 30
    retries: 3
    input_schema:
      type: object
      properties:
        data:
          type: string
      required: [data]
"#;

        let tool_config: ToolConfig = serde_yaml::from_str(yaml_content).unwrap();
        let tool_def = tool_config.get_tool("test_http_tool").unwrap();

        // Test conversion to HTTP tool
        let http_tool = tool_def.to_http_tool().unwrap();
        assert_eq!(http_tool.base.id, "test_http_tool");
        assert_eq!(http_tool.method, "POST");
        assert_eq!(http_tool.url, "https://api.example.com/test");
        assert_eq!(http_tool.timeout, Some(30));
        assert_eq!(http_tool.retries, Some(3));
        assert!(
            matches!(http_tool.auth, Some(HttpAuth::Bearer { token }) if token == "{{env.TEST_TOKEN}}")
        );
    }
}
