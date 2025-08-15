#![allow(clippy::uninlined_format_args)]
#![allow(clippy::or_fun_call)]
#![allow(clippy::option_if_let_else)]
#![allow(clippy::if_not_else)]

use crate::audit::AuditLogger;
use crate::auth::AuthManager;
use crate::config::Config;
use crate::signature::SignatureManager;
use crate::tool::cli::CliToolExecutor;
use crate::tool::http::HttpToolExecutor;
use crate::tool::web::WebToolExecutor;
use crate::tool::ToolExecutor;
use crate::tool_config::ToolConfig;
use crate::tool_config::ToolDefinition;
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        Json,
    },
    routing::{get, post},
    Router,
};
use futures::stream::{self, Stream};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::convert::Infallible;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::sync::RwLock;
use tokio_stream::StreamExt;
use tracing::{debug, error, info, trace, warn};

#[derive(Error, Debug)]
pub enum GatewayError {
    #[error("Tool not found: {0}")]
    ToolNotFound(String),
    #[error("Tool execution failed: {0}")]
    ToolExecutionFailed(String),
    #[error("Authentication failed: {0}")]
    AuthFailed(String),
    #[error("Invalid request: {0}")]
    InvalidRequest(String),
    #[error("Configuration error: {0}")]
    ConfigError(String),
}

// JSON-RPC 2.0 message structures for MCP
#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JsonRpcMessage {
    Request(JsonRpcRequest),
    Response(JsonRpcResponse),
    Notification(JsonRpcNotification),
}

#[derive(Debug, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: serde_json::Value,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct JsonRpcNotification {
    pub jsonrpc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

// Legacy MCP message structures (keeping for backwards compatibility)
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum McpMessage {
    #[serde(rename = "message")]
    Handshake(McpHandshakeMessage),
    #[serde(rename = "tool_use")]
    ToolUse(McpToolUseMessage),
    #[serde(rename = "tool_result")]
    ToolResult(McpToolResultMessage),
    #[serde(rename = "error")]
    Error(McpErrorMessage),
}

#[derive(Debug, Serialize, Deserialize)]
pub struct McpHandshakeMessage {
    pub id: String,
    pub timestamp: u64,
    pub content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tools: Option<Vec<McpTool>>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct McpToolUseMessage {
    pub id: String,
    pub timestamp: u64,
    pub tool_name: String,
    pub parameters: Value,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct McpToolResultMessage {
    pub id: String,
    pub timestamp: u64,
    pub tool_name: String,
    pub output: Value,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct McpErrorMessage {
    pub id: String,
    pub timestamp: u64,
    pub error: McpError,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
}

// MCP-compliant tool structure (removes non-standard fields)
#[derive(Debug, Serialize, Deserialize)]
pub struct McpTool {
    pub name: String,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

// MCP-compliant error structure with standard error codes
#[derive(Debug, Serialize, Deserialize)]
pub struct McpError {
    pub code: String,
    pub message: String,
}

// Helper function to generate message IDs
fn generate_message_id() -> String {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let mut hasher = DefaultHasher::new();
    SystemTime::now().hash(&mut hasher);
    format!("msg_{:x}", hasher.finish())
}

// Helper function to get current timestamp
fn get_current_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub struct Gateway {
    config: Config,
    tools: Arc<RwLock<HashMap<String, Box<dyn ToolExecutor + Send + Sync>>>>,
    tool_definitions: Arc<RwLock<HashMap<String, ToolDefinition>>>,
    auth_manager: AuthManager,
    signature_manager: SignatureManager,
    allow_unsigned: bool,
    audit_logger: Option<AuditLogger>,
}

impl Gateway {
    #[allow(clippy::missing_errors_doc)]
    pub fn new(
        config: Config,
        signature_manager: SignatureManager,
        allow_unsigned: bool,
    ) -> Result<Self, GatewayError> {
        debug!("Creating new MCPixy instance");
        let auth_manager = AuthManager::new(config.auth.clone());
        debug!("Auth manager initialized with mode: {}", config.auth.mode);

        // Create audit logger if enabled
        let audit_logger = if config.features.enable_audit {
            let audit_log_path = config.features.audit_log_path.clone();
            info!(
                "Audit logging enabled, logs will be written to: {}",
                audit_log_path.display()
            );
            Some(AuditLogger::new(audit_log_path))
        } else {
            None
        };

        Ok(Self {
            config,
            tools: Arc::new(RwLock::new(HashMap::new())),
            tool_definitions: Arc::new(RwLock::new(HashMap::new())),
            auth_manager,
            signature_manager,
            allow_unsigned,
            audit_logger,
        })
    }

    #[allow(clippy::missing_errors_doc)]
    pub async fn start(self) -> Result<(), GatewayError> {
        info!("Starting MCPixy...");

        // Load tools
        info!("Loading tools...");
        self.load_tools().await?;

        // Get port before moving self
        let port = self.config.get_port();
        info!("Gateway will listen on port: {}", port);

        // Create router
        debug!("Setting up HTTP router...");
        let app = Router::new()
            .route("/v1/messages", post(Self::handle_mcp_message))
            .route(
                "/mcp",
                get(Self::handle_mcp_get).post(Self::handle_mcp_post),
            )
            .route("/ui", get(Self::serve_ui))
            .route("/tools", get(Self::handle_list_tools))
            .route("/tools/:id", post(Self::handle_execute_tool))
            .layer(axum::middleware::from_fn(crate::auth::auth_middleware))
            .layer(axum::extract::Extension(Arc::new(
                self.auth_manager.clone(),
            )))
            .with_state(Arc::new(self));

        let addr = format!("[::]:{port}");
        info!("Starting MCPixy on {}", addr);

        let listener = tokio::net::TcpListener::bind(&addr)
            .await
            .map_err(|e| GatewayError::ConfigError(e.to_string()))?;
        axum::serve(listener, app)
            .await
            .map_err(|e| GatewayError::ConfigError(e.to_string()))?;

        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    async fn load_tools(&self) -> Result<(), GatewayError> {
        let tools_dir = Path::new(&self.config.tools.dir);

        if !tools_dir.exists() {
            return Err(GatewayError::ConfigError(format!(
                "Tools directory not found: {}",
                tools_dir.display()
            )));
        }

        let tool_config = ToolConfig::from_directory_with_verification(
            tools_dir,
            &self.signature_manager,
            self.allow_unsigned,
        )
        .map_err(|e| GatewayError::ConfigError(format!("Failed to load tool config: {e}")))?;

        tool_config.validate().map_err(|e| {
            GatewayError::ConfigError(format!("Tool config validation failed: {e}"))
        })?;

        info!("Tool configuration validation passed");

        let mut tools = self.tools.write().await;
        let mut definitions = self.tool_definitions.write().await;

        let mut successful_tools = Vec::new();
        let mut failed_tools = Vec::new();

        for tool_def in &tool_config.tools {
            debug!(
                "Processing tool: {} (type: {})",
                tool_def.id, tool_def.r#type
            );

            let executor_result: Result<Box<dyn ToolExecutor + Send + Sync>, String> =
                match tool_def.r#type.as_str() {
                    "http" => {
                        debug!("Creating HTTP tool executor for: {}", tool_def.id);
                        match tool_def.to_http_tool() {
                            Ok(http_tool) => HttpToolExecutor::new(http_tool)
                                .map(|executor| {
                                    Box::new(executor) as Box<dyn ToolExecutor + Send + Sync>
                                })
                                .map_err(|e| format!("Failed to create HTTP tool executor: {e}")),
                            Err(e) => Err(format!("Failed to convert HTTP tool: {e}")),
                        }
                    }
                    "web" => {
                        debug!("Creating web tool executor for: {}", tool_def.id);
                        match tool_def.to_web_tool() {
                            Ok(web_tool) => WebToolExecutor::new(web_tool)
                                .map(|executor| {
                                    Box::new(executor) as Box<dyn ToolExecutor + Send + Sync>
                                })
                                .map_err(|e| format!("Failed to convert web tool executor: {e}")),
                            Err(e) => Err(format!("Failed to convert web tool: {e}")),
                        }
                    }
                    "cli" => {
                        debug!("Creating CLI tool executor for: {}", tool_def.id);
                        match tool_def.to_cli_tool() {
                            Ok(cli_tool) => Ok(Box::new(CliToolExecutor::new(cli_tool))
                                as Box<dyn ToolExecutor + Send + Sync>),
                            Err(e) => Err(format!("Failed to convert CLI tool: {e}")),
                        }
                    }
                    _ => {
                        let error_msg = format!("Unknown tool type: {}", tool_def.r#type);
                        warn!("{} for tool: {}", error_msg, tool_def.id);
                        Err(error_msg)
                    }
                };

            match executor_result {
                Ok(executor) => {
                    tools.insert(tool_def.id.clone(), executor);
                    definitions.insert(tool_def.id.clone(), tool_def.clone());
                    successful_tools.push(tool_def.id.clone());
                    info!("Loaded tool: {}", tool_def.id);
                }
                Err(error_msg) => {
                    failed_tools.push((tool_def.id.clone(), error_msg.clone()));
                    error!("Failed to load tool {}: {}", tool_def.id, error_msg);
                }
            }
        }

        // Print summary report
        info!("=== Tool Loading Summary ===");
        info!("Successfully loaded {} tools:", successful_tools.len());
        for tool_id in &successful_tools {
            info!("  ✓ {}", tool_id);
        }

        if !failed_tools.is_empty() {
            error!("Failed to load {} tools:", failed_tools.len());
            for (tool_id, error_msg) in &failed_tools {
                error!("  ✗ {}: {}", tool_id, error_msg);
            }
        }

        info!("Total tools available: {}", tools.len());
        info!("=============================");

        // Explicitly drop the locks to avoid temporary dropping warnings
        drop(tools);
        drop(definitions);

        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_mcp_message(
        State(gateway): State<Arc<Self>>,
        headers: HeaderMap,
        Json(message): Json<McpMessage>,
    ) -> Result<Json<McpMessage>, (StatusCode, Json<McpMessage>)> {
        let session_id = headers
            .get("X-Session-ID")
            .and_then(|h| h.to_str().ok())
            .unwrap_or("unknown");

        trace!(
            "🔄 Received MCP message from session {}: {:?}",
            session_id,
            message
        );
        debug!("🔄 Processing MCP message for session: {}", session_id);

        // Extract user ID from headers (set by auth middleware)
        debug!(
            "🔍 Available headers: {:?}",
            headers.keys().collect::<Vec<_>>()
        );
        let user_id = headers
            .get("X-User-ID")
            .and_then(|h| h.to_str().ok())
            .map(std::string::ToString::to_string);

        debug!(
            "🔍 Extracted user ID from headers: {:?} for session: {}",
            user_id, session_id
        );

        // Authentication is now handled by middleware for all endpoints

        // Handle different message types using pattern matching
        match message {
            McpMessage::Handshake(_msg) => {
                debug!("Processing handshake message for session: {}", session_id);
                // Initial handshake - return available tools
                let tools = gateway.tools.read().await;
                let definitions = gateway.tool_definitions.read().await;
                let mcp_tools: Vec<McpTool> = tools
                    .iter()
                    .map(|(id, _executor)| {
                        if let Some(tool_def) = definitions.get(id) {
                            McpTool {
                                name: tool_def.name.clone(),
                                description: tool_def.description.clone(),
                                input_schema: tool_def.input_schema.clone(),
                                id: Some(tool_def.id.clone()),
                            }
                        } else {
                            // Fallback if metadata is missing
                            McpTool {
                                name: id.clone(),
                                description: "Tool description".to_string(),
                                input_schema: serde_json::json!({}),
                                id: Some(id.clone()),
                            }
                        }
                    })
                    .collect();

                info!(
                    "Handshake successful for session: {}, returning {} tools",
                    session_id,
                    mcp_tools.len()
                );

                // Explicitly drop the locks to avoid temporary dropping warnings
                drop(tools);
                drop(definitions);

                Ok(Json(McpMessage::Handshake(McpHandshakeMessage {
                    id: generate_message_id(),
                    timestamp: get_current_timestamp(),
                    content: Some(
                        "Hello! I am your MCPixy. Here are the tools available:".to_string(),
                    ),
                    tools: Some(mcp_tools),
                })))
            }
            McpMessage::ToolUse(msg) => {
                debug!(
                    "🛠️  Processing tool execution request for session: {}",
                    session_id
                );

                let tool_name = msg.tool_name;
                let parameters = msg.parameters;

                info!(
                    "🔧 Tool execution requested: '{}' for session: {}",
                    tool_name, session_id
                );
                trace!(
                    "📝 Tool parameters for session {}: {:?}",
                    session_id,
                    parameters
                );

                // Find tool by name (reverse lookup from name to id)
                let tool_id = {
                    let definitions = gateway.tool_definitions.read().await;
                    definitions
                        .iter()
                        .find(|(_, def)| def.name == tool_name)
                        .map(|(id, _)| id.clone())
                };

                let tool_id = tool_id.ok_or_else(|| {
                    (
                        StatusCode::NOT_FOUND,
                        Json(McpMessage::Error(McpErrorMessage {
                            id: generate_message_id(),
                            timestamp: get_current_timestamp(),
                            error: McpError {
                                code: "tool_not_found".to_string(),
                                message: format!("Tool not found: {}", tool_name),
                            },
                            tool_name: Some(tool_name.clone()),
                        })),
                    )
                })?;

                // Get tool definition and verify signature before execution
                let tool_definition = {
                    let definitions = gateway.tool_definitions.read().await;
                    definitions.get(&tool_id).cloned()
                };

                if let Some(tool_def) = tool_definition {
                    // Verify signature before execution
                    if tool_def.signature.is_some() {
                        let tool_data = serde_json::to_value(&tool_def).map_err(|e| {
                            (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(McpMessage::Error(McpErrorMessage {
                                    id: generate_message_id(),
                                    timestamp: get_current_timestamp(),
                                    error: McpError {
                                        code: "signature_error".to_string(),
                                        message: format!("Failed to serialize tool: {e}"),
                                    },
                                    tool_name: Some(tool_name.clone()),
                                })),
                            )
                        })?;

                        if let Err(e) = gateway
                            .signature_manager
                            .verify_tool_signature(&tool_data, &tool_id)
                        {
                            error!("Tool signature verification failed during execution: {}", e);
                            return Err((
                                StatusCode::FORBIDDEN,
                                Json(McpMessage::Error(McpErrorMessage {
                                    id: generate_message_id(),
                                    timestamp: get_current_timestamp(),
                                    error: McpError {
                                        code: "signature_verification_failed".to_string(),
                                        message: format!(
                                            "Tool signature verification failed: {}",
                                            e
                                        ),
                                    },
                                    tool_name: Some(tool_name.clone()),
                                })),
                            ));
                        }
                    } else if !gateway.allow_unsigned {
                        error!("Attempted to execute unsigned tool: {}", tool_name);
                        return Err((
                            StatusCode::FORBIDDEN,
                            Json(McpMessage::Error(McpErrorMessage {
                                id: generate_message_id(),
                                timestamp: get_current_timestamp(),
                                error: McpError {
                                    code: "unsigned_tool_forbidden".to_string(),
                                    message: "Tool execution forbidden: tool is not signed"
                                        .to_string(),
                                },
                                tool_name: Some(tool_name.clone()),
                            })),
                        ));
                    }
                }

                // Execute tool
                let parameters_clone = parameters.clone();
                let start_time = std::time::Instant::now();
                let result = {
                    let tools = gateway.tools.read().await;
                    debug!(
                        "Looking for tool '{}' (id: {}) in {} available tools for session: {}",
                        tool_name,
                        tool_id,
                        tools.len(),
                        session_id
                    );
                    let executor = tools.get(&tool_id).ok_or_else(|| {
                        (
                            StatusCode::NOT_FOUND,
                            Json(McpMessage::Error(McpErrorMessage {
                                id: generate_message_id(),
                                timestamp: get_current_timestamp(),
                                error: McpError {
                                    code: "tool_not_found".to_string(),
                                    message: format!("Tool not found: {}", tool_name),
                                },
                                tool_name: None,
                            })),
                        )
                    })?;

                    info!("Executing tool '{}' for session: {}", tool_name, session_id);
                    let result = executor.execute(parameters).await;

                    // Explicitly drop the tools lock to avoid temporary dropping warnings
                    drop(tools);

                    result
                };

                let execution_time =
                    u64::try_from(start_time.elapsed().as_millis()).unwrap_or(u64::MAX);

                match result {
                    Ok(output) => {
                        info!(
                            "Tool '{}' executed successfully for session: {}",
                            tool_name, session_id
                        );
                        trace!("Tool output for session {}: {:?}", session_id, output);

                        // Log audit if enabled
                        if let Some(audit_logger) = &gateway.audit_logger {
                            let () = audit_logger
                                .log_tool_execution(crate::audit::ToolExecutionRequest {
                                    tool_name: tool_name.clone(),
                                    parameters: parameters_clone,
                                    user_id: user_id.clone(),
                                    ip_address: None, // TODO: Extract from request
                                    success: true,
                                    error_message: None,
                                    execution_time_ms: execution_time,
                                })
                                .await;
                        }

                        // Format output for MCP - extract text content from CLI tools
                        let formatted_output = if let Some(output_obj) = output.as_object() {
                            if output_obj.contains_key("stdout") {
                                // CLI tool output - extract the stdout
                                if let Some(stdout) =
                                    output_obj.get("stdout").and_then(|v| v.as_str())
                                {
                                    if !stdout.trim().is_empty() {
                                        stdout.to_string()
                                    } else if let Some(stderr) =
                                        output_obj.get("stderr").and_then(|v| v.as_str())
                                    {
                                        if !stderr.trim().is_empty() {
                                            format!("Error: {stderr}")
                                        } else {
                                            "Command executed successfully (no output)".to_string()
                                        }
                                    } else {
                                        "Command executed successfully (no output)".to_string()
                                    }
                                } else {
                                    "Command executed successfully (no output)".to_string()
                                }
                            } else {
                                // Non-CLI tool output - convert to string
                                serde_json::to_string_pretty(&output)
                                    .unwrap_or_else(|_| "Tool executed successfully".to_string())
                            }
                        } else {
                            // Simple output - convert to string
                            output.to_string()
                        };

                        Ok(Json(McpMessage::ToolResult(McpToolResultMessage {
                            id: generate_message_id(),
                            timestamp: get_current_timestamp(),
                            tool_name,
                            output: serde_json::Value::String(formatted_output),
                        })))
                    }
                    Err(e) => {
                        error!(
                            "Tool '{}' execution failed for session {}: {}",
                            tool_name, session_id, e
                        );

                        // Log audit if enabled
                        if let Some(audit_logger) = &gateway.audit_logger {
                            let () = audit_logger
                                .log_tool_execution(crate::audit::ToolExecutionRequest {
                                    tool_name: tool_name.clone(),
                                    parameters: parameters_clone,
                                    user_id: user_id.clone(),
                                    ip_address: None, // TODO: Extract from request
                                    success: false,
                                    error_message: Some(e.to_string()),
                                    execution_time_ms: execution_time,
                                })
                                .await;
                        }

                        Err((
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(McpMessage::Error(McpErrorMessage {
                                id: generate_message_id(),
                                timestamp: get_current_timestamp(),
                                error: McpError {
                                    code: "tool_execution_error".to_string(),
                                    message: format!("Tool execution failed: {e}"),
                                },
                                tool_name: Some(tool_name),
                            })),
                        ))
                    }
                }
            }
            McpMessage::ToolResult(_) => {
                // Tool result messages are typically sent from client to server
                // We don't expect to receive them, so return an error
                warn!(
                    "Received tool_result message from session: {} - not expected",
                    session_id
                );
                Err((
                    StatusCode::BAD_REQUEST,
                    Json(McpMessage::Error(McpErrorMessage {
                        id: generate_message_id(),
                        timestamp: get_current_timestamp(),
                        error: McpError {
                            code: "invalid_message_type".to_string(),
                            message: "tool_result messages should not be sent to server"
                                .to_string(),
                        },
                        tool_name: None,
                    })),
                ))
            }
            McpMessage::Error(_) => {
                // Error messages are typically sent from client to server
                // We don't expect to receive them, so return an error
                warn!(
                    "Received error message from session: {} - not expected",
                    session_id
                );
                Err((
                    StatusCode::BAD_REQUEST,
                    Json(McpMessage::Error(McpErrorMessage {
                        id: generate_message_id(),
                        timestamp: get_current_timestamp(),
                        error: McpError {
                            code: "invalid_message_type".to_string(),
                            message: "error messages should not be sent to server".to_string(),
                        },
                        tool_name: None,
                    })),
                ))
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_mcp_post(
        State(gateway): State<Arc<Self>>,
        headers: HeaderMap,
        Json(request): Json<serde_json::Value>,
    ) -> Result<axum::response::Response, StatusCode> {
        debug!("📥 Received MCP POST request: {:?}", request);

        // Extract user ID from headers (set by auth middleware)
        let user_id = headers
            .get("X-User-ID")
            .and_then(|h| h.to_str().ok())
            .map(std::string::ToString::to_string);

        debug!("🔍 Extracted user ID from headers: {:?}", user_id);

        // Validate JSON-RPC 2.0 message
        let jsonrpc = request.get("jsonrpc").and_then(|v| v.as_str());
        if jsonrpc != Some("2.0") {
            return Err(StatusCode::BAD_REQUEST);
        }

        // Extract method and params from the request
        let method = request
            .get("method")
            .and_then(|m| m.as_str())
            .unwrap_or("unknown");
        let id = request.get("id").cloned();
        let params = request.get("params").cloned();

        // Check if this is a request (has id) or notification (no id)
        if id.is_none() {
            // This is a notification - return 202 Accepted
            return Ok(axum::response::Response::builder()
                .status(StatusCode::ACCEPTED)
                .body(axum::body::Body::empty())
                .unwrap());
        }

        // This is a request - handle it and return response
        let response = match method {
            "initialize" => {
                info!("🔄 Handling MCP initialize method for user: {:?}", user_id);
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {
                            "tools": {
                                "listChanged": true,
                                "list": true
                            },
                            "resources": {
                                "listChanged": false,
                                "list": false
                            },
                            "prompts": {
                                "listChanged": false,
                                "list": false
                            }
                        },
                        "serverInfo": {
                            "name": "mcpixy",
                            "version": "0.1.0"
                        }
                    }
                })
            }
            "tools/list" => {
                info!("📋 Handling MCP tools/list method for user: {:?}", user_id);
                let tools = gateway.tools.read().await;
                let definitions = gateway.tool_definitions.read().await;

                debug!("🔧 Found {} tools in gateway", tools.len());
                debug!("🔧 Found {} tool definitions", definitions.len());

                let mcp_tools: Vec<McpTool> = tools
                    .iter()
                    .map(|(id, _executor)| {
                        if let Some(tool_def) = definitions.get(id) {
                            debug!("📦 Processing tool: {} -> {}", id, tool_def.name);
                            McpTool {
                                name: tool_def.name.clone(),
                                description: tool_def.description.clone(),
                                input_schema: tool_def.input_schema.clone(),
                                id: Some(tool_def.id.clone()),
                            }
                        } else {
                            debug!("⚠️  Tool missing metadata, using fallback: {}", id);
                            McpTool {
                                name: id.clone(),
                                description: "Tool description".to_string(),
                                input_schema: serde_json::json!({}),
                                id: Some(id.clone()),
                            }
                        }
                    })
                    .collect();

                debug!("📋 Generated {} MCP tools", mcp_tools.len());
                for tool in &mcp_tools {
                    debug!(
                        "  - {} ({})",
                        tool.name,
                        tool.id.as_ref().unwrap_or(&"no_id".to_string())
                    );
                }

                let response = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "tools": mcp_tools
                    }
                });

                debug!(
                    "📤 Sending tools/list response: {}",
                    serde_json::to_string_pretty(&response)
                        .unwrap_or_else(|_| "failed to serialize".to_string())
                );

                // Explicitly drop the locks to avoid temporary dropping warnings
                drop(tools);
                drop(definitions);

                response
            }
            "tools/call" => {
                info!("🔧 Handling MCP tools/call method for user: {:?}", user_id);
                // Extract tool call parameters
                let tool_name = params
                    .as_ref()
                    .and_then(|p| p.get("name"))
                    .and_then(|m| m.as_str())
                    .unwrap_or("unknown");

                let arguments = params
                    .as_ref()
                    .and_then(|p| p.get("arguments"))
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!({}));

                // Find tool by name (reverse lookup from name to id)
                let tool_id = {
                    let definitions = gateway.tool_definitions.read().await;
                    let id = definitions
                        .iter()
                        .find(|(_, def)| def.name == tool_name)
                        .map(|(id, _)| id.clone());

                    // Explicitly drop the definitions lock
                    drop(definitions);

                    if let Some(id) = id {
                        id
                    } else {
                        return Ok(axum::response::Response::builder()
                            .header("Content-Type", "application/json")
                            .body(axum::body::Body::from(
                                serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "error": {
                                        "code": -32601,
                                        "message": format!("Tool not found: {tool_name}")
                                    }
                                })
                                .to_string(),
                            ))
                            .unwrap());
                    }
                };

                // Execute the tool using the found tool_id
                let tools = gateway.tools.read().await;
                if let Some(executor) = tools.get(&tool_id) {
                    // Execute the tool with audit logging
                    let start_time = std::time::Instant::now();
                    let result = executor.execute(arguments.clone()).await;
                    let execution_time =
                        u64::try_from(start_time.elapsed().as_millis()).unwrap_or(u64::MAX);

                    // Log audit if enabled
                    if let Some(audit_logger) = &gateway.audit_logger {
                        let () = audit_logger
                            .log_tool_execution(crate::audit::ToolExecutionRequest {
                                tool_name: tool_name.to_string(),
                                parameters: arguments,
                                user_id: user_id.clone(), // Use extracted user ID from JWT
                                ip_address: None,         // TODO: Extract from request context
                                success: result.is_ok(),
                                error_message: result
                                    .as_ref()
                                    .err()
                                    .map(std::string::ToString::to_string),
                                execution_time_ms: execution_time,
                            })
                            .await;
                    }

                    match result {
                        Ok(output) => {
                            // Format output for MCP - extract text content from CLI tools
                            let formatted_output = if let Some(output_obj) = output.as_object() {
                                if output_obj.contains_key("stdout") {
                                    // CLI tool output - extract the stdout
                                    if let Some(stdout) =
                                        output_obj.get("stdout").and_then(|v| v.as_str())
                                    {
                                        if !stdout.trim().is_empty() {
                                            stdout.to_string()
                                        } else if let Some(stderr) =
                                            output_obj.get("stderr").and_then(|v| v.as_str())
                                        {
                                            if !stderr.trim().is_empty() {
                                                format!("Error: {stderr}")
                                            } else {
                                                "Command executed successfully (no output)"
                                                    .to_string()
                                            }
                                        } else {
                                            "Command executed successfully (no output)".to_string()
                                        }
                                    } else {
                                        "Command executed successfully (no output)".to_string()
                                    }
                                } else {
                                    // Non-CLI tool output - convert to string
                                    serde_json::to_string_pretty(&output).unwrap_or_else(|_| {
                                        "Tool executed successfully".to_string()
                                    })
                                }
                            } else {
                                // Simple output - convert to string
                                output.to_string()
                            };

                            serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "content": [
                                        {
                                            "type": "text",
                                            "text": formatted_output
                                        }
                                    ]
                                }
                            })
                        }
                        Err(e) => {
                            serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": {
                                    "code": -32000,
                                    "message": format!("Tool execution failed: {e}")
                                }
                            })
                        }
                    }
                } else {
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32600,
                            "message": format!("Tool executor not found for id: {tool_id}")
                        }
                    })
                }
            }
            _ => {
                warn!("⚠️ Unknown MCP method: {}", method);
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32601,
                        "message": format!("Method not found: {method}")
                    }
                })
            }
        };

        // Return JSON response
        Ok(axum::response::Response::builder()
            .header("Content-Type", "application/json")
            .body(axum::body::Body::from(response.to_string()))
            .unwrap())
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_mcp_get(
        State(gateway): State<Arc<Self>>,
        headers: HeaderMap,
    ) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
        let client_ip = headers
            .get("x-forwarded-for")
            .or_else(|| headers.get("x-real-ip"))
            .and_then(|h| h.to_str().ok())
            .unwrap_or("unknown");

        let user_agent = headers
            .get("user-agent")
            .and_then(|h| h.to_str().ok())
            .unwrap_or("unknown");

        info!(
            "🔗 MCP SSE connection established for client: {}",
            client_ip
        );
        debug!(
            "MCP Client details - IP: {}, User-Agent: {}",
            client_ip, user_agent
        );

        // Generate a unique session ID
        let session_id = generate_message_id();
        info!("📋 Generated MCP session ID: {}", session_id);

        // Get available tools for potential notifications
        let tools = gateway.tools.read().await;
        let definitions = gateway.tool_definitions.read().await;
        debug!("🔧 Preparing {} tools for MCP client", tools.len());

        // Count tools instead of collecting them since we only need the count
        let tools_count = tools.len();

        // Create initial MCP notification events (optional)
        let initial_events = vec![
            // Server info notification
            Event::default().event("mcp_notification").data(
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/serverInfo",
                    "params": {
                        "name": "mcpixy",
                        "version": "0.1.0",
                        "status": "ready"
                    }
                })
                .to_string(),
            ),
            // Tools available notification
            Event::default().event("mcp_notification").data(
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/toolsAvailable",
                    "params": {
                        "tools_count": tools_count,
                        "status": "ready"
                    }
                })
                .to_string(),
            ),
        ];

        info!(
            "🚀 Sending {} MCP notification events to session: {}",
            initial_events.len(),
            session_id
        );

        // Explicitly drop the locks to avoid temporary dropping warnings
        drop(tools);
        drop(definitions);

        // Log initial events being sent
        for (i, event) in initial_events.iter().enumerate() {
            debug!("📨 MCP Notification Event #{}: type={:?}", i + 1, event);
        }

        // Create heartbeat stream with MCP keepalive
        let session_id_clone = session_id.clone();
        let heartbeat_stream = stream::unfold(0u64, move |counter| {
            let session_id = session_id_clone.clone();
            async move {
                tokio::time::sleep(Duration::from_secs(30)).await;

                debug!(
                    "💓 Sending MCP keepalive #{} to session: {}",
                    counter, session_id
                );

                // Send MCP keepalive notification
                let event = Event::default().event("mcp_notification").data(
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/keepalive",
                        "params": {
                            "timestamp": get_current_timestamp(),
                            "counter": counter
                        }
                    })
                    .to_string(),
                );

                Some((Ok(event), counter + 1))
            }
        });

        // Combine initial events with heartbeat stream
        let event_stream = stream::iter(initial_events.into_iter().map(Ok)).chain(heartbeat_stream);

        info!("✅ MCP SSE stream established for session: {}", session_id);

        Sse::new(event_stream).keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("keep-alive"),
        )
    }

    /// Handle GET /tools - List all available tools
    async fn handle_list_tools(
        State(gateway): State<Arc<Self>>,
    ) -> Result<Json<Vec<serde_json::Value>>, (StatusCode, String)> {
        let tools = gateway.tools.read().await;
        let definitions = gateway.tool_definitions.read().await;

        let tools_list: Vec<serde_json::Value> = tools
            .iter()
            .map(|(id, _executor)| {
                if let Some(tool_def) = definitions.get(id) {
                    serde_json::json!({
                        "id": tool_def.id,
                        "type": tool_def.r#type,
                        "name": tool_def.name,
                        "description": tool_def.description,
                        "input_schema": tool_def.input_schema.clone()
                    })
                } else {
                    serde_json::json!({
                        "id": id,
                        "type": "unknown",
                        "name": id,
                        "description": "Tool description",
                        "input_schema": serde_json::json!({})
                    })
                }
            })
            .collect();

        // Explicitly drop the locks to avoid temporary dropping warnings
        drop(tools);
        drop(definitions);

        Ok(Json(tools_list))
    }

    /// Handle POST /tools/{id} - Execute a specific tool
    async fn handle_execute_tool(
        State(gateway): State<Arc<Self>>,
        headers: HeaderMap,
        axum::extract::Path(tool_id): axum::extract::Path<String>,
        Json(input_data): Json<serde_json::Value>,
    ) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
        let tools = gateway.tools.read().await;
        let definitions = gateway.tool_definitions.read().await;

        let executor = tools.get(&tool_id).ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                format!("Tool not found: {}", tool_id),
            )
        })?;

        let tool_def = definitions.get(&tool_id).ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                format!("Tool definition not found: {}", tool_id),
            )
        })?;

        // Convert input data to the expected format
        let parameters = serde_json::json!({
            "input": input_data
        });

        // Extract user ID from headers (set by auth middleware)
        let user_id = headers
            .get("X-User-ID")
            .and_then(|h| h.to_str().ok())
            .map(std::string::ToString::to_string);

        // Execute the tool with audit logging
        let start_time = std::time::Instant::now();
        let result = executor.execute(parameters.clone()).await;
        let execution_time = u64::try_from(start_time.elapsed().as_millis()).unwrap_or(u64::MAX);

        // Log audit if enabled
        if let Some(audit_logger) = &gateway.audit_logger {
            let () = audit_logger
                .log_tool_execution(crate::audit::ToolExecutionRequest {
                    tool_name: tool_def.name.clone(),
                    parameters,
                    user_id,
                    ip_address: None, // IP address not needed
                    success: result.is_ok(),
                    error_message: result.as_ref().err().map(std::string::ToString::to_string),
                    execution_time_ms: execution_time,
                })
                .await;
        }

        // Explicitly drop the locks to avoid temporary dropping warnings
        drop(tools);
        drop(definitions);

        // Return result
        match result {
            Ok(output) => Ok(Json(output)),
            Err(e) => Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Tool execution failed: {}", e),
            )),
        }
    }

    #[allow(clippy::unused_async)]
    async fn serve_ui() -> axum::response::Html<&'static str> {
        axum::response::Html(include_str!("../static/index.html"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_mcp_handshake_message_serialization() {
        let message = McpMessage::Handshake(McpHandshakeMessage {
            id: "test_id".to_string(),
            timestamp: 1_234_567_890,
            content: Some("Test content".to_string()),
            tools: Some(vec![McpTool {
                name: "test_tool".to_string(),
                description: "Test tool description".to_string(),
                input_schema: json!({"type": "object"}),
                id: Some("test_tool".to_string()),
            }]),
        });

        let serialized = serde_json::to_string(&message).unwrap();
        let deserialized: McpMessage = serde_json::from_str(&serialized).unwrap();

        match deserialized {
            McpMessage::Handshake(msg) => {
                assert_eq!(msg.id, "test_id");
                assert_eq!(msg.timestamp, 1_234_567_890);
                assert_eq!(msg.content, Some("Test content".to_string()));
                assert_eq!(msg.tools.as_ref().unwrap().len(), 1);
                assert_eq!(msg.tools.as_ref().unwrap()[0].name, "test_tool");
            }
            _ => panic!("Expected Handshake message"),
        }
    }

    #[test]
    fn test_mcp_tool_use_message_serialization() {
        let message = McpMessage::ToolUse(McpToolUseMessage {
            id: "test_id".to_string(),
            timestamp: 1_234_567_890,
            tool_name: "test_tool".to_string(),
            parameters: json!({"param": "value"}),
        });

        let serialized = serde_json::to_string(&message).unwrap();
        let deserialized: McpMessage = serde_json::from_str(&serialized).unwrap();

        match deserialized {
            McpMessage::ToolUse(msg) => {
                assert_eq!(msg.id, "test_id");
                assert_eq!(msg.timestamp, 1_234_567_890);
                assert_eq!(msg.tool_name, "test_tool");
                assert_eq!(msg.parameters, json!({"param": "value"}));
            }
            _ => panic!("Expected ToolUse message"),
        }
    }

    #[test]
    fn test_mcp_tool_result_message_serialization() {
        let message = McpMessage::ToolResult(McpToolResultMessage {
            id: "test_id".to_string(),
            timestamp: 1_234_567_890,
            tool_name: "test_tool".to_string(),
            output: json!({"result": "success"}),
        });

        let serialized = serde_json::to_string(&message).unwrap();
        let deserialized: McpMessage = serde_json::from_str(&serialized).unwrap();

        match deserialized {
            McpMessage::ToolResult(msg) => {
                assert_eq!(msg.id, "test_id");
                assert_eq!(msg.timestamp, 1_234_567_890);
                assert_eq!(msg.tool_name, "test_tool");
                assert_eq!(msg.output, json!({"result": "success"}));
            }
            _ => panic!("Expected ToolResult message"),
        }
    }

    #[test]
    fn test_mcp_error_message_serialization() {
        let message = McpMessage::Error(McpErrorMessage {
            id: "test_id".to_string(),
            timestamp: 1_234_567_890,
            error: McpError {
                code: "test_error".to_string(),
                message: "Test error message".to_string(),
            },
            tool_name: Some("test_tool".to_string()),
        });

        let serialized = serde_json::to_string(&message).unwrap();
        let deserialized: McpMessage = serde_json::from_str(&serialized).unwrap();

        match deserialized {
            McpMessage::Error(msg) => {
                assert_eq!(msg.id, "test_id");
                assert_eq!(msg.timestamp, 1_234_567_890);
                assert_eq!(msg.error.code, "test_error");
                assert_eq!(msg.error.message, "Test error message");
                assert_eq!(msg.tool_name, Some("test_tool".to_string()));
            }
            _ => panic!("Expected Error message"),
        }
    }

    #[test]
    fn test_generate_message_id() {
        let id1 = generate_message_id();
        let id2 = generate_message_id();

        assert!(id1.starts_with("msg_"));
        assert!(id2.starts_with("msg_"));
        assert_ne!(id1, id2); // Should be unique
    }

    #[test]
    fn test_get_current_timestamp() {
        let timestamp1 = get_current_timestamp();
        let timestamp2 = get_current_timestamp();

        assert!(timestamp1 > 0);
        assert!(timestamp2 > 0);
        assert!(timestamp2 >= timestamp1); // Should be monotonically increasing
    }
}
