use super::{CliTool, ToolError, ToolExecutor};
use serde_json::Value;
use std::process::Stdio;
use tokio::process::Command;

pub struct CliToolExecutor {
    tool: CliTool,
}

impl CliToolExecutor {
    #[must_use]
    pub const fn new(tool: CliTool) -> Self {
        Self { tool }
    }

    #[allow(clippy::unused_self)]
    fn substitute_template(&self, template: &str, parameters: &Value) -> String {
        let mut result = template.to_string();

        // Look for input parameters in the "input" field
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

        result
    }
}

#[async_trait::async_trait]
impl ToolExecutor for CliToolExecutor {
    async fn execute(&self, parameters: Value) -> Result<Value, ToolError> {
        // Validate parameters
        self.tool.base.validate_parameters(&parameters)?;

        // Substitute command template
        let command = self.substitute_template(&self.tool.command, &parameters);

        // Split command into parts
        let parts: Vec<&str> = command.split_whitespace().collect();
        if parts.is_empty() {
            return Err(ToolError::ExecutionFailed("Empty command".to_string()));
        }

        let (program, args) = parts.split_first().unwrap();

        // Execute command
        let output = Command::new(program)
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .map_err(|e| ToolError::ExecutionFailed(format!("Failed to execute command: {e}")))?;

        // Return structured response
        let result = serde_json::json!({
            "command": command,
            "exit_code": output.status.code().unwrap_or(-1),
            "stdout": String::from_utf8_lossy(&output.stdout),
            "stderr": String::from_utf8_lossy(&output.stderr)
        });

        Ok(result)
    }
}
