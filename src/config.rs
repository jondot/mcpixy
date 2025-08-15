use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use thiserror::Error;

pub const DEFAULT_PORT: u16 = 3033;

#[derive(Error, Debug)]
pub enum ConfigError {
    #[error("Failed to read config file: {0}")]
    IoError(#[from] std::io::Error),
    #[error("Failed to parse TOML: {0}")]
    TomlError(#[from] toml::de::Error),
    #[error("Failed to parse JSON: {0}")]
    JsonError(#[from] serde_json::Error),
    #[error("Failed to fetch config from URL: {0}")]
    UrlFetchError(String),
    #[error("Could not find home directory")]
    HomeDirectoryNotFound,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub general: GeneralConfig,
    pub tools: ToolsConfig,
    pub auth: AuthConfig,
    pub features: FeaturesConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneralConfig {
    pub port: Option<u16>,
    pub log_level: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolsConfig {
    pub dir: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthConfig {
    pub mode: String,
    pub algorithm: Option<String>,
    pub secret: Option<String>,
    pub jwks_uri: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeaturesConfig {
    pub enable_cli: bool,
    pub enable_audit: bool,
    pub enable_ui: bool,
    #[serde(default = "default_audit_log_path")]
    pub audit_log_path: PathBuf,
}

fn default_audit_log_path() -> PathBuf {
    Config::get_mcpixy_home().map_or_else(|_| PathBuf::from("./auditlog.log"), |home| home.join("auditlog.log"))
}

impl Config {
    /// Get the default `MCPixy` home directory (~/.mcpixy)
    #[allow(clippy::missing_errors_doc)]
    pub fn get_mcpixy_home() -> Result<PathBuf, ConfigError> {
        let home_dir = dirs::home_dir().ok_or(ConfigError::HomeDirectoryNotFound)?;
        Ok(home_dir.join(".mcpixy"))
    }

    /// Get the default config file path (~/.mcpixy/gateway.toml)
    #[allow(clippy::missing_errors_doc)]
    pub fn get_default_config_path() -> Result<PathBuf, ConfigError> {
        Ok(Self::get_mcpixy_home()?.join("gateway.toml"))
    }

    /// Get the default tools directory path (~/.mcpixy/tools)
    #[allow(clippy::missing_errors_doc)]
    pub fn get_default_tools_dir() -> Result<PathBuf, ConfigError> {
        Ok(Self::get_mcpixy_home()?.join("tools"))
    }

    /// Ensure the `MCPixy` home directory exists
    #[allow(clippy::missing_errors_doc)]
    pub fn ensure_mcpixy_home() -> Result<PathBuf, ConfigError> {
        let mcpixy_home = Self::get_mcpixy_home()?;
        if !mcpixy_home.exists() {
            std::fs::create_dir_all(&mcpixy_home)?;
        }
        Ok(mcpixy_home)
    }

    #[allow(clippy::missing_errors_doc)]
    pub fn from_file(path: &PathBuf) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path)?;
        let config: Self = toml::from_str(&content)?;
        Ok(config)
    }

    #[allow(clippy::missing_errors_doc)]
    pub fn to_file(&self, path: &PathBuf) -> Result<(), ConfigError> {
        let content = toml::to_string_pretty(self).map_err(|e| {
            ConfigError::IoError(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Failed to serialize config to TOML: {e}"),
            ))
        })?;
        std::fs::write(path, content)?;
        Ok(())
    }

    #[allow(clippy::missing_errors_doc)]
    pub async fn from_url(url: &str) -> Result<Self, ConfigError> {
        let client = Client::new();
        let response = client
            .get(url)
            .send()
            .await
            .map_err(|e| ConfigError::UrlFetchError(e.to_string()))?;

        let content = response
            .text()
            .await
            .map_err(|e| ConfigError::UrlFetchError(e.to_string()))?;

        let config: Self = serde_json::from_str(&content)?;
        Ok(config)
    }

    #[allow(clippy::missing_errors_doc)]
    pub fn validate(&self) -> Result<(), ConfigError> {
        // Validate auth configuration
        if self.auth.mode == "jwt" {
            match self.auth.algorithm.as_deref() {
                Some("HS256") => {
                    if self.auth.secret.is_none() {
                        return Err(ConfigError::IoError(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "HS256 requires a secret",
                        )));
                    }
                }
                Some("RS256") => {
                    if self.auth.jwks_uri.is_none() {
                        return Err(ConfigError::IoError(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "RS256 requires a JWKS URI",
                        )));
                    }
                }
                _ => {
                    return Err(ConfigError::IoError(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "JWT algorithm must be HS256 or RS256",
                    )));
                }
            }
        }

        Ok(())
    }

    #[must_use]
    pub fn get_port(&self) -> u16 {
        self.general.port.unwrap_or(DEFAULT_PORT)
    }

    #[must_use]
    pub fn get_log_level(&self) -> String {
        self.general
            .log_level
            .clone()
            .unwrap_or_else(|| "info".to_string())
    }
}

impl Default for Config {
    fn default() -> Self {
        let default_tools_dir =
            Self::get_default_tools_dir().unwrap_or_else(|_| PathBuf::from("./tools"));

        Self {
            general: GeneralConfig {
                port: Some(DEFAULT_PORT),
                log_level: Some("info".to_string()),
            },
            tools: ToolsConfig {
                dir: default_tools_dir,
            },
            auth: AuthConfig {
                mode: "none".to_string(),
                algorithm: None,
                secret: None,
                jwks_uri: None,
            },
            features: FeaturesConfig {
                enable_cli: true,
                enable_audit: true,
                enable_ui: true,
                audit_log_path: default_audit_log_path(),
            },
        }
    }
}
