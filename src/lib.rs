pub mod audit;
pub mod auth;
pub mod config;
pub mod gateway;
pub mod signature;
pub mod tool;
pub mod tool_config;
pub mod utils;

#[cfg(test)]
mod tests {
    use crate::config::Config;

    #[test]
    fn test_config_default() {
        let config = Config::default();
        assert_eq!(config.auth.mode, "none");
        assert!(config.features.enable_cli);
        assert!(config.features.enable_audit);
        assert!(config.features.enable_ui);
    }

    #[test]
    fn test_port_configuration() {
        let mut config = Config::default();

        // Test default port
        assert_eq!(config.get_port(), crate::config::DEFAULT_PORT);

        // Test custom port
        config.general.port = Some(8080);
        assert_eq!(config.get_port(), 8080);

        // Test None port (should default to DEFAULT_PORT)
        config.general.port = None;
        assert_eq!(config.get_port(), crate::config::DEFAULT_PORT);
    }
}
