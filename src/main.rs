use clap::{Parser, Subcommand};
use mcpixy::config::Config;
use mcpixy::gateway::Gateway;
use mcpixy::signature::SignatureManager;
use std::path::PathBuf;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "mcpixy")]
#[command(about = "MCPixy - A gateway between LLM agents and real-world tools")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Path to TOML config file
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Override tools directory path
    #[arg(long)]
    tools_dir: Option<PathBuf>,

    /// Override port number
    #[arg(short, long)]
    port: Option<u16>,

    /// Override log level (error, warn, info, debug, trace)
    #[arg(long)]
    log_level: Option<String>,

    /// Check configuration and exit without starting server
    #[arg(long)]
    check_config: bool,

    /// Allow unsigned tools to be loaded
    #[arg(long)]
    allow_unsigned: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Bootstrap `MCPixy` with default configuration, sample tools, and keys
    Bootstrap {
        /// Skip key generation if keys already exist
        #[arg(long)]
        skip_keys: bool,

        /// Force overwrite existing configuration
        #[arg(long)]
        force: bool,
    },

    /// Initialize a new tools configuration file
    Init {
        /// Name for the new configuration file (without .yaml extension)
        #[arg(short, long, default_value = "my_tools")]
        name: String,

        /// Output directory for the configuration file (defaults to ~/.mcpixy/tools)
        #[arg(short, long)]
        output_dir: Option<PathBuf>,

        /// Template type to use (web, cli, markdown, or all)
        #[arg(short, long, default_value = "all")]
        template: String,
    },

    /// Generate a new user signing key pair
    GenerateKey,

    /// Sign a specific tool in a YAML file
    SignTool {
        /// Path to the YAML file containing the tool(s). If --all is used, this is ignored
        #[arg(short, long)]
        file: Option<PathBuf>,

        /// ID of the tool to sign. If omitted, all tools in the file will be signed
        #[arg(short, long)]
        tool_id: Option<String>,

        /// Sign all tools in all files in the tools directory
        #[arg(long)]
        all: bool,
    },

    /// Verify a tool's signature
    VerifyTool {
        /// Path to the YAML file containing the tool
        #[arg(short, long)]
        file: PathBuf,

        /// ID of the tool to verify
        #[arg(short, long)]
        tool_id: String,
    },

    /// Add a trusted public key
    AddTrustedKey {
        /// Name for the trusted key
        #[arg(short, long)]
        name: String,

        /// Base64-encoded public key
        #[arg(short, long)]
        public_key: String,

        /// Description of the key owner
        #[arg(short, long)]
        description: Option<String>,
    },

    /// List all trusted keys
    ListTrustedKeys,
}

#[tokio::main]
#[allow(clippy::too_many_lines)]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    // Handle subcommands first
    if let Some(command) = cli.command {
        match command {
            Commands::Bootstrap { skip_keys, force } => {
                return handle_bootstrap_command(skip_keys, force);
            }
            Commands::Init {
                name,
                output_dir,
                template,
            } => {
                return handle_init_command(&name, output_dir, &template);
            }
            Commands::GenerateKey => {
                return handle_generate_key_command();
            }
            Commands::SignTool { file, tool_id, all } => {
                return handle_sign_tool_command(file, tool_id, all);
            }
            Commands::VerifyTool { file, tool_id } => {
                return handle_verify_tool_command(&file, &tool_id);
            }
            Commands::AddTrustedKey {
                name,
                public_key,
                description,
            } => {
                return handle_add_trusted_key_command(&name, &public_key, description.as_deref());
            }
            Commands::ListTrustedKeys => {
                return handle_list_trusted_keys_command();
            }
        }
    }

    // Load environment variables from .env file
    match dotenv::dotenv() {
        Ok(path) => info!(
            "✅ Loaded environment variables from .env file: {}",
            path.display()
        ),
        Err(e) => {
            info!("ℹ️  No .env file found or error loading it: {}", e);
            info!("ℹ️  Using system environment variables");
        }
    }

    // Load configuration first to get log level
    let config_path = cli.config.unwrap_or_else(|| {
        // Try default config path first, fall back to ./gateway.toml for backward compatibility
        Config::get_default_config_path().map_or_else(
            |_| PathBuf::from("./gateway.toml"),
            |default_path| {
                if default_path.exists() {
                    default_path
                } else {
                    PathBuf::from("./gateway.toml")
                }
            },
        )
    });

    let mut config = if config_path.exists() {
        Config::from_file(&config_path)?
    } else {
        info!("Config file not found, using default configuration");
        Config::default()
    };

    // Apply CLI overrides
    if let Some(tools_dir) = cli.tools_dir {
        config.tools.dir = tools_dir;
    }

    if let Some(port) = cli.port {
        config.general.port = Some(port);
    }

    if let Some(log_level) = cli.log_level {
        config.general.log_level = Some(log_level);
    }

    // Initialize logging with configurable level
    let log_level = config.get_log_level();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new(format!("mcpixy={log_level}")))
        .init();

    info!("Starting MCPixy with log level: {}", log_level);

    // Validate configuration
    config.validate()?;

    info!("Configuration loaded successfully");
    info!("Tools directory: {}", config.tools.dir.display());

    // Initialize signature manager
    let signature_manager = SignatureManager::new()?;

    if cli.allow_unsigned {
        info!("⚠️  Running with --allow-unsigned flag - unsigned tools will be loaded");
    }

    // If check-config flag is set, validate tools and exit
    if cli.check_config {
        info!("Checking tool configuration...");

        // Try to load tools to validate the YAML files
        let tools_dir = &config.tools.dir;

        if !tools_dir.exists() {
            eprintln!(
                "❌ Tools configuration directory does not exist: {}",
                tools_dir.display()
            );
            std::process::exit(1);
        }

        match mcpixy::tool_config::ToolConfig::from_directory_with_verification(
            tools_dir,
            &signature_manager,
            cli.allow_unsigned,
        ) {
            Ok(tool_config) => {
                info!("✅ Tool configuration loaded successfully");

                // Validate tool configuration
                match tool_config.validate() {
                    Ok(()) => {
                        info!("✅ Tool configuration validation passed");
                        info!("📊 Found {} tools:", tool_config.tools.len());

                        for tool in &tool_config.tools {
                            let status = if tool.signature.is_some() {
                                "✓"
                            } else {
                                "⚠"
                            };
                            info!("  {} {} ({})", status, tool.id, tool.r#type);
                        }

                        info!("✅ Configuration check completed successfully");
                        return Ok(());
                    }
                    Err(e) => {
                        eprintln!("❌ Tool configuration validation failed: {e}");
                        std::process::exit(1);
                    }
                }
            }
            Err(e) => {
                eprintln!("❌ Failed to load tool configuration: {e}");
                std::process::exit(1);
            }
        }
    }

    // Create and start gateway with signature manager
    let gateway = Gateway::new(config, signature_manager, cli.allow_unsigned)?;
    gateway.start().await?;

    Ok(())
}

fn handle_generate_key_command() -> anyhow::Result<()> {
    let mut signature_manager = SignatureManager::new()?;

    if signature_manager.has_user_key() {
        println!("⚠️  User signing key already exists!");
        println!("💡 If you want to generate a new key, delete the existing one first:");
        println!("   rm ~/.mcpixy/keys/user_signing_key");
        return Ok(());
    }

    let public_key = signature_manager.generate_user_key_pair()?;

    println!("✅ Generated new user signing key pair!");
    println!("📁 Private key saved to: ~/.mcpixy/keys/user_signing_key");
    println!("📁 Public key saved to: ~/.mcpixy/keys/user_public_key");
    println!("🔑 Public key (base64): {public_key}");
    println!();
    println!("💡 You can now sign your tools with:");
    println!("   mcpixy sign-tool --file tools.yaml --tool-id your_tool_id");
    println!();
    println!("💡 Share your public key with others so they can verify your tools:");
    println!("   {public_key}");

    Ok(())
}

fn handle_sign_tool_command(
    file: Option<PathBuf>,
    tool_id: Option<String>,
    all: bool,
) -> anyhow::Result<()> {
    let signature_manager = SignatureManager::new()?;

    if !signature_manager.has_user_key() {
        eprintln!("❌ No user signing key found!");
        eprintln!("💡 Generate a key first with: mcpixy generate-key");
        std::process::exit(1);
    }

    if all {
        // Sign all tools in all files in the tools directory
        if file.is_some() || tool_id.is_some() {
            eprintln!("❌ Cannot use --file or --tool-id with --all flag");
            std::process::exit(1);
        }

        return handle_sign_all_tools(&signature_manager);
    }

    // Handle single file scenarios
    let file_path =
        file.ok_or_else(|| anyhow::anyhow!("❌ Must specify --file when not using --all"))?;

    if let Some(tool_id) = tool_id {
        // Sign specific tool in file
        sign_tool_in_file(&signature_manager, &file_path, &tool_id)?;
    } else {
        // Sign all tools in the specified file
        sign_all_tools_in_file(&signature_manager, &file_path)?;
    }

    Ok(())
}

fn handle_sign_all_tools(signature_manager: &SignatureManager) -> anyhow::Result<()> {
    // Determine tools directory
    let tools_dir = Config::get_default_tools_dir().unwrap_or_else(|_| PathBuf::from("./tools"));

    if !tools_dir.exists() {
        eprintln!("❌ Tools directory not found: {}", tools_dir.display());
        std::process::exit(1);
    }

    println!("🔍 Searching for YAML files in: {}", tools_dir.display());

    let mut signed_count = 0;
    let mut file_count = 0;

    // Read all YAML files in the directory
    for entry in std::fs::read_dir(&tools_dir)? {
        let entry = entry?;
        let path = entry.path();

        // Only process YAML files
        if let Some(extension) = path.extension() {
            if extension == "yaml" || extension == "yml" {
                file_count += 1;
                println!("📄 Processing file: {}", path.display());

                match sign_all_tools_in_file(signature_manager, &path) {
                    Ok(count) => signed_count += count,
                    Err(e) => {
                        eprintln!("⚠️  Failed to process {}: {}", path.display(), e);
                    }
                }
            }
        }
    }

    if file_count == 0 {
        println!("⚠️  No YAML files found in tools directory");
    } else {
        println!();
        println!("✅ Signing complete!");
        println!("📊 Processed {file_count} files, signed {signed_count} tools",);
    }

    Ok(())
}

fn sign_all_tools_in_file(
    signature_manager: &SignatureManager,
    file_path: &PathBuf,
) -> anyhow::Result<usize> {
    // Load the YAML file
    let content = std::fs::read_to_string(file_path)?;
    let mut tool_config: mcpixy::tool_config::ToolConfig = serde_yaml::from_str(&content)?;

    let mut signed_count = 0;

    for tool in &mut tool_config.tools {
        // Sign the tool
        let tool_data = serde_json::to_value(&*tool)?;
        let signature = signature_manager.sign_tool(&tool_data, &tool.id)?;

        // Update the tool with the signature
        tool.signature = Some(signature);
        signed_count += 1;

        println!("  ✅ Signed tool: {}", tool.id);
    }

    // Write back to file
    let updated_content = serde_yaml::to_string(&tool_config)?;
    std::fs::write(file_path, updated_content)?;

    println!(
        "📄 Updated file: {} ({} tools)",
        file_path.display(),
        signed_count
    );

    Ok(signed_count)
}

fn sign_tool_in_file(
    signature_manager: &SignatureManager,
    file_path: &PathBuf,
    tool_id: &str,
) -> anyhow::Result<()> {
    // Load the YAML file
    let content = std::fs::read_to_string(file_path)?;
    let mut tool_config: mcpixy::tool_config::ToolConfig = serde_yaml::from_str(&content)?;

    // Find the tool to sign
    let tool_index = tool_config
        .tools
        .iter()
        .position(|t| t.id == tool_id)
        .ok_or_else(|| anyhow::anyhow!("Tool not found: {}", tool_id))?;

    // Sign the tool
    let tool_data = serde_json::to_value(&tool_config.tools[tool_index])?;
    let signature = signature_manager.sign_tool(&tool_data, tool_id)?;

    // Update the tool with the signature
    tool_config.tools[tool_index].signature = Some(signature);

    // Write back to file
    let updated_content = serde_yaml::to_string(&tool_config)?;
    std::fs::write(file_path, updated_content)?;

    println!("✅ Successfully signed tool: {tool_id}");
    println!("📄 Updated file: {}", file_path.display());

    Ok(())
}

fn handle_verify_tool_command(file: &PathBuf, tool_id: &str) -> anyhow::Result<()> {
    let signature_manager = SignatureManager::new()?;

    // Load the YAML file
    let content = std::fs::read_to_string(file)?;
    let tool_config: mcpixy::tool_config::ToolConfig = serde_yaml::from_str(&content)?;

    // Find the tool to verify
    let tool = tool_config
        .tools
        .iter()
        .find(|t| t.id == tool_id)
        .ok_or_else(|| anyhow::anyhow!("Tool not found: {}", tool_id))?;

    if tool.signature.is_none() {
        println!("⚠️  Tool '{tool_id}' is not signed");
        return Ok(());
    }

    // Verify the tool
    let tool_data = serde_json::to_value(tool)?;
    match signature_manager.verify_tool_signature(&tool_data, tool_id) {
        Ok(true) => {
            println!("✅ Tool '{tool_id}' signature is valid");
        }
        Ok(false) => {
            println!("❌ Tool '{tool_id}' signature verification failed");
            std::process::exit(1);
        }
        Err(e) => {
            println!("❌ Tool '{tool_id}' signature verification error: {e}");
            std::process::exit(1);
        }
    }

    Ok(())
}

fn handle_add_trusted_key_command(
    name: &str,
    public_key: &str,
    description: Option<&str>,
) -> anyhow::Result<()> {
    let mut signature_manager = SignatureManager::new()?;

    signature_manager.add_trusted_key(name, public_key, description)?;

    println!("✅ Successfully added trusted key: {name}");

    Ok(())
}

fn handle_list_trusted_keys_command() -> anyhow::Result<()> {
    let signature_manager = SignatureManager::new()?;

    let trusted_keys = signature_manager.list_trusted_keys();

    if trusted_keys.is_empty() {
        println!("📋 No trusted keys found");
    } else {
        println!("📋 Trusted keys:");
        for key_name in trusted_keys {
            println!("  • {key_name}");
        }
    }

    Ok(())
}

fn handle_bootstrap_command(skip_keys: bool, force: bool) -> anyhow::Result<()> {
    println!("🚀 Bootstrapping MCPixy with default configuration...");

    // Ensure MCPixy home directory exists
    let mcpixy_home = Config::ensure_mcpixy_home()?;
    let tools_dir = mcpixy_home.join("tools");
    let config_path = mcpixy_home.join("gateway.toml");

    println!("📁 MCPixy home directory: {}", mcpixy_home.display());
    println!("📁 Tools directory: {}", tools_dir.display());
    println!("📄 Configuration file: {}", config_path.display());

    // Ensure tools directory exists
    if !tools_dir.exists() {
        println!("📂 Creating tools directory...");
        std::fs::create_dir_all(&tools_dir)?;
    }

    // Generate keys if not skipped
    if skip_keys {
        println!("⚠️  Skipping key generation as --skip-keys was specified.");
    } else {
        let mut signature_manager = SignatureManager::new()?;
        if signature_manager.has_user_key() {
            println!("⚠️  User signing key already exists, skipping generation.");
        } else {
            let public_key = signature_manager.generate_user_key_pair()?;
            println!("✅ Generated new user signing key pair!");
            println!("🔑 Public key (base64): {public_key}");
        }
    }

    // Create default configuration
    let config_content = format!(
        r#"[general]
port = {}
log_level = "info"

[tools]
dir = "{}"

[auth]
mode = "none"

[features]
enable_cli = true
enable_audit = true
enable_ui = true
"#,
        mcpixy::config::DEFAULT_PORT,
        tools_dir.display()
    );

    // Write configuration file
    if force || !config_path.exists() {
        println!("📄 Creating configuration file...");
        std::fs::write(&config_path, config_content)?;
        println!("✅ Configuration saved to: {}", config_path.display());
    } else {
        println!("⚠️  Configuration file already exists. Use --force to overwrite.");
    }

    // Create sample tools using the existing init functionality
    let tools_file_path = tools_dir.join("tools.yaml");
    if force || !tools_file_path.exists() {
        println!("📋 Creating sample tools configuration...");
        let sample_tools_content = generate_bootstrap_tools_content();
        std::fs::write(&tools_file_path, sample_tools_content)?;
        println!("✅ Sample tools saved to: {}", tools_file_path.display());
    } else {
        println!("⚠️  Sample tools file already exists. Use --force to overwrite.");
    }

    println!();
    println!("🎉 MCPixy bootstrap completed successfully!");
    println!();
    println!("💡 Next steps:");
    println!("   1. Start MCPixy: mcpixy");
    println!(
        "   2. Visit http://localhost:{} for the web interface",
        mcpixy::config::DEFAULT_PORT
    );
    println!(
        "   3. Edit {} to customize your tools",
        tools_file_path.display()
    );
    println!(
        "   4. Edit {} to customize your configuration",
        config_path.display()
    );
    println!();
    println!("🔧 Configuration paths:");
    println!("   • Config: {}", config_path.display());
    println!("   • Tools:  {}", tools_dir.display());
    println!("   • Keys:   {}", mcpixy_home.join("keys").display());

    Ok(())
}

fn handle_init_command(
    name: &str,
    output_dir: Option<PathBuf>,
    template: &str,
) -> anyhow::Result<()> {
    use std::fs;

    println!("🚀 Initializing new tools configuration...");

    // Use provided output_dir or default to ~/.mcpixy/tools
    let output_dir = output_dir.unwrap_or_else(|| {
        Config::get_default_tools_dir().unwrap_or_else(|_| PathBuf::from("./tools"))
    });

    println!("📁 Output directory: {}", output_dir.display());
    println!("📄 Configuration name: {name}.yaml");
    println!("📋 Template type: {template}");

    // Create output directory if it doesn't exist
    if !output_dir.exists() {
        println!("📂 Creating output directory...");
        fs::create_dir_all(&output_dir)?;
    }

    // Generate the configuration content based on template
    let content = generate_template_content(template)?;

    // Create the file path
    let file_path = output_dir.join(format!("{name}.yaml"));

    // Check if file already exists
    if file_path.exists() {
        eprintln!("❌ Error: File {} already exists!", file_path.display());
        eprintln!("💡 Use a different name or remove the existing file.");
        std::process::exit(1);
    }

    // Write the configuration file
    fs::write(&file_path, content)?;

    println!("✅ Successfully created: {}", file_path.display());
    println!();
    println!("🎉 Your new tools configuration is ready!");
    println!("📝 Edit the file to customize your tools.");
    println!("🚀 Run 'mcpixy' to use your new configuration (if using default paths).");
    println!(
        "   Or run 'mcpixy --tools-dir {}' to specify the tools directory.",
        output_dir.display()
    );
    println!();
    println!("�� Next steps:");
    println!("   1. Edit {name}.yaml to add your own tools");
    println!("   2. Test your configuration with 'mcpixy --check-config'");
    println!("   3. Start the gateway with your new tools!");

    Ok(())
}

#[allow(clippy::too_many_lines)]
fn generate_bootstrap_tools_content() -> String {
    let content = r#"tools:
  # ========================================
  # CLI/SYSTEM TOOLS (GUARANTEED TO WORK)
  # ========================================

  - id: list_files
    type: cli
    name: List Files
    description: List files in a directory
    command: "ls -la {{input.directory}}"
    input_schema:
      type: object
      properties:
        directory:
          type: string
          description: Directory to list
          default: "."
          example: "/path/to/directory"
      required: []

  - id: system_info
    type: cli
    name: System Information
    description: Get system information
    command: "uname -a"
    input_schema:
      type: object
      properties: {}
      required: []

  - id: process_search
    type: cli
    name: Process Search
    description: Search for running processes
    command: "ps aux | grep {{input.pattern}}"
    input_schema:
      type: object
      properties:
        pattern:
          type: string
          description: Process name pattern to search for
          example: "nginx"
      required: [pattern]

  - id: disk_usage
    type: cli
    name: Disk Usage
    description: Check disk usage for a directory
    command: "du -sh {{input.directory}}"
    input_schema:
      type: object
      properties:
        directory:
          type: string
          description: Directory to check
          default: "."
          example: "/var/log"
      required: []

  - id: current_directory
    type: cli
    name: Current Directory
    description: Get the current working directory
    command: "pwd"
    input_schema:
      type: object
      properties: {}
      required: []

  - id: date_time
    type: cli
    name: Date and Time
    description: Get current date and time
    command: "date"
    input_schema:
      type: object
      properties: {}
      required: []

  - id: memory_info
    type: cli
    name: Memory Information
    description: Get system memory information
    command: "free -h"
    input_schema:
      type: object
      properties: {}
      required: []

  - id: network_interfaces
    type: cli
    name: Network Interfaces
    description: List network interfaces
    command: "ip addr show"
    input_schema:
      type: object
      properties: {}
      required: []

  # ========================================
  # HTTP TOOLS (SELF-CONTAINED)
  # ========================================

  - id: http_echo
    type: http
    name: HTTP Echo
    description: Echo back the input data (useful for testing)
    method: POST
    url: "https://httpbin.org/post"
    headers:
      Content-Type: "application/json"
    body_template:
      message: "{{input.message}}"
      timestamp: "{{input.timestamp}}"
      data: "{{input.data}}"
    input_schema:
      type: object
      properties:
        message:
          type: string
          description: Message to echo back
          example: "Hello World"
        timestamp:
          type: string
          description: Timestamp for the request
          example: "2024-01-01T00:00:00Z"
        data:
          type: string
          description: Additional data to include
          example: "test data"
      required: [message, timestamp, data]

  - id: http_get_test
    type: http
    name: HTTP GET Test
    description: Test GET request to a reliable service
    method: GET
    url: "https://httpbin.org/get"
    headers:
      User-Agent: "MCPixy/1.0"
    query_params:
      test: "{{input.test_param}}"
      timestamp: "{{input.timestamp}}"
    input_schema:
      type: object
      properties:
        test_param:
          type: string
          description: Test parameter to include
          example: "hello"
        timestamp:
          type: string
          description: Timestamp for the request
          example: "2024-01-01T00:00:00Z"
      required: [test_param, timestamp]"#;

    content.to_string()
}

#[allow(clippy::too_many_lines)]
fn generate_template_content(template: &str) -> anyhow::Result<String> {
    let content = match template.to_lowercase().as_str() {
        "web" => {
            "tools:
  # ========================================
  # WEB SCRAPING TOOLS
  # ========================================

  - id: example_web_scraper
    type: web
    name: Example Web Scraper
    description: An example web scraping tool
    method: GET
    url: \"https://example.com/search?q={{input.query}}\"
    scrape_strategy: selector:.search-result
    user_agent: \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\"
    javascript: false
    timeout: 30
    retries: 2
    input_schema:
      type: object
      properties:
        query:
          type: string
          description: Search query
          example: \"example search term\"
      required: [query]

  - id: news_scraper
    type: web
    name: News Scraper
    description: Scrape news articles from a website
    method: GET
    url: \"https://news.example.com/search?q={{input.query}}\"
    scrape_strategy: selector:.article-title
    user_agent: \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\"
    javascript: true
    timeout: 30
    retries: 2
    wait_time: 1000
    input_schema:
      type: object
      properties:
        query:
          type: string
          description: Search query for news
          example: \"technology news\"
      required: [query]"
        }
        "cli" => {
            "tools:
  # ========================================
  # CLI/SYSTEM TOOLS
  # ========================================

  - id: list_files
    type: cli
    name: List Files
    description: List files in a directory
    command: \"ls -la {{input.directory}}\"
    input_schema:
      type: object
      properties:
        directory:
          type: string
          description: Directory to list
          default: \".\"
          example: \"/path/to/directory\"
      required: []

  - id: system_info
    type: cli
    name: System Information
    description: Get system information
    command: \"uname -a\"
    input_schema:
      type: object
      properties: {}
      required: []

  - id: process_search
    type: cli
    name: Process Search
    description: Search for running processes
    command: \"ps aux | grep {{input.pattern}}\"
    input_schema:
      type: object
      properties:
        pattern:
          type: string
          description: Process name pattern to search for
          example: \"nginx\"
      required: [pattern]

  - id: disk_usage
    type: cli
    name: Disk Usage
    description: Check disk usage for a directory
    command: \"du -sh {{input.directory}}\"
    input_schema:
      type: object
      properties:
        directory:
          type: string
          description: Directory to check
          default: \".\"
          example: \"/var/log\"
      required: []"
        }
        "markdown" => {
            "tools:
  # ========================================
  # HTTP TOOLS FOR TEXT PROCESSING
  # ========================================

  - id: http_text_processor
    type: http
    name: HTTP Text Processor
    description: Process text using an HTTP API
    method: POST
    url: \"https://api.example.com/process\"
    headers:
      Content-Type: \"application/json\"
      Authorization: \"Bearer {{env.API_KEY}}\"
    body_template:
      text: \"{{input.content}}\"
      operation: \"process\"
    input_schema:
      type: object
      properties:
        content:
          type: string
          description: Text content to process
          example: \"# Hello World\\n\\nThis is **bold** text.\"
      required: [content]"
        }
        "all" => {
            "tools:
  # ========================================
  # WEB SCRAPING TOOLS
  # ========================================

  - id: example_web_scraper
    type: web
    name: Example Web Scraper
    description: An example web scraping tool
    method: GET
    url: \"https://example.com/search?q={{input.query}}\"
    scrape_strategy: selector:.search-result
    user_agent: \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\"
    javascript: false
    timeout: 30
    retries: 2
    input_schema:
      type: object
      properties:
        query:
          type: string
          description: Search query
          example: \"example search term\"
      required: [query]

  # ========================================
  # CLI/SYSTEM TOOLS
  # ========================================

  - id: list_files
    type: cli
    name: List Files
    description: List files in a directory
    command: \"ls -la {{input.directory}}\"
    input_schema:
      type: object
      properties:
        directory:
          type: string
          description: Directory to list
          default: \".\"
          example: \"/path/to/directory\"
      required: []

  - id: system_info
    type: cli
    name: System Information
    description: Get system information
    command: \"uname -a\"
    input_schema:
      type: object
      properties: {}
      required: []

  # ========================================
  # HTTP API TOOLS
  # ========================================

  - id: weather_api
    type: http
    name: Weather API
    description: Get weather information from an API
    method: GET
    url: \"https://api.openweathermap.org/data/2.5/weather\"
    headers:
      Authorization: \"Bearer {{env.WEATHER_API_KEY}}\"
    query_params:
      q: \"{{input.city}}\"
      units: \"metric\"
    input_schema:
      type: object
      properties:
        city:
          type: string
          description: City name for weather lookup
          example: \"London\"
      required: [city]

  - id: http_post_example
    type: http
    name: HTTP POST Example
    description: Example of making a POST request
    method: POST
    url: \"https://jsonplaceholder.typicode.com/posts\"
    headers:
      Content-Type: \"application/json\"
    body_template:
      title: \"{{input.title}}\"
      body: \"{{input.body}}\"
      userId: 1
    input_schema:
      type: object
      properties:
        title:
          type: string
          description: Post title
          example: \"My Post Title\"
        body:
          type: string
          description: Post content
          example: \"This is the post content\"
      required: [title, body]"
        }
        _ => {
            return Err(anyhow::anyhow!(
                "Invalid template type: {}. Valid options are: web, cli, markdown, all",
                template
            ));
        }
    };

    Ok(content.to_string())
}
