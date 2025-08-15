use crate::tool::{ToolError, ToolExecutor, WebTool};
use crate::utils::interpolate_env_vars;
use headless_chrome::{Browser, LaunchOptionsBuilder};
use html2md::parse_html;
use reqwest::{Client, ClientBuilder, Proxy};
use scraper::{Html, Selector};
use serde_json::Value;

use std::time::Duration;
use tracing::debug;

pub struct WebToolExecutor {
    tool: WebTool,
    client: Client,
}

impl WebToolExecutor {
    #[allow(clippy::missing_errors_doc)]
    pub fn new(tool: WebTool) -> Result<Self, ToolError> {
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

        let user_agent = if let Some(user_agent) = &tool.user_agent {
            Some(crate::utils::interpolate_env_vars(user_agent).map_err(|e| {
                ToolError::ExecutionFailed(format!("User agent interpolation failed: {e}"))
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
            tool: WebTool {
                url,
                headers,
                user_agent,
                proxy,
                method: tool.method,
                retries: tool.retries,
                timeout: tool.timeout,
                javascript: tool.javascript,
                scrape_strategy: tool.scrape_strategy,
                wait_time: tool.wait_time,
                base: tool.base,
            },
            client,
        })
    }

    fn build_client(tool: &WebTool) -> Result<Client, ToolError> {
        let mut builder = ClientBuilder::new();

        // Set timeout
        if let Some(timeout) = tool.timeout {
            builder = builder.timeout(Duration::from_secs(timeout));
        }

        // Configure proxy
        if let Some(proxy_config) = &tool.proxy {
            let proxy = if let Some(username) = &proxy_config.username {
                let password = proxy_config.password.as_deref().unwrap_or("");
                Proxy::http(&proxy_config.url)
                    .map_err(|e| ToolError::ExecutionFailed(format!("Invalid proxy URL: {e}")))?
                    .basic_auth(username, password)
            } else {
                Proxy::http(&proxy_config.url)
                    .map_err(|e| ToolError::ExecutionFailed(format!("Invalid proxy URL: {e}")))?
            };
            builder = builder.proxy(proxy);
        }

        // Build client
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

    #[allow(clippy::unused_async)]
    async fn scrape_content(&self, html: &str, strategy: &str) -> Result<Value, ToolError> {
        match strategy {
            "text" => {
                let document = Html::parse_document(html);
                let text = self.extract_clean_text(&document.root_element());
                Ok(Value::String(text))
            }
            "markdown" => {
                let markdown = self.convert_html_to_markdown(html);
                Ok(Value::String(markdown))
            }
            "html" => Ok(Value::String(html.to_string())),
            selector if selector.starts_with("selector:") => {
                let selector_str = &selector[9..]; // Remove "selector:" prefix
                let document = Html::parse_document(html);
                let selector = Selector::parse(selector_str)
                    .map_err(|e| ToolError::ExecutionFailed(format!("Invalid selector: {e}")))?;

                let elements: Vec<String> = document
                    .select(&selector)
                    .map(|el| el.inner_html())
                    .collect();

                debug!("selector: {} elements: {:?}", selector_str, elements);

                if elements.is_empty() {
                    debug!(
                        "No elements found for selector: {}\nhtml: {}",
                        selector_str, html
                    );
                }

                Ok(Value::Array(
                    elements.into_iter().map(Value::String).collect(),
                ))
            }
            selector if selector.starts_with("markdown:") => {
                // New strategy: markdown:selector for markdown conversion of specific elements
                let selector_str = &selector[9..]; // Remove "markdown:" prefix
                let document = Html::parse_document(html);
                let selector = Selector::parse(selector_str)
                    .map_err(|e| ToolError::ExecutionFailed(format!("Invalid selector: {e}")))?;

                let elements: Vec<String> = document
                    .select(&selector)
                    .map(|el| {
                        let element_html = el.inner_html();
                        self.convert_html_to_markdown(&element_html)
                    })
                    .collect();

                debug!(
                    "markdown selector: {} elements: {:?}",
                    selector_str, elements
                );

                if elements.is_empty() {
                    debug!(
                        "No elements found for markdown selector: {}\nhtml: {}",
                        selector_str, html
                    );
                }

                Ok(Value::Array(
                    elements.into_iter().map(Value::String).collect(),
                ))
            }
            _ => Err(ToolError::ExecutionFailed(format!(
                "Unsupported scrape strategy: {strategy}",
            ))),
        }
    }

    /// Convert HTML content to clean Markdown
    fn convert_html_to_markdown(&self, html: &str) -> String {
        // Parse HTML to markdown
        let mut markdown = parse_html(html);

        // Post-process the markdown for better formatting
        markdown = self.clean_markdown(&markdown);

        markdown
    }

    /// Clean and improve markdown formatting
    #[allow(clippy::unused_self)]
    fn clean_markdown(&self, markdown: &str) -> String {
        let lines: Vec<&str> = markdown.lines().collect();
        let mut result = String::new();
        let mut last_was_empty = false;
        let mut in_list = false;

        for line in lines {
            let trimmed = line.trim();

            if trimmed.is_empty() {
                if !last_was_empty && !result.is_empty() {
                    result.push('\n');
                }
                last_was_empty = true;
                in_list = false;
            } else {
                // Handle list items
                let is_list_item = trimmed.starts_with("- ")
                    || trimmed.starts_with("* ")
                    || trimmed.chars().next().is_some_and(|c| c.is_ascii_digit());

                if is_list_item && !in_list && !result.is_empty() {
                    result.push('\n');
                }

                if !result.is_empty() && !last_was_empty && !is_list_item {
                    result.push('\n');
                }

                result.push_str(trimmed);
                result.push('\n');

                last_was_empty = false;
                in_list = is_list_item;
            }
        }

        // Remove trailing newlines and normalize
        result.trim_end().to_string()
    }

    /// Extract clean, structured text from an HTML element while preserving meaningful formatting
    fn extract_clean_text(&self, element: &scraper::ElementRef<'_>) -> String {
        let mut result = String::new();
        let mut last_was_whitespace = false;

        // Process text nodes and handle block elements
        for node in element.children() {
            match node.value() {
                scraper::node::Node::Text(text) => {
                    let clean_text = self.normalize_whitespace(text);
                    if !clean_text.is_empty() {
                        if !result.is_empty() && !last_was_whitespace {
                            result.push(' ');
                        }
                        result.push_str(&clean_text);
                        last_was_whitespace = false;
                    }
                }
                scraper::node::Node::Element(element) => {
                    let _tag_name = element.name().to_lowercase();

                    // For all elements, just extract text content
                    let child_text = node
                        .children()
                        .filter_map(|child| {
                            if let scraper::node::Node::Text(text) = child.value() {
                                Some(text.trim())
                            } else {
                                None
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(" ");
                    if !child_text.is_empty() {
                        if !result.is_empty() && !last_was_whitespace {
                            result.push(' ');
                        }
                        result.push_str(&child_text);
                        last_was_whitespace = false;
                    }
                }
                _ => {}
            }
        }

        // Final cleanup
        self.finalize_text(&result)
    }

    /// Normalize whitespace in text content
    #[allow(clippy::unused_self)]
    fn normalize_whitespace(&self, text: &str) -> String {
        text.chars()
            .filter(|&c| !c.is_control() || c == '\n' || c == '\t')
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Check if an element is a block-level element
    #[allow(dead_code, clippy::unused_self)]
    fn is_block_element(&self, tag_name: &str) -> bool {
        matches!(
            tag_name,
            "div"
                | "p"
                | "h1"
                | "h2"
                | "h3"
                | "h4"
                | "h5"
                | "h6"
                | "section"
                | "article"
                | "header"
                | "footer"
                | "nav"
                | "main"
                | "aside"
                | "blockquote"
                | "pre"
                | "ul"
                | "ol"
                | "li"
                | "table"
                | "tr"
                | "td"
                | "th"
                | "form"
                | "fieldset"
        )
    }

    /// Check if an element is an inline element
    #[allow(dead_code, clippy::unused_self)]
    fn is_inline_element(&self, tag_name: &str) -> bool {
        matches!(
            tag_name,
            "span"
                | "a"
                | "strong"
                | "b"
                | "em"
                | "i"
                | "u"
                | "mark"
                | "small"
                | "sub"
                | "sup"
                | "code"
                | "kbd"
                | "samp"
                | "var"
                | "time"
                | "abbr"
                | "acronym"
                | "cite"
                | "q"
                | "dfn"
                | "ins"
                | "del"
        )
    }

    /// Finalize text by cleaning up excessive whitespace and newlines
    #[allow(clippy::unused_self)]
    fn finalize_text(&self, text: &str) -> String {
        let lines: Vec<&str> = text.lines().collect();
        let mut result = String::new();
        let mut last_was_empty = false;

        for line in lines {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                if !last_was_empty && !result.is_empty() {
                    result.push('\n');
                }
                last_was_empty = true;
            } else {
                if !result.is_empty() && !last_was_empty {
                    result.push('\n');
                }
                result.push_str(trimmed);
                last_was_empty = false;
            }
        }

        // Remove trailing newlines
        result.trim_end().to_string()
    }

    async fn execute_with_headless_chrome(&self, url: &str) -> Result<String, ToolError> {
        debug!("Executing with headless Chrome: {}", url);

        // Build up all Chrome arguments as Vec<String>
        let mut chrome_args: Vec<String> = vec![
            "--headless".to_string(),
            "--no-sandbox".to_string(),
            "--disable-dev-shm-usage".to_string(),
            "--disable-gpu".to_string(),
            "--disable-web-security".to_string(),
            "--disable-features=VizDisplayCompositor".to_string(),
            "--disable-extensions".to_string(),
            "--disable-plugins".to_string(),
            "--disable-images".to_string(), // Optional: disable images for faster loading
        ];
        // Add proxy if configured
        if let Some(proxy_config) = &self.tool.proxy {
            chrome_args.push(format!("--proxy-server={}", proxy_config.url));
        }
        // Convert to Vec<&OsStr> and keep both vectors alive
        let chrome_args_ref: Vec<&std::ffi::OsStr> = chrome_args
            .iter()
            .map(std::convert::AsRef::as_ref)
            .collect();
        let mut launch_options_builder = LaunchOptionsBuilder::default();
        let launch_options = launch_options_builder.args(chrome_args_ref);

        // Launch browser
        let browser =
            Browser::new(launch_options.build().map_err(|e| {
                ToolError::ExecutionFailed(format!("Failed to launch Chrome: {e}"))
            })?)
            .map_err(|e| ToolError::ExecutionFailed(format!("Failed to create browser: {e}")))?;

        // Create new tab
        let tab = browser
            .new_tab()
            .map_err(|e| ToolError::ExecutionFailed(format!("Failed to create tab: {e}")))?;

        // Set user agent if provided
        if let Some(user_agent) = &self.tool.user_agent {
            tab.set_user_agent(user_agent, None, None).map_err(|e| {
                ToolError::ExecutionFailed(format!("Failed to set user agent: {e}"))
            })?;
        }

        // Navigate to URL
        tab.navigate_to(url)
            .map_err(|e| ToolError::ExecutionFailed(format!("Failed to navigate to URL: {e}")))?;

        // Wait for page to load
        tab.wait_until_navigated().map_err(|e| {
            ToolError::ExecutionFailed(format!("Failed to wait for navigation: {e}"))
        })?;

        // Wait additional time if specified (for JavaScript-heavy sites)
        if let Some(wait_time) = self.tool.wait_time {
            tokio::time::sleep(Duration::from_millis(wait_time)).await;
        }

        // Get page content
        let html = tab
            .get_content()
            .map_err(|e| ToolError::ExecutionFailed(format!("Failed to get page content: {e}")))?;

        Ok(html)
    }

    async fn execute_with_http(&self, url: &str) -> Result<String, ToolError> {
        debug!("Executing with HTTP client: {}", url);

        // Build request
        let mut request_builder = match self.tool.method.to_uppercase().as_str() {
            "GET" => self.client.get(url),
            "POST" => self.client.post(url),
            _ => {
                return Err(ToolError::ExecutionFailed(format!(
                    "Unsupported HTTP method: {}",
                    self.tool.method
                )))
            }
        };

        // Add custom user agent
        if let Some(user_agent) = &self.tool.user_agent {
            request_builder = request_builder.header("User-Agent", user_agent);
        }

        // Add custom headers
        if let Some(headers) = &self.tool.headers {
            for (key, value) in headers {
                request_builder = request_builder.header(key, value);
            }
        }

        // Execute request with retries
        let response =
            Self::execute_with_retries(request_builder, self.tool.retries.unwrap_or(0)).await?;

        // Get response text
        let html = response
            .text()
            .await
            .map_err(|e| ToolError::ExecutionFailed(format!("Failed to read response: {e}")))?;

        Ok(html)
    }
}

#[async_trait::async_trait]
impl ToolExecutor for WebToolExecutor {
    async fn execute(&self, parameters: Value) -> Result<Value, ToolError> {
        // Validate parameters
        self.tool.base.validate_parameters(&parameters)?;

        // Substitute URL template
        let url = self.substitute_template(&self.tool.url, &parameters)?;

        // Determine execution method based on JavaScript requirement
        let use_headless_chrome = self.tool.javascript.unwrap_or(false);

        let html = if use_headless_chrome {
            self.execute_with_headless_chrome(&url).await?
        } else {
            self.execute_with_http(&url).await?
        };

        // Scrape content based on strategy
        let scraped_content = self
            .scrape_content(&html, &self.tool.scrape_strategy)
            .await?;

        // Return structured response
        let result = serde_json::json!({
            "url": url,
            "method": self.tool.method,
            "scrape_strategy": self.tool.scrape_strategy,
            "user_agent": self.tool.user_agent,
            "javascript_enabled": use_headless_chrome,
            "content": scraped_content
        });

        Ok(result)
    }
}

impl WebToolExecutor {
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
                            let delay = Duration::from_millis(100 * (2_u64.pow(attempt)));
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
                            let delay = Duration::from_millis(100 * (2_u64.pow(attempt)));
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
