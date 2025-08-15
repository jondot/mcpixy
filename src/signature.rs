use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use tracing::{debug, error, info};

#[derive(Error, Debug)]
pub enum SignatureError {
    #[error("Failed to read key file: {0}")]
    KeyReadError(String),
    #[error("Failed to write key file: {0}")]
    KeyWriteError(String),
    #[error("Invalid key format: {0}")]
    InvalidKeyFormat(String),
    #[error("Signature verification failed: {0}")]
    VerificationFailed(String),
    #[error("Tool not found: {0}")]
    ToolNotFound(String),
    #[error("No signature found for tool: {0}")]
    NoSignature(String),
    #[error("Failed to serialize tool data: {0}")]
    SerializationError(String),
    #[error("Key store directory not found: {0}")]
    KeyStoreNotFound(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolSignature {
    pub signature: String,
    pub signer: String,
    pub timestamp: u64,
    pub algorithm: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedKey {
    pub name: String,
    pub public_key: String,
    pub added_at: u64,
    pub description: Option<String>,
}

pub struct SignatureManager {
    key_store_path: PathBuf,
    trusted_keys: HashMap<String, VerifyingKey>,
    user_signing_key: Option<SigningKey>,
}

impl SignatureManager {
    #[allow(clippy::missing_errors_doc)]
    pub fn new() -> Result<Self, SignatureError> {
        let key_store_path = Self::get_key_store_path()?;
        let trusted_keys = Self::load_trusted_keys(&key_store_path)?;
        let user_signing_key = Self::load_user_signing_key(&key_store_path)?;

        Ok(Self {
            key_store_path,
            trusted_keys,
            user_signing_key,
        })
    }

    fn get_key_store_path() -> Result<PathBuf, SignatureError> {
        let home_dir = dirs::home_dir().ok_or_else(|| {
            SignatureError::KeyStoreNotFound("Could not find home directory".to_string())
        })?;
        let key_store_path = home_dir.join(".mcpixy").join("keys");

        // Create directory if it doesn't exist
        if !key_store_path.exists() {
            fs::create_dir_all(&key_store_path)
                .map_err(|e| SignatureError::KeyWriteError(e.to_string()))?;
        }

        Ok(key_store_path)
    }

    fn load_trusted_keys(
        key_store_path: &Path,
    ) -> Result<HashMap<String, VerifyingKey>, SignatureError> {
        let trusted_keys_file = key_store_path.join("trusted_keys.json");
        let mut trusted_keys = HashMap::new();

        if trusted_keys_file.exists() {
            let content = fs::read_to_string(&trusted_keys_file)
                .map_err(|e| SignatureError::KeyReadError(e.to_string()))?;

            let trusted_keys_list: Vec<TrustedKey> = serde_json::from_str(&content)
                .map_err(|e| SignatureError::InvalidKeyFormat(e.to_string()))?;

            for trusted_key in trusted_keys_list {
                let public_key_bytes = BASE64.decode(&trusted_key.public_key).map_err(|e| {
                    SignatureError::InvalidKeyFormat(format!("Invalid base64: {e}"))
                })?;

                if public_key_bytes.len() != 32 {
                    return Err(SignatureError::InvalidKeyFormat(
                        "Public key must be 32 bytes".to_string(),
                    ));
                }

                let public_key_array: [u8; 32] = public_key_bytes.try_into().map_err(|_| {
                    SignatureError::InvalidKeyFormat("Invalid public key length".to_string())
                })?;

                let verifying_key = VerifyingKey::from_bytes(&public_key_array).map_err(|e| {
                    SignatureError::InvalidKeyFormat(format!("Invalid public key: {e}"))
                })?;

                trusted_keys.insert(trusted_key.name, verifying_key);
            }
        }

        Ok(trusted_keys)
    }

    fn load_user_signing_key(key_store_path: &Path) -> Result<Option<SigningKey>, SignatureError> {
        let user_key_file = key_store_path.join("user_signing_key");

        if user_key_file.exists() {
            let key_bytes = fs::read(&user_key_file)
                .map_err(|e| SignatureError::KeyReadError(e.to_string()))?;

            if key_bytes.len() != 32 {
                return Err(SignatureError::InvalidKeyFormat(
                    "Signing key must be 32 bytes".to_string(),
                ));
            }

            let key_array: [u8; 32] = key_bytes.try_into().map_err(|_| {
                SignatureError::InvalidKeyFormat("Invalid signing key length".to_string())
            })?;

            let signing_key = SigningKey::from_bytes(&key_array);

            Ok(Some(signing_key))
        } else {
            Ok(None)
        }
    }

    #[allow(clippy::missing_errors_doc)]
    pub fn generate_user_key_pair(&mut self) -> Result<String, SignatureError> {
        let signing_key = SigningKey::generate(&mut rand::rngs::OsRng);
        let verifying_key = signing_key.verifying_key();

        // Save private key
        let user_key_file = self.key_store_path.join("user_signing_key");
        fs::write(&user_key_file, signing_key.to_bytes())
            .map_err(|e| SignatureError::KeyWriteError(e.to_string()))?;

        // Save public key
        let public_key_file = self.key_store_path.join("user_public_key");
        fs::write(&public_key_file, verifying_key.to_bytes())
            .map_err(|e| SignatureError::KeyWriteError(e.to_string()))?;

        self.user_signing_key = Some(signing_key);

        let public_key_b64 = BASE64.encode(verifying_key.to_bytes());
        info!(
            "Generated new user key pair. Public key: {}",
            public_key_b64
        );

        Ok(public_key_b64)
    }

    #[allow(clippy::missing_errors_doc)]
    pub fn add_trusted_key(
        &mut self,
        name: &str,
        public_key_b64: &str,
        description: Option<&str>,
    ) -> Result<(), SignatureError> {
        let public_key_bytes = BASE64
            .decode(public_key_b64)
            .map_err(|e| SignatureError::InvalidKeyFormat(format!("Invalid base64: {e}")))?;

        if public_key_bytes.len() != 32 {
            return Err(SignatureError::InvalidKeyFormat(
                "Public key must be 32 bytes".to_string(),
            ));
        }

        let public_key_array: [u8; 32] = public_key_bytes.try_into().map_err(|_| {
            SignatureError::InvalidKeyFormat("Invalid public key length".to_string())
        })?;

        let verifying_key = VerifyingKey::from_bytes(&public_key_array)
            .map_err(|e| SignatureError::InvalidKeyFormat(format!("Invalid public key: {e}")))?;

        // Add to memory
        self.trusted_keys.insert(name.to_string(), verifying_key);

        // Save to file
        self.save_trusted_keys()?;

        // Add to trusted keys list
        let trusted_keys_file = self.key_store_path.join("trusted_keys.json");
        let mut trusted_keys_list: Vec<TrustedKey> = if trusted_keys_file.exists() {
            let content = fs::read_to_string(&trusted_keys_file)
                .map_err(|e| SignatureError::KeyReadError(e.to_string()))?;
            serde_json::from_str(&content)
                .map_err(|e| SignatureError::InvalidKeyFormat(e.to_string()))?
        } else {
            Vec::new()
        };

        let new_trusted_key = TrustedKey {
            name: name.to_string(),
            public_key: public_key_b64.to_string(),
            added_at: chrono::Utc::now().timestamp().try_into().unwrap_or(0u64),
            description: description.map(str::to_string),
        };

        // Remove existing key with same name if it exists
        trusted_keys_list.retain(|k| k.name != *name);
        trusted_keys_list.push(new_trusted_key);

        let content = serde_json::to_string_pretty(&trusted_keys_list)
            .map_err(|e| SignatureError::SerializationError(e.to_string()))?;

        fs::write(&trusted_keys_file, content)
            .map_err(|e| SignatureError::KeyWriteError(e.to_string()))?;

        info!("Added trusted key: {}", name);
        Ok(())
    }

    fn save_trusted_keys(&self) -> Result<(), SignatureError> {
        let trusted_keys_file = self.key_store_path.join("trusted_keys.json");
        let mut trusted_keys_list: Vec<TrustedKey> = Vec::new();

        for (name, verifying_key) in &self.trusted_keys {
            let public_key_b64 = BASE64.encode(verifying_key.to_bytes());
            trusted_keys_list.push(TrustedKey {
                name: name.clone(),
                public_key: public_key_b64,
                added_at: chrono::Utc::now().timestamp().try_into().unwrap_or(0u64),
                description: None,
            });
        }

        let content = serde_json::to_string_pretty(&trusted_keys_list)
            .map_err(|e| SignatureError::SerializationError(e.to_string()))?;

        fs::write(&trusted_keys_file, content)
            .map_err(|e| SignatureError::KeyWriteError(e.to_string()))?;

        Ok(())
    }

    #[allow(clippy::missing_errors_doc)]
    pub fn sign_tool(
        &self,
        tool_data: &Value,
        tool_id: &str,
    ) -> Result<ToolSignature, SignatureError> {
        let signing_key = self.user_signing_key.as_ref().ok_or_else(|| {
            SignatureError::InvalidKeyFormat("No user signing key available".to_string())
        })?;

        // Create canonical representation of tool data (excluding signature field)
        let mut canonical_data = tool_data.clone();
        if let Value::Object(ref mut map) = canonical_data {
            map.remove("signature");
        }

        let data_string = serde_json::to_string(&canonical_data)
            .map_err(|e| SignatureError::SerializationError(e.to_string()))?;

        let signature = signing_key.sign(data_string.as_bytes());
        let signature_b64 = BASE64.encode(signature.to_bytes());

        let tool_signature = ToolSignature {
            signature: signature_b64,
            signer: "user".to_string(),
            timestamp: chrono::Utc::now().timestamp().try_into().unwrap_or(0u64),
            algorithm: "ed25519".to_string(),
        };

        info!("Signed tool: {}", tool_id);
        Ok(tool_signature)
    }

    #[allow(clippy::missing_errors_doc)]
    pub fn verify_tool_signature(
        &self,
        tool_data: &Value,
        tool_id: &str,
    ) -> Result<bool, SignatureError> {
        // Extract signature from tool data
        let signature_data = tool_data
            .get("signature")
            .ok_or_else(|| SignatureError::NoSignature(tool_id.to_string()))?;

        let tool_signature: ToolSignature = serde_json::from_value(signature_data.clone())
            .map_err(|e| {
                SignatureError::InvalidKeyFormat(format!("Invalid signature format: {e}"))
            })?;

        // Create canonical representation (excluding signature field)
        let mut canonical_data = tool_data.clone();
        if let Value::Object(ref mut map) = canonical_data {
            map.remove("signature");
        }

        let data_string = serde_json::to_string(&canonical_data)
            .map_err(|e| SignatureError::SerializationError(e.to_string()))?;

        // Decode signature
        let signature_bytes = BASE64.decode(&tool_signature.signature).map_err(|e| {
            SignatureError::InvalidKeyFormat(format!("Invalid signature base64: {e}"))
        })?;

        if signature_bytes.len() != 64 {
            return Err(SignatureError::InvalidKeyFormat(
                "Signature must be 64 bytes".to_string(),
            ));
        }

        let signature_array: [u8; 64] = signature_bytes.try_into().map_err(|_| {
            SignatureError::InvalidKeyFormat("Invalid signature length".to_string())
        })?;

        let signature = Signature::from_bytes(&signature_array);

        // Try to verify with user's public key first
        if let Some(user_signing_key) = &self.user_signing_key {
            let user_verifying_key = user_signing_key.verifying_key();
            if user_verifying_key
                .verify(data_string.as_bytes(), &signature)
                .is_ok()
            {
                debug!("Tool {} verified with user's key", tool_id);
                return Ok(true);
            }
        }

        // Try to verify with trusted keys
        for (key_name, verifying_key) in &self.trusted_keys {
            if verifying_key
                .verify(data_string.as_bytes(), &signature)
                .is_ok()
            {
                debug!("Tool {} verified with trusted key: {}", tool_id, key_name);
                return Ok(true);
            }
        }

        Err(SignatureError::VerificationFailed(format!(
            "No valid signature found for tool: {tool_id}",
        )))
    }

    #[must_use]
    pub const fn has_user_key(&self) -> bool {
        self.user_signing_key.is_some()
    }

    #[must_use]
    pub fn list_trusted_keys(&self) -> Vec<String> {
        self.trusted_keys.keys().cloned().collect()
    }
}
