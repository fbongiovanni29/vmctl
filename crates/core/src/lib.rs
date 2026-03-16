//! Shared microvm types, manifest spec, and validation helpers.

use std::collections::HashMap;

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};

pub const MICROVM_MANIFEST_MEDIA_TYPE: &str = "application/vnd.microvm.manifest.v1+json";
pub const OCI_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
pub const SIG_KEY_SIGNATURE: &str = "dev.cosignproject.cosign/signature";
pub const SIG_KEY_SIGNED_DIGEST: &str = "dev.cosignproject.cosign/signedDigest";
pub const SIG_KEY_PUBLIC_KEY: &str = "dev.cosignproject.cosign/publicKey";
pub const SIG_KEY_ALGORITHM: &str = "dev.cosignproject.cosign/algorithm";

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub registry_url: String,
}

impl AppConfig {
    pub fn new(registry_url: impl Into<String>) -> Self {
        Self {
            registry_url: registry_url.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactDescriptor {
    #[serde(rename = "mediaType")]
    pub media_type: String,
    pub digest: String,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MicrovmManifestV1 {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "mediaType")]
    pub media_type: String,
    pub name: String,
    pub version: String,
    pub arch: String,
    pub hypervisor: String,
    pub kernel: ArtifactDescriptor,
    pub rootfs: ArtifactDescriptor,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initrd: Option<ArtifactDescriptor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firmware: Option<ArtifactDescriptor>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub boot_args: Vec<String>,
}

impl MicrovmManifestV1 {
    pub fn from_json_bytes(payload: &[u8]) -> Result<Self> {
        serde_json::from_slice(payload).context("failed to parse microvm manifest JSON")
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        serde_json::to_string_pretty(self).context("failed to encode microvm manifest JSON")
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != 1 {
            bail!(
                "microvm manifest schemaVersion must be 1, got {}",
                self.schema_version
            );
        }
        if self.media_type != MICROVM_MANIFEST_MEDIA_TYPE {
            bail!(
                "microvm manifest mediaType must be {MICROVM_MANIFEST_MEDIA_TYPE}, got {}",
                self.media_type
            );
        }
        require_nonempty("name", &self.name)?;
        require_nonempty("version", &self.version)?;
        require_nonempty("arch", &self.arch)?;
        require_nonempty("hypervisor", &self.hypervisor)?;
        validate_artifact("kernel", &self.kernel)?;
        validate_artifact("rootfs", &self.rootfs)?;
        if let Some(initrd) = &self.initrd {
            validate_artifact("initrd", initrd)?;
        }
        if let Some(firmware) = &self.firmware {
            validate_artifact("firmware", firmware)?;
        }
        Ok(())
    }

    pub fn validate_against_rootfs_blob(&self, digest: &str, size: u64) -> Result<()> {
        self.validate()?;
        if self.rootfs.digest != digest {
            bail!(
                "rootfs digest {} does not match pushed artifact digest {}",
                self.rootfs.digest,
                digest
            );
        }
        if self.rootfs.size != size {
            bail!(
                "rootfs size {} does not match pushed artifact size {}",
                self.rootfs.size,
                size
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciDescriptor {
    #[serde(rename = "mediaType")]
    pub media_type: String,
    pub digest: String,
    pub size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciManifest {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "mediaType")]
    pub media_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config: Option<OciDescriptor>,
    pub layers: Vec<OciDescriptor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotations: Option<HashMap<String, String>>,
}

impl OciManifest {
    pub fn has_signature(&self) -> bool {
        let Some(annotations) = self.annotations.as_ref() else {
            return false;
        };
        annotations.contains_key(SIG_KEY_SIGNATURE)
            && annotations.contains_key(SIG_KEY_SIGNED_DIGEST)
            && annotations.contains_key(SIG_KEY_PUBLIC_KEY)
            && annotations.contains_key(SIG_KEY_ALGORITHM)
    }
}

fn require_nonempty(name: &str, value: &str) -> Result<()> {
    if value.trim().is_empty() {
        return Err(anyhow!("{name} must not be empty"));
    }
    Ok(())
}

fn validate_artifact(name: &str, artifact: &ArtifactDescriptor) -> Result<()> {
    require_nonempty(&format!("{name}.mediaType"), &artifact.media_type)?;
    if !artifact.digest.starts_with("sha256:") || artifact.digest.len() != 71 {
        bail!("{name}.digest must be a sha256:<64 hex chars> digest");
    }
    if artifact.size == 0 {
        bail!("{name}.size must be > 0");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use microvm_storage::sha256_digest;

    #[test]
    fn valid_manifest_passes_validation() {
        let payload = b"{\"schemaVersion\":1,\"mediaType\":\"application/vnd.microvm.manifest.v1+json\",\"name\":\"demo/microvm\",\"version\":\"v1\",\"arch\":\"x86_64\",\"hypervisor\":\"qemu\",\"kernel\":{\"mediaType\":\"application/vnd.microvm.kernel.v1+elf\",\"digest\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"size\":1},\"rootfs\":{\"mediaType\":\"application/vnd.microvm.rootfs.v1+img\",\"digest\":\"sha256:2222222222222222222222222222222222222222222222222222222222222222\",\"size\":2}}";
        let manifest = MicrovmManifestV1::from_json_bytes(payload).unwrap();
        assert!(manifest.validate().is_ok());
    }

    #[test]
    fn rootfs_mismatch_is_rejected() {
        let blob = b"hello";
        let digest = sha256_digest(blob);
        let manifest = MicrovmManifestV1 {
            schema_version: 1,
            media_type: MICROVM_MANIFEST_MEDIA_TYPE.to_string(),
            name: "demo/microvm".to_string(),
            version: "dev".to_string(),
            arch: "x86_64".to_string(),
            hypervisor: "qemu".to_string(),
            kernel: ArtifactDescriptor {
                media_type: "application/vnd.microvm.kernel.v1+elf".to_string(),
                digest: digest.clone(),
                size: blob.len() as u64,
                source: None,
            },
            rootfs: ArtifactDescriptor {
                media_type: "application/vnd.microvm.rootfs.v1+img".to_string(),
                digest,
                size: (blob.len() + 1) as u64,
                source: None,
            },
            initrd: None,
            firmware: None,
            boot_args: vec![],
        };
        assert!(manifest
            .validate_against_rootfs_blob(&sha256_digest(blob), blob.len() as u64)
            .is_err());
    }
}
