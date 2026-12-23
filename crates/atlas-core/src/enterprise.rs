//! Open-Core extension seam for Atlas Enterprise capabilities.
//!
//! Community builds (`neondeex/atlas-filemanager`) ship with no registered
//! [`EnterpriseBackend`], so every hook resolves immediately to permissive
//! built-in defaults with zero disk, registry, or network overhead.
//!
//! Commercial Atlas Enterprise builds register a private [`EnterpriseBackend`]
//! implementation at process startup via [`register_backend`], enabling:
//! - Centralized IT policy enforcement (Windows GPO/Intune, `/etc/atlas/policy.json`)
//! - Air-gapped Ed25519 organization licensing
//! - Managed team workspaces
//! - Tamper-evident hash-chained compliance audit logging

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static BACKEND: OnceLock<Box<dyn EnterpriseBackend>> = OnceLock::new();

/// Backend interface implemented by commercial Atlas Enterprise builds and
/// registered once at process startup via [`register_backend`].
pub trait EnterpriseBackend: Send + Sync {
    /// Resolves the effective machine/organization policy.
    fn load_effective_policy(&self) -> policy::EnterprisePolicy;

    /// Verifies an offline enterprise license, optionally checking `config_dir`.
    fn load_effective_license(&self, config_dir: Option<&Path>)
        -> license::EnterpriseLicenseStatus;

    /// Loads an IT-provisioned managed workspace definition, if present.
    fn load_effective_workspace(
        &self,
        policy_workspace_path: Option<&str>,
    ) -> Option<workspace::ManagedWorkspace>;

    /// Merges IT-provisioned managed bookmarks with existing user bookmarks.
    fn merge_bookmarks(
        &self,
        existing: &[PathBuf],
        managed: &[workspace::ManagedBookmark],
    ) -> Vec<PathBuf>;

    /// Records a compliance audit event when auditing is enabled and the event
    /// kind is permitted by policy.
    #[allow(clippy::too_many_arguments)]
    fn record_audit_if_enabled(
        &self,
        enabled: bool,
        path_override: Option<&str>,
        allowed_events: &[String],
        kind: audit::AuditEventKind,
        paths: Vec<String>,
        target: Option<String>,
        outcome: &str,
        details: Option<String>,
    );
}

/// Registers the process-wide [`EnterpriseBackend`]. Can only be called once.
pub fn register_backend(backend: Box<dyn EnterpriseBackend>) -> Result<(), &'static str> {
    BACKEND
        .set(backend)
        .map_err(|_| "enterprise backend already registered")
}

/// Returns `true` when an [`EnterpriseBackend`] has been registered.
pub fn is_enterprise_active() -> bool {
    BACKEND.get().is_some()
}

pub mod policy {
    //! Enterprise policy data model and permissive default resolver.

    use super::BACKEND;
    use serde::{Deserialize, Serialize};

    /// Effective enterprise policy governing Atlas File Manager behavior.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(default)]
    pub struct EnterprisePolicy {
        pub allow_cloud_providers: Option<Vec<String>>,
        pub allow_public_extensions: bool,
        pub allowed_extension_ids: Option<Vec<String>>,
        pub extension_registry_url: Option<String>,
        pub disable_auto_updates: bool,
        pub offline_only: bool,
        pub vault_min_passphrase_len: Option<usize>,
        pub vault_auto_lock_minutes: Option<u32>,
        pub audit_enabled: bool,
        pub audit_log_path: Option<String>,
        pub audit_events: Vec<String>,
        pub managed_workspace_path: Option<String>,
        pub locked_settings: Vec<String>,
    }

    impl Default for EnterprisePolicy {
        fn default() -> Self {
            Self {
                allow_cloud_providers: None,
                allow_public_extensions: true,
                allowed_extension_ids: None,
                extension_registry_url: None,
                disable_auto_updates: false,
                offline_only: false,
                vault_min_passphrase_len: None,
                vault_auto_lock_minutes: None,
                audit_enabled: false,
                audit_log_path: None,
                audit_events: Vec::new(),
                managed_workspace_path: None,
                locked_settings: Vec::new(),
            }
        }
    }

    impl EnterprisePolicy {
        pub fn is_cloud_provider_allowed(&self, provider: &str) -> bool {
            if self.offline_only {
                return false;
            }
            match &self.allow_cloud_providers {
                Some(list) => contains_ignore_ascii_case(list, provider),
                None => true,
            }
        }

        pub fn is_extension_allowed(&self, ext_id: &str) -> bool {
            match &self.allowed_extension_ids {
                Some(list) => contains_ignore_ascii_case(list, ext_id),
                None => self.allow_public_extensions,
            }
        }

        pub fn validate_vault_passphrase(&self, passphrase: &str) -> Result<(), String> {
            if let Some(min_len) = self.vault_min_passphrase_len {
                let actual_len = passphrase.chars().count();
                if actual_len < min_len {
                    return Err(format!(
                        "Vault passphrase must be at least {min_len} characters (got {actual_len})"
                    ));
                }
            }
            Ok(())
        }

        pub fn is_setting_locked(&self, setting_key: &str) -> bool {
            contains_ignore_ascii_case(&self.locked_settings, setting_key)
        }

        pub fn is_audit_event_enabled(&self, event_name: &str) -> bool {
            if !self.audit_enabled {
                return false;
            }
            self.audit_events.is_empty()
                || contains_ignore_ascii_case(&self.audit_events, event_name)
        }

        pub fn is_enforced(&self) -> bool {
            self.allow_cloud_providers.is_some()
                || !self.allow_public_extensions
                || self.allowed_extension_ids.is_some()
                || self
                    .extension_registry_url
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                || self.disable_auto_updates
                || self.offline_only
                || self.vault_min_passphrase_len.is_some()
                || self.vault_auto_lock_minutes.is_some()
                || self.audit_enabled
                || self
                    .audit_log_path
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                || !self.audit_events.is_empty()
                || self
                    .managed_workspace_path
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                || !self.locked_settings.is_empty()
        }
    }

    fn contains_ignore_ascii_case(list: &[String], needle: &str) -> bool {
        let needle = needle.trim();
        if needle.is_empty() {
            return false;
        }
        list.iter()
            .any(|item| item.trim().eq_ignore_ascii_case(needle))
    }

    /// Returns the effective [`EnterprisePolicy`] from the registered backend,
    /// or permissive defaults in Community builds.
    pub fn load_effective_policy() -> EnterprisePolicy {
        BACKEND
            .get()
            .map_or_else(EnterprisePolicy::default, |b| b.load_effective_policy())
    }
}

pub mod license {
    //! Offline enterprise license status types and hook.

    use super::BACKEND;
    use serde::{Deserialize, Serialize};
    use std::fmt;
    use std::path::Path;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "lowercase")]
    pub enum EnterpriseTier {
        Team,
        Enterprise,
        Site,
    }

    impl fmt::Display for EnterpriseTier {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Team => f.write_str("team"),
                Self::Enterprise => f.write_str("enterprise"),
                Self::Site => f.write_str("site"),
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct EnterpriseLicensePayload {
        pub schema_version: u32,
        pub license_id: String,
        pub organization: String,
        pub seats: u32,
        pub tier: EnterpriseTier,
        pub issued_at: String,
        pub expires_at: String,
        #[serde(default)]
        pub features: Vec<String>,
        #[serde(default)]
        pub offline_only: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum EnterpriseLicenseStatus {
        Valid(EnterpriseLicensePayload),
        Expired {
            organization: String,
            expired_at: String,
        },
        InvalidSignature,
        Malformed(String),
        Missing,
    }

    /// Loads and verifies an offline enterprise license via the registered
    /// backend, or returns [`EnterpriseLicenseStatus::Missing`] in Community builds.
    pub fn load_effective_license(config_dir: Option<&Path>) -> EnterpriseLicenseStatus {
        BACKEND.get().map_or(EnterpriseLicenseStatus::Missing, |b| {
            b.load_effective_license(config_dir)
        })
    }
}

pub mod workspace {
    //! Managed team workspace types and hook.

    use super::BACKEND;
    use serde::{Deserialize, Serialize};
    use std::path::PathBuf;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ManagedBookmark {
        pub name: String,
        pub path: String,
        #[serde(default)]
        pub icon: Option<String>,
        #[serde(default)]
        pub locked: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ManagedMount {
        pub name: String,
        pub protocol: String,
        pub target: String,
        #[serde(default)]
        pub read_only: bool,
    }

    #[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
    #[serde(default)]
    pub struct ManagedWorkspace {
        pub schema_version: u32,
        pub organization: String,
        pub workspace_name: String,
        pub managed_bookmarks: Vec<ManagedBookmark>,
        pub managed_mounts: Vec<ManagedMount>,
        pub recommended_extensions: Vec<String>,
        pub default_settings_overrides: serde_json::Map<String, serde_json::Value>,
        pub locked_bookmarks: bool,
    }

    pub fn load_effective_workspace(
        policy_workspace_path: Option<&str>,
    ) -> Option<ManagedWorkspace> {
        BACKEND
            .get()
            .and_then(|b| b.load_effective_workspace(policy_workspace_path))
    }

    pub fn merge_bookmarks(existing: &[PathBuf], managed: &[ManagedBookmark]) -> Vec<PathBuf> {
        BACKEND.get().map_or_else(
            || existing.to_vec(),
            |b| b.merge_bookmarks(existing, managed),
        )
    }
}

pub mod audit {
    //! Compliance audit event kinds and no-op Community hook.

    use super::BACKEND;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum AuditEventKind {
        CopyToRemovable,
        CopyToExternalCloud,
        PermanentDelete,
        BulkDelete,
        VaultUnlock,
        VaultExport,
        ArchiveExtract,
        LocalConvert,
        PolicyBlockedAction,
        LicenseActivated,
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_if_enabled(
        enabled: bool,
        path_override: Option<&str>,
        allowed_events: &[String],
        kind: AuditEventKind,
        paths: Vec<String>,
        target: Option<String>,
        outcome: &str,
        details: Option<String>,
    ) {
        if !enabled {
            return;
        }
        if let Some(backend) = BACKEND.get() {
            backend.record_audit_if_enabled(
                enabled,
                path_override,
                allowed_events,
                kind,
                paths,
                target,
                outcome,
                details,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn community_defaults_are_permissive_and_noop() {
        assert!(!is_enterprise_active());
        let p = policy::load_effective_policy();
        assert!(!p.is_enforced());
        assert!(p.is_cloud_provider_allowed("s3"));
        assert!(p.is_extension_allowed("any-ext"));
        assert!(p.validate_vault_passphrase("short").is_ok());
        assert_eq!(
            license::load_effective_license(None),
            license::EnterpriseLicenseStatus::Missing
        );
        assert!(workspace::load_effective_workspace(None).is_none());
        audit::record_if_enabled(
            true,
            None,
            &[],
            audit::AuditEventKind::PermanentDelete,
            vec!["/tmp/a".into()],
            None,
            "ok",
            None,
        );
    }
}
