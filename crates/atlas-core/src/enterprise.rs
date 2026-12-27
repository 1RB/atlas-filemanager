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

    /// Records a compliance audit event using the full [`policy::EnterprisePolicy`]
    /// so commercial backends can also forward to configured SIEM sinks.
    fn record_audit_for_policy(
        &self,
        policy: &policy::EnterprisePolicy,
        kind: audit::AuditEventKind,
        paths: Vec<String>,
        target: Option<String>,
        outcome: &str,
        details: Option<String>,
    ) {
        self.record_audit_if_enabled(
            policy.audit_enabled,
            policy.audit_log_path.as_deref(),
            &policy.audit_events,
            kind,
            paths,
            target,
            outcome,
            details,
        );
    }

    /// Evaluates DLP and read-only transfer controls for a transfer destination.
    fn evaluate_transfer(
        &self,
        _policy: &policy::EnterprisePolicy,
        _dest: &Path,
        _is_cloud: bool,
        _read_only_mounts: &[PathBuf],
    ) -> dlp::DlpDecision {
        dlp::DlpDecision::Allow
    }

    /// Returns `true` when `path` resides under any configured read-only mount.
    fn is_under_read_only_mount(&self, _path: &Path, _read_only_mounts: &[PathBuf]) -> bool {
        false
    }

    /// Collects an enterprise diagnostics status summary for CLI/UI display.
    fn collect_status_summary(
        &self,
        _config_dir: Option<&Path>,
    ) -> Option<diagnostics::EnterpriseStatusSummary> {
        None
    }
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
        #[serde(default)]
        pub block_removable_copy: bool,
        #[serde(default)]
        pub block_external_cloud_copy: bool,
        #[serde(default)]
        pub read_only_mode: bool,
        #[serde(default)]
        pub siem_syslog_target: Option<String>,
        #[serde(default)]
        pub siem_windows_event_log: bool,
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
                block_removable_copy: false,
                block_external_cloud_copy: false,
                read_only_mode: false,
                siem_syslog_target: None,
                siem_windows_event_log: false,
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
                || self.block_removable_copy
                || self.block_external_cloud_copy
                || self.read_only_mode
                || self
                    .siem_syslog_target
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                || self.siem_windows_event_log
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

    pub fn record_if_enabled_for_policy(
        policy: &super::policy::EnterprisePolicy,
        kind: AuditEventKind,
        paths: Vec<String>,
        target: Option<String>,
        outcome: &str,
        details: Option<String>,
    ) {
        if !policy.audit_enabled {
            return;
        }
        if let Some(backend) = BACKEND.get() {
            backend.record_audit_for_policy(policy, kind, paths, target, outcome, details);
        }
    }
}

pub mod dlp {
    //! Data Loss Prevention (DLP) and read-only mount evaluation hooks.

    use super::BACKEND;
    use std::path::{Path, PathBuf};

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum DlpDecision {
        Allow,
        AllowWithAudit {
            kind: super::audit::AuditEventKind,
        },
        Block {
            kind: super::audit::AuditEventKind,
            reason: String,
        },
    }

    /// Evaluates DLP and read-only policies for a transfer to `dest`.
    /// Always returns [`DlpDecision::Allow`] in Community builds.
    pub fn evaluate_transfer(
        policy: &super::policy::EnterprisePolicy,
        dest: &Path,
        is_cloud: bool,
        read_only_mounts: &[PathBuf],
    ) -> DlpDecision {
        BACKEND.get().map_or(DlpDecision::Allow, |b| {
            b.evaluate_transfer(policy, dest, is_cloud, read_only_mounts)
        })
    }

    /// Returns `true` if `path` resides under any read-only managed mount.
    /// Always returns `false` in Community builds.
    pub fn is_under_read_only_mount(path: &Path, read_only_mounts: &[PathBuf]) -> bool {
        BACKEND
            .get()
            .is_some_and(|b| b.is_under_read_only_mount(path, read_only_mounts))
    }
}

pub mod diagnostics {
    //! Enterprise diagnostics status summary types and hook.

    use super::BACKEND;
    use serde::{Deserialize, Serialize};
    use std::path::Path;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct EnterpriseStatusSummary {
        pub edition: String,
        pub license_status: String,
        pub organization: Option<String>,
        pub tier: Option<String>,
        pub seats: Option<u32>,
        pub expires_at: Option<String>,
        pub days_remaining: Option<i64>,
        pub expiring_soon: bool,
        pub policy_source: String,
        pub enforced_policies: Vec<String>,
        pub read_only_mode: bool,
        pub audit_enabled: bool,
        pub audit_log_path: Option<String>,
        pub siem_syslog_target: Option<String>,
        pub siem_windows_event_log: bool,
        pub workspace_organization: Option<String>,
        pub managed_bookmark_count: usize,
        pub managed_mount_count: usize,
    }

    /// Collects the effective enterprise status summary from the registered
    /// backend, or returns `None` in Community builds.
    pub fn collect_status_summary(config_dir: Option<&Path>) -> Option<EnterpriseStatusSummary> {
        BACKEND
            .get()
            .and_then(|b| b.collect_status_summary(config_dir))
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
        assert_eq!(
            dlp::evaluate_transfer(&p, Path::new("/tmp"), false, &[]),
            dlp::DlpDecision::Allow
        );
        assert_eq!(
            dlp::evaluate_transfer(&p, Path::new("/tmp"), true, &[]),
            dlp::DlpDecision::Allow
        );
        assert!(!dlp::is_under_read_only_mount(
            Path::new("/tmp/file"),
            &[PathBuf::from("/tmp")]
        ));
        assert!(diagnostics::collect_status_summary(None).is_none());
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
        audit::record_if_enabled_for_policy(
            &p,
            audit::AuditEventKind::CopyToRemovable,
            vec!["/tmp/a".into()],
            Some("/mnt/usb".into()),
            "allowed",
            None,
        );
    }

    #[test]
    fn enterprise_policy_new_fields_default_and_enforce() {
        let p: policy::EnterprisePolicy = serde_json::from_str("{}").unwrap();
        assert!(!p.is_enforced());
        assert!(!p.block_removable_copy);
        assert!(!p.block_external_cloud_copy);
        assert!(!p.read_only_mode);
        assert!(p.siem_syslog_target.is_none());
        assert!(!p.siem_windows_event_log);

        let mut p1 = policy::EnterprisePolicy::default();
        p1.block_removable_copy = true;
        assert!(p1.is_enforced());

        let mut p2 = policy::EnterprisePolicy::default();
        p2.block_external_cloud_copy = true;
        assert!(p2.is_enforced());

        let mut p3 = policy::EnterprisePolicy::default();
        p3.read_only_mode = true;
        assert!(p3.is_enforced());

        let mut p4 = policy::EnterprisePolicy::default();
        p4.siem_syslog_target = Some("udp://siem.corp:514".into());
        assert!(p4.is_enforced());

        let mut p5 = policy::EnterprisePolicy::default();
        p5.siem_windows_event_log = true;
        assert!(p5.is_enforced());
    }
}
