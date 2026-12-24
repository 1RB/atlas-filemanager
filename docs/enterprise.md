# Atlas File Manager — Enterprise Deployment & Security Guide

This guide is written for IT administrators, endpoint engineers, and security teams deploying **Atlas File Manager** across managed Windows and Linux fleets, including regulated and air-gapped environments.

---

## 1. Open-Core Architecture & Licensing

Atlas follows a transparent **open-core (Red Hat-style)** distribution model:

- **Atlas Community Core (`neondeex/atlas-filemanager`, `AGPL-3.0-or-later`):** The complete native GPU-accelerated file manager, NTFS/Linux search daemon, preview engine, encrypted vaults, archive engine, local conversion pipeline, CycloneDX 1.5 SBOM generator, and an open extension seam (`atlas_core::enterprise`) are publicly auditable open source.
- **Atlas Enterprise Distribution (`neondeex/atlas-enterprise`, `LicenseRef-Atlas-Enterprise`):** Commercial governance, fleet administration, signed MSI/ADMX packages, and compliance capabilities delivered as signed official binaries for organizations:
  - Centralized IT policy enforcement (Windows GPO/ADMX, Microsoft Intune, Linux `/etc/atlas/policy.json`)
  - Air-gapped Ed25519 organization licensing (`Team`, `Enterprise`, and `Site` tiers)
  - Managed Team Workspaces (IT-provisioned bookmarks, mounts, extensions, and defaults)
  - Tamper-evident SHA-256 hash-chained compliance audit logging
  - Enterprise packaging (per-machine WiX v4 MSI, signed Linux repositories, CycloneDX 1.5 SBOMs) and Long-Term Support (LTS)

| Capability | Community (AGPL-3.0-or-later) | Atlas Enterprise |
| --- | --- | --- |
| Native file manager, search, vaults, archives | Included | Included |
| Zero telemetry / local-first execution | Included | Included |
| Per-machine MSI + Intune / GPO ADMX policy | — | Included |
| Linux fleet policy (`/etc/atlas/policy.json`) | — | Included |
| Air-gapped Ed25519 organization license | — | Included |
| Managed Team Workspaces | — | Included |
| Tamper-evident hash-chained JSONL audit log | — | Included |
| CycloneDX 1.5 SBOM & LTS release channels | Self-service | Commercial SLA |

---

## 2. Windows Silent Deployment (MSI, Intune & GPO)

### 2.1 Building the Per-Machine MSI

Atlas ships a WiX Toolset v4 definition at `packaging/windows/msi/Atlas.wxs` and an automated build script at `scripts/build-windows-msi.ps1`.

Prerequisites:
- Rust toolchain + Visual Studio Build Tools (for `stage-windows-runtime.ps1`)
- WiX Toolset v4 CLI: `dotnet tool install --global wix`
- Python 3 (for license notice verification and optional SBOM generation)

```powershell
# Build a release MSI and companion CycloneDX 1.5 SBOM
.\scripts\build-windows-msi.ps1 -Version 0.4.0 -Edition full -GenerateSbom
```

Outputs are written to `target\msi\`:
- `Atlas-0.4.0-x64.msi` — single-file, embedded-CAB, per-machine (`Scope="perMachine"`) 64-bit Windows Installer installing into `C:\Program Files\Atlas\`
- `Atlas-0.4.0-x64.sbom.cdx.json` — CycloneDX 1.5 SBOM (when `-GenerateSbom` is specified)

Key installer behaviors:
- **Stable UpgradeCode:** `{B8E7C142-4D5A-4E91-9C22-A71A50000002}` (`MajorUpgrade` handles seamless in-place upgrades and blocks accidental downgrades).
- **Windows Search Service:** Installs and starts `AtlasSearchService` (`atlas-search-service.exe`) as an automatic `LocalSystem` service for instant NTFS MFT/USN indexing, and stops/removes it cleanly on uninstall.
- **ProgramData provisioning:** Creates `C:\ProgramData\Atlas\` for machine-wide policy, license, and managed workspace files.
- **Start Menu shortcut:** Creates an All Users Start Menu shortcut using `atlas.ico`.

### 2.2 Silent `msiexec` Deployment

| Public Property | Default | Purpose |
| --- | --- | --- |
| `POLICYFILE` | *(unset)* | Copies the specified JSON file to `C:\ProgramData\Atlas\policy.json` during install |
| `LICENSEFILE` | *(unset)* | Copies the specified `.lic` file to `C:\ProgramData\Atlas\atlas-enterprise.lic` during install |
| `WORKSPACEFILE` | *(unset)* | Copies the specified JSON file to `C:\ProgramData\Atlas\managed-workspace.json` during install |
| `ADDTOPATH` | `0` | Set to `1` to append `C:\Program Files\Atlas\` to the machine `PATH` |
| `REMOVE` | *(unset)* | Pass `REMOVE=AtlasSearchServiceFeature` to omit the background NTFS search service |

```cmd
:: Standard unattended install
msiexec /i Atlas-0.4.0-x64.msi /qn /norestart

:: Unattended install with centralized policy, offline license, workspace, and CLI PATH
msiexec /i Atlas-0.4.0-x64.msi /qn /norestart ^
  POLICYFILE="\\fileserver\atlas\policy.json" ^
  LICENSEFILE="\\fileserver\atlas\atlas-enterprise.lic" ^
  WORKSPACEFILE="\\fileserver\atlas\managed-workspace.json" ^
  ADDTOPATH=1

:: Unattended install without the NTFS background search service
msiexec /i Atlas-0.4.0-x64.msi /qn /norestart REMOVE=AtlasSearchServiceFeature

:: Unattended uninstall
msiexec /x Atlas-0.4.0-x64.msi /qn /norestart
```

### 2.3 Microsoft Intune Deployment

1. **Line-of-Business (LOB) MSI** or **Win32 App (`.intunewin`):**
   - Upload `Atlas-<version>-x64.msi` (or wrap the MSI plus `policy.json`, `atlas-enterprise.lic`, and `managed-workspace.json` into a `.intunewin` package).
   - **Install command:**
     ```cmd
     msiexec /i "Atlas-0.4.0-x64.msi" /qn /norestart POLICYFILE="%~dp0policy.json" LICENSEFILE="%~dp0atlas-enterprise.lic"
     ```
   - **Install behavior:** System (per-machine).
   - **Detection rule:** MSI product code (auto-populated) or File check `C:\Program Files\Atlas\atlas.exe` with version comparison.
2. **Policy management via Intune ADMX Import:**
   - In Microsoft Intune Admin Center, navigate to **Devices → Configuration → Import ADMX**.
   - Upload `packaging/windows/admx/Atlas.admx` and `packaging/windows/admx/en-US/Atlas.adml`.
   - Create a Configuration Profile (**Templates → Imported Administrative templates**) targeting your device groups.

### 2.4 Active Directory Group Policy (GPO / ADMX)

1. Copy `packaging/windows/admx/Atlas.admx` to your AD Central Store:
   `\\<domain>\SYSVOL\<domain>\Policies\PolicyDefinitions\Atlas.admx`
2. Copy `packaging/windows/admx/en-US/Atlas.adml` to:
   `\\<domain>\SYSVOL\<domain>\Policies\PolicyDefinitions\en-US\Atlas.adml`
3. Open **Group Policy Management Editor** and configure policies under:
   **Computer Configuration → Administrative Templates → Atlas File Manager**

All ADMX policies write machine-level values under:
```text
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Atlas
```

### 2.5 Policy Precedence & Reference

Atlas resolves enterprise policy in ascending precedence order (later layers override earlier ones):

1. Built-in permissive defaults (`EnterprisePolicy::default()`)
2. Local JSON policy file:
   - Path in `ATLAS_POLICY_FILE` environment variable (if set), otherwise
   - `C:\ProgramData\Atlas\policy.json` (Windows) or `/etc/atlas/policy.json` (Linux)
3. *(Windows only)* `HKLM\SOFTWARE\Policies\Atlas` (Group Policy / Intune) — **always overrides local JSON files**

| JSON Key | Registry Value (`HKLM\SOFTWARE\Policies\Atlas`) | Type | Behavior |
| --- | --- | --- | --- |
| `allow_cloud_providers` | `AllowCloudProviders` | List / `REG_SZ` (comma/semicolon) | Allowlist of providers (e.g. `onedrive,s3,smb,sftp`). Empty list blocks all; omitted allows all. |
| `allow_public_extensions` | `AllowPublicExtensions` | Bool / `REG_DWORD` (`0`/`1`) | Permits/blocks public marketplace extensions when `allowed_extension_ids` is unset. |
| `allowed_extension_ids` | `AllowedExtensionIds` | List / `REG_SZ` | Explicit case-insensitive extension ID allowlist. |
| `extension_registry_url` | `ExtensionRegistryUrl` | String / `REG_SZ` | Internal/private extension registry URL. |
| `disable_auto_updates` | `DisableAutoUpdates` | Bool / `REG_DWORD` | Disables automatic update checks and downloads. |
| `offline_only` | `OfflineOnly` | Bool / `REG_DWORD` | Enforces air-gapped mode (blocks all cloud providers and external network features). |
| `vault_min_passphrase_len` | `VaultMinPassphraseLen` | Int / `REG_DWORD` (`1–128`) | Minimum Unicode character count required for Encrypted Vault passphrases. |
| `vault_auto_lock_minutes` | `VaultAutoLockMinutes` | Int / `REG_DWORD` (`1–1440`) | Maximum idle auto-lock timeout for Encrypted Vaults. |
| `audit_enabled` | `AuditEnabled` | Bool / `REG_DWORD` | Enables tamper-evident JSONL compliance audit logging. |
| `audit_log_path` | `AuditLogPath` | String / `REG_SZ` | Custom destination path for the JSONL audit log. |
| `audit_events` | `AuditEvents` | List / `REG_SZ` | Event kinds to log (empty = log all auditable events). |
| `managed_workspace_path` | `ManagedWorkspacePath` | String / `REG_SZ` | Path to IT-provisioned `managed-workspace.json`. |
| `locked_settings` | `LockedSettings` | List / `REG_SZ` | Preference keys locked against end-user modification (displayed as *Managed by organization* in Settings). |
| `block_removable_copy` | `BlockRemovableCopy` | Bool / `REG_DWORD` (`0`/`1`) | Blocks copying or moving files onto removable/USB media (DLP) and logs `copy_to_removable` / `policy_blocked_action`. |
| `block_external_cloud_copy` | `BlockExternalCloudCopy` | Bool / `REG_DWORD` (`0`/`1`) | Blocks uploading or pasting local files into external cloud remotes (DLP) and logs `copy_to_external_cloud` / `policy_blocked_action`. |
| `read_only_mode` | `ReadOnlyMode` | Bool / `REG_DWORD` (`0`/`1`) | Enforces fleet-wide read-only browsing (blocks file copies, moves, uploads, and deletions). |
| `siem_syslog_target` | `SiemSyslogTarget` | String / `REG_SZ` | Remote Syslog destination (e.g. `udp://siem.corp.example:514` or `tcp://siem.corp.example:6514`) for RFC 5424 / CEF event forwarding. |
| `siem_windows_event_log` | `SiemWindowsEventLog` | Bool / `REG_DWORD` (`0`/`1`) | *(Windows)* Emits compliance audit events to the Windows Event Log (`Application` / `Atlas File Manager` source). |

---

## 3. Linux Fleet Deployment

### 3.1 Signed Native Package Repositories

Atlas builds GPG-signed static repositories via `scripts/linux_repository.py`, publishing `atlas-signing-key.asc`, `signing-fingerprint.txt`, and detached signatures (`InRelease`, `Release.gpg`, `repomd.xml.asc`, `.sig`, `SHA256SUMS.asc`) across all major enterprise Linux package managers.

Organizations may point endpoints at the official Atlas repository or mirror the repository directory onto an internal HTTPS server / Artifactory / Nexus instance:

- **APT (Debian / Ubuntu):**
  ```bash
  curl -fsSL https://<repo-host>/atlas-signing-key.asc \
    | sudo gpg --dearmor -o /usr/share/keyrings/atlas-archive-keyring.gpg
  echo "deb [arch=amd64 signed-by=/usr/share/keyrings/atlas-archive-keyring.gpg] https://<repo-host>/apt stable main" \
    | sudo tee /etc/apt/sources.list.d/atlas.list
  sudo apt-get update && sudo apt-get install -y atlas-filemanager
  ```
- **DNF (RHEL / Rocky / Alma / Fedora):**
  ```ini
  # /etc/yum.repos.d/atlas.repo
  [atlas]
  name=Atlas File Manager
  baseurl=https://<repo-host>/rpm/x86_64
  enabled=1
  gpgcheck=1
  repo_gpgcheck=1
  gpgkey=https://<repo-host>/atlas-signing-key.asc
  ```
  ```bash
  sudo dnf install -y atlas-filemanager
  ```
- **Zypper (SLES / openSUSE):**
  ```bash
  sudo rpm --import https://<repo-host>/atlas-signing-key.asc
  sudo zypper addrepo --refresh --check https://<repo-host>/rpm/x86_64 atlas
  sudo zypper install -y atlas-filemanager
  ```
- **Pacman (Arch Linux):**
  ```ini
  # /etc/pacman.conf
  [atlas]
  SigLevel = Required DatabaseRequired
  Server = https://<repo-host>/pacman/$arch
  ```
  ```bash
  curl -fsSL https://<repo-host>/atlas-signing-key.asc | sudo pacman-key --add -
  sudo pacman-key --lsign-key "$(curl -fsSL https://<repo-host>/signing-fingerprint.txt)"
  sudo pacman -Sy atlas-filemanager
  ```

### 3.2 Linux Policy Enforcement (`/etc/atlas/policy.json`)

Deploy a root-owned, world-readable policy file (`0644`) via Ansible, Puppet, Salt, or Chef to `/etc/atlas/policy.json` (or specify a custom path via `ATLAS_POLICY_FILE`):

```json
{
  "allow_cloud_providers": ["smb", "sftp"],
  "allow_public_extensions": false,
  "allowed_extension_ids": ["atlas-cloud-extension", "atlas-icon-extension"],
  "disable_auto_updates": true,
  "offline_only": false,
  "vault_min_passphrase_len": 14,
  "vault_auto_lock_minutes": 15,
  "audit_enabled": true,
  "audit_log_path": "/var/log/atlas/audit.jsonl",
  "audit_events": [],
  "managed_workspace_path": "/etc/atlas/managed-workspace.json",
  "locked_settings": ["telemetry", "auto_update"],
  "block_removable_copy": true,
  "block_external_cloud_copy": true,
  "read_only_mode": false,
  "siem_syslog_target": "udp://siem.corp.example:514",
  "siem_windows_event_log": false
}
```

```bash
sudo install -d -m 0755 /etc/atlas
sudo install -m 0644 -o root -g root policy.json /etc/atlas/policy.json
```

---

## 4. Air-Gapped Ed25519 Organization Licensing

Atlas Enterprise licenses require **zero internet access** and perform **zero phone-home checks**. Each `atlas-enterprise.lic` file is a self-contained JSON envelope (`SignedEnterpriseLicense`) carrying:
- `payload_b64`: Base64-encoded UTF-8 JSON `EnterpriseLicensePayload` (`schema_version`, `license_id`, `organization`, `seats`, `tier`, `issued_at`, `expires_at`, `features`, `offline_only`)
- `signature_b64`: Base64-encoded 64-byte Ed25519 signature over the exact decoded payload bytes
- `key_id`: Signing key identifier (default `atlas-ent-2026-v1`)

### 4.1 License Discovery Order

Atlas searches for `atlas-enterprise.lic` in the following order and verifies the first file found:
1. Path in `ATLAS_ENTERPRISE_LICENSE` environment variable (if set)
2. System-wide location:
   - Windows: `C:\ProgramData\Atlas\atlas-enterprise.lic`
   - Linux / Unix: `/etc/atlas/atlas-enterprise.lic`
3. User configuration directory: `<user_config_dir>/atlas-enterprise.lic`

The verification Ed25519 public key (32 bytes, 64 hex characters) is embedded at build time via `ATLAS_ENTERPRISE_PUBKEY_HEX` for Enterprise release builds, or supplied via the `ATLAS_ENTERPRISE_PUBKEY_HEX` environment variable for internal/custom builds.

### 4.2 Issuing and Verifying Licenses (`atlas-license-keygen`)

Build or run the `atlas-license-keygen` administrative CLI from `crates/atlas-enterprise`:

```bash
# 1. Generate a fresh Ed25519 PKCS#8 private key and 32-byte hex public key
cargo run -p atlas-enterprise --bin atlas-license-keygen -- init-keys \
  --out-priv keys/enterprise-signing.pkcs8 \
  --out-pub-hex keys/enterprise-pubkey.hex

# 2. Sign an offline organization license (valid for 365 days)
cargo run -p atlas-enterprise --bin atlas-license-keygen -- sign \
  --priv keys/enterprise-signing.pkcs8 \
  --org "Acme Aerospace Corp" \
  --seats 500 \
  --tier enterprise \
  --days 365 \
  --features policy,audit,managed_workspaces,lts \
  --out atlas-enterprise.lic

# 3. Verify the signed license offline against the public key
cargo run -p atlas-enterprise --bin atlas-license-keygen -- verify \
  --pub-hex keys/enterprise-pubkey.hex \
  --license atlas-enterprise.lic
```

Supported tiers: `team`, `enterprise`, `site`. Keep the `.pkcs8` private key in an offline HSM or air-gapped vault; never distribute private keys to endpoints.

---

## 5. Managed Team Workspaces (`managed-workspace.json`)

Managed Team Workspaces let IT teams provision standardized sidebar bookmarks, corporate NAS/cloud mounts (`smb`, `sftp`, `s3`, `webdav`, `onedrive`, `local`), recommended extensions, and default setting overrides. Existing user bookmarks are preserved and merged non-destructively after managed bookmarks.

### Search Precedence

1. `ATLAS_MANAGED_WORKSPACE` environment variable
2. `managed_workspace_path` from effective `EnterprisePolicy` (GPO/Intune or `policy.json`)
3. Platform default:
   - Windows: `C:\ProgramData\Atlas\managed-workspace.json`
   - Linux / Unix: `/etc/atlas/managed-workspace.json`

### Example `managed-workspace.json`

```json
{
  "schema_version": 1,
  "organization": "Acme Aerospace Corp",
  "workspace_name": "Engineering Workstation",
  "locked_bookmarks": true,
  "managed_bookmarks": [
    {
      "name": "Engineering Shares",
      "path": "\\\\nas01.corp.example\\engineering",
      "icon": "server",
      "locked": true
    },
    {
      "name": "Release Artifacts",
      "path": "\\\\nas01.corp.example\\releases",
      "locked": true
    }
  ],
  "managed_mounts": [
    {
      "name": "CAD Archive",
      "protocol": "smb",
      "target": "smb://nas01.corp.example/cad-archive",
      "read_only": true
    },
    {
      "name": "Build S3 Bucket",
      "protocol": "s3",
      "target": "s3://acme-internal-builds",
      "read_only": false
    }
  ],
  "recommended_extensions": [
    "atlas-cloud-extension",
    "atlas-icon-extension"
  ],
  "default_settings_overrides": {
    "show_hidden_files": true,
    "confirm_permanent_delete": true
  }
}
```

---

## 6. Tamper-Evident Compliance Audit Log

When `audit_enabled` is `true` in `EnterprisePolicy`, Atlas writes append-only **JSON Lines (JSONL)** records to `audit_log_path` with cryptographic hash chaining:

- Every record contains `timestamp` (UTC RFC 3339 millisecond precision), `user`, `hostname`, `pid`, `kind`, `paths`, `target`, `outcome`, `details`, `prev_hash`, and `event_hash`.
- The first entry in each log file chains from the 64-zero genesis hash (`0000...0000`).
- Each subsequent entry sets `prev_hash` to the previous entry's `event_hash` and computes `event_hash = SHA-256(canonical_json_payload)`.
- Automatic size-based rotation triggers at **10 MiB** (`DEFAULT_MAX_BYTES`), retaining up to **5 rotated archives** (`audit.jsonl.1` through `audit.jsonl.5`).

### Auditable Event Kinds (`AuditEventKind`)

| Event Identifier | Trigger |
| --- | --- |
| `copy_to_removable` | Files copied to removable/USB media |
| `copy_to_external_cloud` | Files transferred to an external cloud/remote target |
| `permanent_delete` | Bypass-trash permanent deletion |
| `bulk_delete` | Multi-item deletion exceeding bulk threshold |
| `vault_unlock` | Encrypted Vault unlocked |
| `vault_export` | Data exported from an Encrypted Vault |
| `archive_extract` | Archive extracted to filesystem |
| `local_convert` | Local document/media conversion executed |
| `policy_blocked_action` | Action denied by `EnterprisePolicy` |
| `license_activated` | Enterprise license loaded/verified |

### Chain Verification & SIEM Integration

Any insertion, deletion, reordering, or single-byte modification breaks the SHA-256 chain. Verify logs programmatically with `atlas_enterprise::audit::verify_audit_chain(path)` (which returns the verified record count or reports the exact line number where chain integrity failed), or directly from the command line on any endpoint:

```bash
# Inspect effective license, policy source, DLP controls, SIEM sinks, and workspace summary
atlas --enterprise-status

# Verify tamper-evident SHA-256 hash chain integrity for an audit log file
atlas --verify-audit /var/log/atlas/audit.jsonl
```

#### Native CEF / Syslog & Windows Event Log Forwarding

In addition to local JSONL tailing (Splunk Universal Forwarder, Azure Monitor Agent / Microsoft Sentinel, Elastic Filebeat, Fluent Bit, Wazuh), Atlas Enterprise natively forwards every recorded audit event in real time when configured in `EnterprisePolicy`:

- **CEF over Syslog (`siem_syslog_target`):** Emits Common Event Format (CEF) messages over UDP/TCP Syslog (RFC 5424) directly to your SIEM collector (`udp://host:514` or `tcp://host:514`).
- **Windows Event Log (`siem_windows_event_log`):** Writes structured audit records directly into the Windows Event Log for native ingestion by Windows Event Forwarding (WEF) and Microsoft Sentinel.

### In-App Enterprise Status Panel (Settings)

On Enterprise-activated endpoints, opening **Settings** (`Ctrl+,`) displays an **Enterprise / Organization** status card (both at the top of Settings and under **About**) summarizing:

- **Organization & License:** Organization name, license status (`Valid`, `Expired`, etc.), tier, seat count, and expiration date with days remaining (highlighted in warning amber when expiring soon).
- **Policy Governance:** Active policy source (`Windows GPO`, `/etc/atlas/policy.json`, etc.), enforced policy badges (`read_only_mode`, `block_removable_copy`, `block_external_cloud_copy`, `offline_only`, etc.), and a *Managed by organization* badge on any setting key listed in `locked_settings`.
- **Audit & SIEM:** Local JSONL audit log status/path and active SIEM forwarding targets (`Syslog`, `Windows Event Log`).
- **Managed Workspace:** Organization workspace name and provisioned managed bookmark / managed mount counts (with read-only mounts labeled `(RO)` and write/delete operations blocked automatically).

In Community builds (`neondeex/atlas-filemanager`), the Enterprise status card and policy lock badges are never rendered.

---

## 7. CycloneDX 1.5 SBOM Generation

Atlas includes a zero-dependency Python 3 SBOM generator (`scripts/generate-sbom.py`) that converts the release-verified `legal/dependency-inventory.json` into a **CycloneDX 1.5 JSON** Software Bill of Materials.

### Usage

```bash
# Desktop release SBOM (excludes web-* website dependencies)
python scripts/generate-sbom.py \
  --version 0.4.0 \
  --scope desktop \
  --output target/sbom/atlas-0.4.0-desktop.cdx.json

# Complete repository SBOM (includes Cargo crates, bundled resources, and npm web packages)
python scripts/generate-sbom.py \
  --version 0.4.0 \
  --scope all \
  --output target/sbom/atlas-0.4.0-all.cdx.json

# Reproducible build with fixed UTC timestamp
python scripts/generate-sbom.py \
  --version 0.4.0 \
  --scope desktop \
  --timestamp 2026-12-23T00:00:00Z \
  --output target/sbom/atlas-0.4.0-desktop.cdx.json
```

Each generated CycloneDX 1.5 document includes:
- Valid `bomFormat: "CycloneDX"`, `specVersion: "1.5"`, deterministic `serialNumber` (`urn:uuid:...`), and `metadata` (`timestamp`, generator tool, and root `Atlas File Manager` application component with `AGPL-3.0-or-later`)
- Package URLs (`purl`) for every component (`pkg:cargo/...`, `pkg:npm/...`, or `pkg:generic/...`)
- SPDX license expressions (falling back to literal license names when upstream metadata is non-SPDX)
- Component `scope` (`required` vs `optional`) and custom properties (`atlas:ecosystem`, `atlas:scope`)
- Deterministic SHA-256 summary printed to stdout for release attestation and ingestion into OWASP Dependency-Track, Grype, or Trivy

Run the SBOM unit test suite to verify generator integrity against `legal/dependency-inventory.json`:

```bash
python -m unittest scripts/tests/test_generate_sbom.py
```
