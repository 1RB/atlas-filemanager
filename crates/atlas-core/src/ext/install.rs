// reason: extension install/uninstall is a one-shot user action off the gpui
// render thread; the sync-fs ban targets blocking the UI foreground.
#![allow(clippy::disallowed_methods)]
//! Install / uninstall extensions on disk. An extension is a directory under
//! [`super::extensions_dir`] containing an `extension.toml`. Installing accepts a
//! `.zip` bundle or a folder; uninstalling removes the directory.

use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use anyhow::{anyhow, Context};

use super::manifest::Manifest;
pub use super::manifest::{is_valid_extension_id, validate_extension_id};

const MAX_EXT_ENTRIES: usize = 10_000;
const MAX_EXT_BYTES: u64 = 256 * 1024 * 1024;

/// Resolve and validate the target directory for an extension ID (SEC-01).
///
/// Ensures the ID is well-formed ([a-z0-9_-]+), contains no traversal components,
/// and that `extensions_dir().join(id)` resides strictly inside `extensions_dir()`.
pub fn resolve_extension_dir(id: &str) -> anyhow::Result<PathBuf> {
    validate_extension_id(id)?;
    let base = super::extensions_dir();
    let dest = base.join(id);

    // Lexical containment checks
    if !dest.starts_with(&base) || dest == base {
        anyhow::bail!(
            "Extension path {:?} does not reside inside extensions directory {:?}",
            dest,
            base
        );
    }
    let rel = dest.strip_prefix(&base)?;
    let comps: Vec<_> = rel.components().collect();
    if comps.len() != 1 || !matches!(comps[0], std::path::Component::Normal(_)) {
        anyhow::bail!("Extension ID {:?} produces invalid path components", id);
    }

    // Canonical check if base directory already exists
    if let Ok(canon_base) = base.canonicalize() {
        if dest.exists() {
            if let Ok(canon_dest) = dest.canonicalize() {
                if !canon_dest.starts_with(&canon_base) || canon_dest == canon_base {
                    anyhow::bail!(
                        "Canonical extension path {:?} escapes extensions directory {:?}",
                        canon_dest,
                        canon_base
                    );
                }
            }
        }
    }

    Ok(dest)
}

/// Validate `extension.toml` in `dir` and return its parsed manifest.
fn read_manifest(dir: &Path) -> anyhow::Result<Manifest> {
    let text =
        std::fs::read_to_string(dir.join("extension.toml")).context("extension.toml not found")?;
    Manifest::parse(&text)
}

fn enforce_extension_policy(id: &str, src: &Path) -> anyhow::Result<()> {
    let policy = crate::enterprise::policy::load_effective_policy();
    if !policy.is_extension_allowed(id) {
        crate::enterprise::audit::record_if_enabled(
            policy.audit_enabled,
            policy.audit_log_path.as_deref(),
            &policy.audit_events,
            crate::enterprise::audit::AuditEventKind::PolicyBlockedAction,
            vec![src.display().to_string()],
            Some(id.to_string()),
            "blocked",
            Some(format!("Extension '{id}' blocked by enterprise policy")),
        );
        anyhow::bail!("Extension '{id}' is blocked by organization policy");
    }
    Ok(())
}

/// Install from a folder by copying it to `<extensions>/<id>`.
pub fn install_folder(src: &Path) -> anyhow::Result<String> {
    let manifest = read_manifest(src)?;
    enforce_extension_policy(&manifest.id, src)?;
    let dest = resolve_extension_dir(&manifest.id)?;
    copy_dir(src, &dest)?;
    Ok(manifest.id)
}

fn extract_extension_zip<R: std::io::Read + std::io::Seek>(
    archive: &mut zip::ZipArchive<R>,
    dest: &Path,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        archive.len() <= MAX_EXT_ENTRIES,
        "Extension archive has too many entries ({} > {MAX_EXT_ENTRIES})",
        archive.len()
    );

    let mut total_bytes: u64 = 0;

    for idx in 0..archive.len() {
        let entry = archive.by_index(idx)?;
        if entry.is_symlink()
            || entry
                .unix_mode()
                .is_some_and(|mode| (mode & 0o170_000) == 0o120_000)
        {
            anyhow::bail!(
                "Refusing to extract symlink from extension archive: {}",
                entry.name()
            );
        }
        if let Some(mode) = entry.unix_mode() {
            let file_type = mode & 0o170_000;
            if file_type != 0 && file_type != 0o100_000 && file_type != 0o040_000 {
                anyhow::bail!(
                    "Refusing to extract special file from extension archive: {}",
                    entry.name()
                );
            }
        }

        let Some(enclosed) = entry.enclosed_name() else {
            anyhow::bail!("Unsafe path in extension archive: {}", entry.name());
        };
        if enclosed.as_os_str().is_empty() {
            if entry.is_dir() {
                continue;
            }
            anyhow::bail!("Empty file path in extension archive: {}", entry.name());
        }
        if !enclosed
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
        {
            anyhow::bail!(
                "Unsafe path component in extension archive: {}",
                entry.name()
            );
        }

        let out_path = dest.join(enclosed);
        if entry.is_dir() {
            std::fs::create_dir_all(out_path)?;
            continue;
        }

        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let remaining = MAX_EXT_BYTES.saturating_sub(total_bytes);
        let mut out_file = std::fs::File::create(out_path)?;
        let copied = std::io::copy(&mut entry.take(remaining.saturating_add(1)), &mut out_file)?;
        if copied > remaining {
            anyhow::bail!(
                "Extension archive exceeds maximum extracted size ({MAX_EXT_BYTES} bytes)"
            );
        }
        total_bytes = total_bytes.saturating_add(copied);
    }

    Ok(())
}

/// Install from a `.zip` whose root contains `extension.toml`.
pub fn install_zip(zip_path: &Path) -> anyhow::Result<String> {
    let file = std::fs::File::open(zip_path)?;
    let mut archive = zip::ZipArchive::new(file)?;

    // Extract to a temp dir first, then validate + move into place.
    let tmp = std::env::temp_dir().join(format!("fp-ext-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&tmp)?;
    if let Err(err) = extract_extension_zip(&mut archive, &tmp) {
        std::fs::remove_dir_all(&tmp).ok();
        return Err(err).context("unzip extension");
    }

    // The manifest may be at the zip root or in a single top-level folder.
    let root = if tmp.join("extension.toml").is_file() {
        tmp.clone()
    } else {
        std::fs::read_dir(&tmp)?
            .flatten()
            .map(|e| e.path())
            .find(|p| p.join("extension.toml").is_file())
            .ok_or_else(|| anyhow!("no extension.toml in zip"))?
    };

    let manifest = read_manifest(&root)?;
    if let Err(err) = enforce_extension_policy(&manifest.id, zip_path) {
        std::fs::remove_dir_all(&tmp).ok();
        return Err(err);
    }
    let dest = resolve_extension_dir(&manifest.id)?;
    if dest.exists() {
        std::fs::remove_dir_all(&dest).ok();
    }
    copy_dir(&root, &dest)?;
    std::fs::remove_dir_all(&tmp).ok();
    Ok(manifest.id)
}

/// Remove an installed extension by id. Builtins (no on-disk dir) are a no-op.
pub fn uninstall(id: &str) -> anyhow::Result<()> {
    let dir = resolve_extension_dir(id)?;
    if dir.is_dir() {
        std::fs::remove_dir_all(&dir).context("remove extension dir")?;
    }
    Ok(())
}

/// Official bundled extensions that Atlas no longer ships. Their features
/// moved into the app (native previews, the Actions ring), so a stale copy
/// would only duplicate menu entries.
pub const RETIRED_BUNDLED: [&str; 2] = ["file-tools", "document-previews"];

/// Move retired official extensions into `extensions/.trash/`. Only folders
/// whose manifest is still the official one (same id, "Atlas Team") move; a
/// user's own extension that reused the id is left alone. Never fails startup:
/// on any error the folder stays and keeps loading exactly as before.
pub fn retire_bundled() -> Vec<String> {
    retire_in(&super::extensions_dir(), &RETIRED_BUNDLED)
}

/// Runs once per id: `.retired` records handled ids, so an extension the user
/// deliberately reinstalls afterwards (e.g. from the marketplace) stays put.
fn retire_in(base: &Path, ids: &[&str]) -> Vec<String> {
    let marker = base.join(".retired");
    let done = std::fs::read_to_string(&marker).unwrap_or_default();
    let mut handled: Vec<String> = done.lines().map(str::to_owned).collect();
    let mut retired = Vec::new();
    for id in ids {
        if handled.iter().any(|h| h == id) {
            continue;
        }
        match retire_one(base, id) {
            Ok(moved) => {
                if moved {
                    retired.push(id.to_string());
                }
                handled.push(id.to_string());
            }
            // Not recorded: retried on the next start.
            Err(error) => tracing::warn!("could not retire extension {id}: {error:#}"),
        }
    }
    if handled.len() != done.lines().count() {
        let _ = std::fs::create_dir_all(base);
        if let Err(error) = std::fs::write(
            &marker,
            handled.join(
                "
",
            ) + "
",
        ) {
            tracing::warn!("could not record retired extensions: {error}");
        }
    }
    retired
}

fn retire_one(base: &Path, id: &str) -> anyhow::Result<bool> {
    validate_extension_id(id)?;
    let dir = base.join(id);
    if !dir.is_dir() {
        return Ok(false);
    }
    let Ok(text) = std::fs::read_to_string(dir.join("extension.toml")) else {
        return Ok(false);
    };
    let official = Manifest::parse(&text)
        .is_ok_and(|manifest| manifest.id == id && manifest.author == "Atlas Team");
    if !official {
        return Ok(false);
    }
    let trash = base.join(".trash");
    std::fs::create_dir_all(&trash)?;
    let target = trash.join(format!("{id}_{}", uuid::Uuid::new_v4().simple()));
    std::fs::rename(&dir, &target).context("move retired extension to trash")?;
    Ok(true)
}

/// Write/update a manifest-only bundled extension on disk.
pub fn ensure_bundled(id: &str, manifest_toml: &str) -> anyhow::Result<()> {
    let dir = resolve_extension_dir(id)?;
    let manifest_path = dir.join("extension.toml");
    std::fs::create_dir_all(&dir)?;
    let current = std::fs::read_to_string(&manifest_path).unwrap_or_default();
    if current != manifest_toml {
        std::fs::write(&manifest_path, manifest_toml)?;
    }
    Ok(())
}

/// Seed or update one official bundled asset when its packaged bytes change.
pub fn ensure_asset(id: &str, name: &str, bytes: &[u8]) -> anyhow::Result<()> {
    let dir = resolve_extension_dir(id)?;
    let path = dir.join(name);
    let current = std::fs::read(&path).unwrap_or_default();
    if current != bytes {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, bytes)?;
    }
    Ok(())
}

/// Seed the official icon provider from the application package on first use.
/// This runs on the extension worker, preserving confined sidecar execution.
pub(crate) fn ensure_packaged_icon_provider(directory: &Path) -> anyhow::Result<()> {
    let filename = if cfg!(windows) {
        "atlas-icon-extension.exe"
    } else {
        "atlas-icon-extension"
    };
    let source = std::env::current_exe()?
        .parent()
        .context("application has no directory")?
        .join(filename);
    let target = directory.join(filename);
    if !source.is_file() && target.is_file() {
        return Ok(()); // Independently installed provider in a development build.
    }
    copy_packaged_program(&source, &target)
}

fn copy_packaged_program(source: &Path, target: &Path) -> anyhow::Result<()> {
    use sha2::{Digest as _, Sha256};
    use std::io::Write as _;
    let bytes = std::fs::read(source).context(
        "Packaged icon provider is missing; reinstall Atlas or the official icon extension",
    )?;
    if std::fs::read(target).is_ok_and(|current| Sha256::digest(&current) == Sha256::digest(&bytes))
    {
        return Ok(());
    }
    let directory = target
        .parent()
        .context("provider has no destination directory")?;
    std::fs::create_dir_all(directory)?;
    let mut staged = tempfile::NamedTempFile::new_in(directory)?;
    staged.write_all(&bytes)?;
    staged.as_file().sync_all()?;
    std::fs::set_permissions(staged.path(), std::fs::metadata(source)?.permissions())?;
    staged
        .persist(target)
        .map_err(|error| error.error)
        .context("Cannot update the icon provider; close other Atlas operations and retry")?;
    Ok(())
}

/// Seed a bundled extension and copy any bundled assets that are not already present.
pub fn ensure_bundled_with_assets(id: &str, manifest_toml: &str, src: &Path) -> anyhow::Result<()> {
    ensure_bundled(id, manifest_toml)?;
    let dir = resolve_extension_dir(id)?;
    if src.is_dir() {
        copy_dir_missing(src, &dir)?;
    }
    Ok(())
}

/// Recursively copy `src` into `dest`.
fn copy_dir(src: &Path, dest: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(dest)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let from = entry.path();
        let meta = std::fs::symlink_metadata(&from)?;
        if meta.file_type().is_symlink() {
            anyhow::bail!("Refusing to copy symlink in extension: {from:?}");
        }
        let to = dest.join(entry.file_name());
        if meta.is_dir() {
            copy_dir(&from, &to)?;
        } else {
            std::fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

fn copy_dir_missing(src: &Path, dest: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(dest)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let from = entry.path();
        let meta = std::fs::symlink_metadata(&from)?;
        if meta.file_type().is_symlink() {
            anyhow::bail!("Refusing to copy symlink in extension: {from:?}");
        }
        let to = dest.join(entry.file_name());
        if meta.is_dir() {
            copy_dir_missing(&from, &to)?;
        } else if !to.exists() {
            std::fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packaged_provider_seeds_a_clean_profile_and_replaces_an_old_build() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("packaged.exe");
        let target = directory
            .path()
            .join("fresh-profile/extensions/icon-manager/provider.exe");
        std::fs::write(&source, b"new-build").unwrap();
        copy_packaged_program(&source, &target).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new-build");
        std::fs::write(&target, b"old-build-with-a-longer-payload").unwrap();
        copy_packaged_program(&source, &target).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new-build");
        copy_packaged_program(&source, &target).unwrap();
        assert_eq!(
            std::fs::read_dir(target.parent().unwrap()).unwrap().count(),
            1
        );
    }

    #[test]
    fn retired_official_extensions_move_to_trash_and_the_rest_stay() {
        let base = tempfile::tempdir().unwrap();
        let write = |id: &str, author: &str, extra: &[(&str, &[u8])]| {
            let dir = base.path().join(id);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("extension.toml"),
                format!(
                    "id = \"{id}\"
name = \"X\"
author = \"{author}\"
kind = \"declarative\"
"
                ),
            )
            .unwrap();
            for (name, bytes) in extra {
                std::fs::write(dir.join(name), bytes).unwrap();
            }
        };
        write(
            "file-tools",
            "Atlas Team",
            &[("plugin.wasm", b" asm"), ("icon.svg", b"<svg/>")],
        );
        write("document-previews", "Someone Else", &[]);
        write("media-thumbs", "Atlas Team", &[]);
        // Broken manifest: never touched, never an error.
        std::fs::create_dir_all(base.path().join("broken")).unwrap();
        std::fs::write(base.path().join("broken/extension.toml"), "id = [").unwrap();

        let ids = ["file-tools", "document-previews", "broken", "missing"];
        assert_eq!(retire_in(base.path(), &ids), ["file-tools"]);
        assert!(!base.path().join("file-tools").exists());
        assert!(
            base.path().join("document-previews").is_dir(),
            "third-party reuse of the id stays"
        );
        assert!(base.path().join("media-thumbs").is_dir());
        assert!(base.path().join("broken").is_dir());
        let trashed: Vec<_> = std::fs::read_dir(base.path().join(".trash"))
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(trashed.len(), 1);
        assert!(trashed[0].path().join("plugin.wasm").is_file());
        // Second boot: nothing left to do.
        assert!(retire_in(base.path(), &ids).is_empty());
        // A deliberate reinstall after the migration is respected.
        write("file-tools", "Atlas Team", &[]);
        assert!(retire_in(base.path(), &ids).is_empty());
        assert!(base.path().join("file-tools").is_dir());
    }

    #[test]
    fn test_resolve_extension_dir_rejects_path_traversal() {
        let dangerous_ids = [
            "../../../.ssh",
            "../etc/passwd",
            "/absolute/path",
            "nested/../../secret",
            "extension:name",
            "ext;rm -rf",
            "..",
            ".",
            "sub/dir",
            "sub\\dir",
        ];

        for id in &dangerous_ids {
            assert!(
                resolve_extension_dir(id).is_err(),
                "Extension ID '{id}' must be rejected for path traversal or invalid characters"
            );
            assert!(
                uninstall(id).is_err(),
                "Uninstalling with ID '{id}' must be rejected"
            );
        }

        let valid_ids = ["simple-ext", "my_extension_123", "theme-dark"];
        for id in &valid_ids {
            let res = resolve_extension_dir(id);
            assert!(res.is_ok(), "Valid ID '{id}' must be accepted");
            let path = res.unwrap();
            assert!(
                path.starts_with(crate::ext::extensions_dir()),
                "Path must reside within extensions_dir"
            );
        }
    }

    #[test]
    fn install_zip_rejects_symlinks_and_traversal() {
        use std::io::Write as _;

        let dir = tempfile::tempdir().unwrap();
        let zip_path = dir.path().join("evil-symlink.zip");
        {
            let file = std::fs::File::create(&zip_path).unwrap();
            let mut zip = zip::ZipWriter::new(file);
            let opts = zip::write::SimpleFileOptions::default();
            zip.start_file("extension.toml", opts).unwrap();
            zip.write_all(b"id = \"evil\"\nname = \"Evil\"\n").unwrap();
            zip.add_symlink("link.txt", "/etc/passwd", opts).unwrap();
            zip.finish().unwrap();
        }
        assert!(install_zip(&zip_path).is_err());

        let mut traversal_buf = Vec::new();
        {
            let mut zip = zip::ZipWriter::new(std::io::Cursor::new(&mut traversal_buf));
            let opts = zip::write::SimpleFileOptions::default();
            zip.start_file("../escape.txt", opts).unwrap();
            zip.write_all(b"bad").unwrap();
            zip.finish().unwrap();
        }
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(traversal_buf)).unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        assert!(extract_extension_zip(&mut archive, &out).is_err());
    }

    #[test]
    fn copy_dir_rejects_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        let dest = dir.path().join("dest");
        std::fs::create_dir_all(&src).unwrap();
        let outside = dir.path().join("outside.txt");
        std::fs::write(&outside, b"secret").unwrap();
        let link = src.join("link.txt");
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&outside, &link).is_ok();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&outside, &link).is_ok();
        if linked {
            assert!(copy_dir(&src, &dest).is_err());
            assert!(copy_dir_missing(&src, &dest).is_err());
        }
    }
}
