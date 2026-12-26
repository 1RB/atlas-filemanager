//! Remote marketplace client — fetches the R2 registry and downloads extension
//! zips for installation. The actual install step delegates to `ext::install`.

use anyhow::{ensure, Result};
use atlas_model::ext_model::{RemoteRegistry, ToolSpec};
use sha2::{Digest, Sha256};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

const REGISTRY_BASE: &str = "https://pub-89dd9e8d0b06444ca2f59e0dc245dbc9.r2.dev";
const MAX_ZIP_DOWNLOAD_BYTES: u64 = 256 * 1024 * 1024;
const MAX_ICON_DOWNLOAD_BYTES: u64 = 10 * 1024 * 1024;
const MAX_TOOL_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;
const MAX_TOOL_EXTRACT_BYTES: u64 = 512 * 1024 * 1024;

/// Download the remote catalogue from `{REGISTRY_BASE}/registry.json`.
pub async fn fetch_registry() -> Result<RemoteRegistry> {
    let url = format!("{REGISTRY_BASE}/registry.json");
    let registry: RemoteRegistry = reqwest::get(&url).await?.error_for_status()?.json().await?;
    Ok(registry)
}

async fn download_https_bytes(url: &str, max_bytes: u64) -> Result<Vec<u8>> {
    ensure!(
        url.starts_with("https://"),
        "refusing non-HTTPS download URL: {url}"
    );
    let parsed = reqwest::Url::parse(url)?;
    ensure!(
        parsed.scheme() == "https",
        "refusing non-HTTPS download URL: {url}"
    );

    let mut response = reqwest::get(parsed).await?.error_for_status()?;
    ensure!(
        response.url().scheme() == "https" && response.url().as_str().starts_with("https://"),
        "download redirected to non-HTTPS URL: {}",
        response.url()
    );
    if let Some(len) = response.content_length() {
        ensure!(
            len <= max_bytes,
            "download exceeds maximum allowed size ({len} > {max_bytes} bytes)"
        );
    }

    let initial_cap = response
        .content_length()
        .map_or(0, |len| len.min(1024 * 1024) as usize);
    let mut out = Vec::with_capacity(initial_cap);
    while let Some(chunk) = response.chunk().await? {
        let new_len = (out.len() as u64).saturating_add(chunk.len() as u64);
        ensure!(
            new_len <= max_bytes,
            "download exceeded maximum allowed size ({max_bytes} bytes)"
        );
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Download a zip from `download_url` to a temporary file, returning the path.
/// The caller is responsible for deleting the file after installation.
pub async fn download_zip(download_url: &str, expected_sha256: &str) -> Result<PathBuf> {
    ensure!(
        !expected_sha256.is_empty(),
        "extension has no SHA-256 digest"
    );
    let bytes = download_https_bytes(download_url, MAX_ZIP_DOWNLOAD_BYTES).await?;
    verify_sha256(&bytes, expected_sha256)?;

    let mut tmp = tempfile::NamedTempFile::new()?;
    tmp.write_all(&bytes)?;

    // Persist so the path outlives this scope; caller installs then can clean up.
    let (_, path) = tmp.keep()?;
    Ok(path)
}

/// Download an icon from `url` to `dest`.
pub async fn download_icon(url: &str, dest: &std::path::Path) -> Result<()> {
    let bytes = download_https_bytes(url, MAX_ICON_DOWNLOAD_BYTES).await?;
    let mut file = std::fs::File::create(dest)?;
    file.write_all(&bytes)?;
    Ok(())
}

fn validate_relative_path(raw: &str) -> Result<PathBuf> {
    ensure!(
        !raw.is_empty() && !raw.contains(':') && !raw.starts_with(['/', '\\']),
        "unsafe relative path: {raw}"
    );
    let mut clean = PathBuf::new();
    for comp in Path::new(raw).components() {
        match comp {
            std::path::Component::Normal(part) => clean.push(part),
            std::path::Component::CurDir => {}
            std::path::Component::Prefix(_)
            | std::path::Component::RootDir
            | std::path::Component::ParentDir => {
                anyhow::bail!("unsafe path component in: {raw}");
            }
        }
    }
    ensure!(!clean.as_os_str().is_empty(), "empty relative path: {raw}");
    Ok(clean)
}

fn resolve_tool_dest(provider_dir: &Path, tool_path: &str) -> Result<PathBuf> {
    let rel = validate_relative_path(tool_path)?;
    if let Ok(meta) = std::fs::symlink_metadata(provider_dir) {
        ensure!(
            !meta.file_type().is_symlink(),
            "provider directory must not be a symlink"
        );
    }
    std::fs::create_dir_all(provider_dir)?;
    let canon_provider = provider_dir.canonicalize()?;

    let mut cur = provider_dir.to_path_buf();
    if let Some(parent_rel) = rel.parent() {
        for comp in parent_rel.components() {
            if let std::path::Component::Normal(part) = comp {
                cur.push(part);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        ensure!(
                            meta.is_dir() && !meta.file_type().is_symlink(),
                            "tool directory component is a symlink or non-directory"
                        );
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        std::fs::create_dir(&cur)?;
                    }
                    Err(err) => return Err(err.into()),
                }
            }
        }
    }
    let canon_parent = cur.canonicalize()?;
    ensure!(
        canon_parent.starts_with(&canon_provider),
        "tool destination escapes provider directory"
    );

    let file_name = rel
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("tool path missing filename: {tool_path}"))?;
    let dest = cur.join(file_name);
    if let Ok(meta) = std::fs::symlink_metadata(&dest) {
        ensure!(
            !meta.file_type().is_symlink(),
            "refusing to overwrite symlink at tool destination"
        );
    }
    Ok(dest)
}

pub async fn install_tool(provider_dir: PathBuf, tool: ToolSpec) -> Result<PathBuf> {
    if !tool.archive_root.is_empty() {
        return super::tool_package::install(
            provider_dir,
            tool,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            |_| {},
        )
        .await;
    }
    validate_relative_path(&tool.path)?;
    ensure!(
        !tool.sha256.is_empty(),
        "tool {} has no SHA-256 digest",
        tool.name
    );
    let bytes = download_https_bytes(&tool.download_url, MAX_TOOL_DOWNLOAD_BYTES).await?;
    verify_sha256(&bytes, &tool.sha256)?;
    let dest = resolve_tool_dest(&provider_dir, &tool.path)?;
    match tool.archive_format.as_str() {
        "zip" => extract_zip_file(&bytes, &tool.archive_path, &dest)?,
        "tgz" => extract_tgz_file(&bytes, &tool.archive_path, &dest)?,
        #[cfg(feature = "sevenz")]
        "7z" => extract_7z_file(&bytes, &tool.archive_path, &dest)?,
        other => anyhow::bail!("unsupported tool archive format: {other}"),
    }
    Ok(dest)
}

fn verify_sha256(bytes: &[u8], expected: &str) -> Result<()> {
    let actual = format!("{:x}", Sha256::digest(bytes));
    ensure!(
        actual.eq_ignore_ascii_case(expected.trim()),
        "SHA-256 mismatch: expected {expected}, got {actual}"
    );
    Ok(())
}

fn extract_zip_file(bytes: &[u8], archive_path: &str, dest: &Path) -> Result<()> {
    let reader = std::io::Cursor::new(bytes);
    let mut archive = zip::ZipArchive::new(reader)?;
    let mut copied = 0usize;
    let mut total_bytes: u64 = 0;
    for idx in 0..archive.len() {
        let file = archive.by_index(idx)?;
        if file.is_symlink()
            || file.unix_mode().is_some_and(|mode| {
                let ftype = mode & 0o170_000;
                ftype != 0 && ftype != 0o100_000 && ftype != 0o040_000
            })
        {
            anyhow::bail!(
                "refusing symlink or special entry in tool zip: {}",
                file.name()
            );
        }
        if file.is_dir() {
            continue;
        }
        if let Some(out_path) = sibling_dest(file.name(), archive_path, dest) {
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let remaining = MAX_TOOL_EXTRACT_BYTES.saturating_sub(total_bytes);
            let mut out = std::fs::File::create(out_path)?;
            let n = std::io::copy(&mut file.take(remaining.saturating_add(1)), &mut out)?;
            if n > remaining {
                anyhow::bail!(
                    "tool zip exceeds maximum extracted size ({MAX_TOOL_EXTRACT_BYTES} bytes)"
                );
            }
            total_bytes = total_bytes.saturating_add(n);
            copied += 1;
        }
    }
    if copied == 0 {
        anyhow::bail!("tool file not found in zip: {archive_path}");
    }
    Ok(())
}

fn extract_tgz_file(bytes: &[u8], archive_path: &str, dest: &Path) -> Result<()> {
    let decoder = flate2::read::GzDecoder::new(std::io::Cursor::new(bytes));
    let mut archive = tar::Archive::new(decoder);
    let mut copied = 0usize;
    let mut total_bytes: u64 = 0;
    for entry in archive.entries()? {
        let entry = entry?;
        let kind = entry.header().entry_type();
        ensure!(
            kind.is_file() || kind.is_dir(),
            "refusing symlink, hardlink, or special entry in tool tgz"
        );
        if kind.is_dir() {
            continue;
        }
        let path = entry.path()?.to_string_lossy().replace('\\', "/");
        if let Some(out_path) = sibling_dest(&path, archive_path, dest) {
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let remaining = MAX_TOOL_EXTRACT_BYTES.saturating_sub(total_bytes);
            let mut out = std::fs::File::create(out_path)?;
            let n = std::io::copy(&mut entry.take(remaining.saturating_add(1)), &mut out)?;
            if n > remaining {
                anyhow::bail!(
                    "tool tgz exceeds maximum extracted size ({MAX_TOOL_EXTRACT_BYTES} bytes)"
                );
            }
            total_bytes = total_bytes.saturating_add(n);
            copied += 1;
        }
    }
    if copied == 0 {
        anyhow::bail!("tool file not found in tgz: {archive_path}");
    }
    Ok(())
}

#[cfg(feature = "sevenz")]
fn extract_7z_file(bytes: &[u8], archive_path: &str, dest: &Path) -> Result<()> {
    let reader = std::io::Cursor::new(bytes);
    let mut archive = sevenz_rust2::ArchiveReader::new(reader, sevenz_rust2::Password::empty())?;
    let mut copied = 0usize;
    let mut target_seen = false;
    let extract_result = archive.for_each_entries(|entry, reader| {
        if entry.is_directory() {
            return Ok(true);
        }
        if let Some(out_path) = sibling_dest(entry.name(), archive_path, dest) {
            target_seen |= out_path == dest;
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent).map_err(sevenz_rust2::Error::from)?;
            }
            let mut out = std::fs::File::create(out_path).map_err(sevenz_rust2::Error::from)?;
            std::io::copy(reader, &mut out).map_err(sevenz_rust2::Error::from)?;
            copied += 1;
        }
        Ok(true)
    });
    if let Err(err) = extract_result {
        if !target_seen || !dest.is_file() {
            return Err(err.into());
        }
    }
    if copied == 0 && (!target_seen || !dest.is_file()) {
        anyhow::bail!("tool file not found in 7z: {archive_path}");
    }
    Ok(())
}

fn archive_entry_matches(entry: &str, wanted: &str) -> bool {
    let entry = entry.replace('\\', "/");
    let wanted = wanted.replace('\\', "/");
    entry == wanted || entry.ends_with(&format!("/{wanted}"))
}

fn sibling_dest(entry: &str, wanted: &str, dest: &Path) -> Option<PathBuf> {
    let entry = entry.replace('\\', "/");
    let wanted = wanted.replace('\\', "/");
    let wanted_dir = wanted.rsplit_once('/').map_or("", |(dir, _)| dir);
    if wanted_dir.is_empty() {
        return archive_entry_matches(&entry, &wanted).then(|| dest.to_path_buf());
    }
    let marker = format!("{wanted_dir}/");
    let pos = if entry.starts_with(&marker) {
        0
    } else {
        entry.find(&format!("/{marker}"))? + 1
    };
    let relative = entry[pos + marker.len()..].trim();
    if relative.is_empty() || relative.contains(':') || relative.starts_with(['/', '\\']) {
        return None;
    }
    let mut clean_rel = PathBuf::new();
    for comp in Path::new(relative).components() {
        match comp {
            std::path::Component::Normal(part) => clean_rel.push(part),
            std::path::Component::CurDir => {}
            std::path::Component::Prefix(_)
            | std::path::Component::RootDir
            | std::path::Component::ParentDir => return None,
        }
    }
    if clean_rel.as_os_str().is_empty() {
        return None;
    }
    Some(dest.parent()?.join(clean_rel))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_sha256_before_installing() {
        let digest = format!("{:x}", Sha256::digest(b"atlas"));
        assert!(verify_sha256(b"atlas", &digest.to_uppercase()).is_ok());
        assert!(verify_sha256(b"tampered", &digest).is_err());
    }

    #[test]
    fn archive_entry_matches_nested_tool_path() {
        assert!(archive_entry_matches(
            "poppler-26.02.0/Library/bin/pdftoppm.exe",
            "Library/bin/pdftoppm.exe"
        ));
        assert!(archive_entry_matches("bin/pdfium.dll", "bin/pdfium.dll"));
    }

    #[test]
    fn sibling_dest_extracts_whole_tool_directory() {
        let dest = Path::new("tools/windows-x64/poppler/bin/pdftoppm.exe");
        assert_eq!(
            sibling_dest(
                "poppler-26.02.0/Library/bin/lcms2.dll",
                "Library/bin/pdftoppm.exe",
                dest
            )
            .unwrap(),
            PathBuf::from("tools/windows-x64/poppler/bin/lcms2.dll")
        );
    }

    #[test]
    fn sibling_dest_rejects_traversal_and_absolute_paths() {
        let dest = Path::new("tools/windows-x64/poppler/bin/pdftoppm.exe");
        for bad in [
            "poppler/Library/bin/..",
            "poppler/Library/bin/../evil.dll",
            "poppler/Library/bin/sub/../../evil.dll",
            "poppler/Library/bin//etc/passwd",
            "poppler/Library/bin/C:/evil.dll",
            "poppler/Library/bin/.",
        ] {
            assert!(
                sibling_dest(bad, "Library/bin/pdftoppm.exe", dest).is_none(),
                "expected None for {bad}"
            );
        }
    }

    #[tokio::test]
    async fn rejects_non_https_urls_and_traversal_tool_paths() {
        assert!(download_zip("http://example.com/ext.zip", "deadbeef")
            .await
            .is_err());
        assert!(
            download_icon("http://example.com/icon.png", Path::new("icon.png"))
                .await
                .is_err()
        );

        let dir = tempfile::tempdir().unwrap();
        let bad_tool = ToolSpec {
            name: "evil".into(),
            path: "../escape.exe".into(),
            download_url: "https://example.com/tool.zip".into(),
            sha256: "0".repeat(64),
            archive_path: "evil.exe".into(),
            archive_format: "zip".into(),
            ..ToolSpec::default()
        };
        assert!(install_tool(dir.path().to_path_buf(), bad_tool)
            .await
            .is_err());
    }

    #[test]
    fn extract_zip_and_tgz_reject_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("bin").join("tool.exe");

        // Zip with symlink
        let mut zip_buf = Vec::new();
        {
            let mut zip = zip::ZipWriter::new(std::io::Cursor::new(&mut zip_buf));
            let opts = zip::write::SimpleFileOptions::default();
            zip.add_symlink("bin/link", "/etc/passwd", opts).unwrap();
            zip.start_file("bin/tool.exe", opts).unwrap();
            zip.write_all(b"bin").unwrap();
            zip.finish().unwrap();
        }
        assert!(extract_zip_file(&zip_buf, "bin/tool.exe", &dest).is_err());

        // Tgz with symlink
        let mut tgz_buf = Vec::new();
        {
            let enc = flate2::write::GzEncoder::new(&mut tgz_buf, flate2::Compression::default());
            let mut builder = tar::Builder::new(enc);
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            builder
                .append_link(&mut header, "bin/link", "/etc/passwd")
                .unwrap();
            let enc = builder.into_inner().unwrap();
            enc.finish().unwrap();
        }
        assert!(extract_tgz_file(&tgz_buf, "bin/tool.exe", &dest).is_err());
    }

    #[tokio::test]
    async fn real_ffmpeg_tool_download_when_enabled() {
        if std::env::var_os("ATLAS_REAL_TOOL_DOWNLOAD").is_none() {
            return;
        }
        let provider_dir =
            std::env::temp_dir().join(format!("atlas-real-ffmpeg-{}", uuid::Uuid::new_v4()));
        let tool = ToolSpec {
            name: "ffmpeg".into(),
            path: "tools/windows-x64/ffmpeg/ffmpeg.exe".into(),
            os: "windows".into(),
            arch: "x86_64".into(),
            download_url: "https://github.com/BtbN/FFmpeg-Builds/releases/download/latest/ffmpeg-master-latest-win64-lgpl.zip".into(),
            archive_path: "bin/ffmpeg.exe".into(),
            archive_format: "zip".into(),
            signature_url: String::new(),
            sha256: String::new(),
            ..ToolSpec::default()
        };

        let installed = install_tool(provider_dir.clone(), tool).await.unwrap();
        assert!(installed.is_file());
        let output = std::process::Command::new(&installed)
            .arg("-version")
            .output()
            .unwrap();
        assert!(output.status.success());

        let _ = std::fs::remove_dir_all(provider_dir);
    }

    #[cfg(feature = "sevenz")]
    #[tokio::test]
    async fn real_imagemagick_tool_download_when_enabled() {
        if std::env::var_os("ATLAS_REAL_TOOL_DOWNLOAD").is_none() {
            return;
        }
        let provider_dir =
            std::env::temp_dir().join(format!("atlas-real-magick-{}", uuid::Uuid::new_v4()));
        let tool = ToolSpec {
            name: "magick".into(),
            path: "tools/windows-x64/imagemagick/magick.exe".into(),
            os: "windows".into(),
            arch: "x86_64".into(),
            download_url: "https://imagemagick.org/archive/binaries/ImageMagick-7.1.2-26-portable-Q16-HDRI-x64.7z".into(),
            archive_path: "magick.exe".into(),
            archive_format: "7z".into(),
            signature_url: String::new(),
            sha256: String::new(),
            ..ToolSpec::default()
        };

        let installed = install_tool(provider_dir.clone(), tool).await.unwrap();
        assert!(installed.is_file());
        let output = std::process::Command::new(&installed)
            .arg("-version")
            .output()
            .unwrap();
        assert!(output.status.success());

        let _ = std::fs::remove_dir_all(provider_dir);
    }
}
