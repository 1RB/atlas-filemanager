//! Windows-specific cloud mount helpers.

fn system32_exe(name: &str) -> std::path::PathBuf {
    std::env::var_os("SystemRoot")
        .map_or_else(
            || std::path::PathBuf::from(r"C:\Windows"),
            std::path::PathBuf::from,
        )
        .join("System32")
        .join(name)
}

/// True if the WinFsp kernel driver is ready for rclone mounts.
pub fn ensure_winfsp_ready() -> bool {
    if winfsp_service_running() {
        return true;
    }
    let mut cmd = std::process::Command::new(system32_exe("sc.exe"));
    cmd.args(["start", "WinFsp"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let _ = cmd.status();
    if winfsp_service_running() {
        return true;
    }
    false
}

fn winfsp_service_running() -> bool {
    let mut cmd = std::process::Command::new(system32_exe("sc.exe"));
    cmd.args(["query", "WinFsp"]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let Ok(output) = cmd.output() else {
        return false;
    };
    output.status.success()
        && String::from_utf8_lossy(&output.stdout)
            .to_ascii_uppercase()
            .contains("RUNNING")
}

/// Download and install WinFsp silently. Requires the process to be elevated
/// (UAC prompt is shown by Windows when running msiexec /passive).
/// `progress` is called with `(bytes_done, bytes_total)` during download.
pub async fn install_winfsp(progress: impl Fn(u64, u64) + Send + 'static) -> anyhow::Result<()> {
    use anyhow::Context;
    use sha2::{Digest, Sha256};
    use std::io::Write;

    const URL: &str =
        "https://github.com/winfsp/winfsp/releases/download/v2.1/winfsp-2.1.25156.msi";
    const EXPECTED_SHA256: &str =
        "073a70e00f77423e34bed98b86e600def93393ba5822204fac57a29324db9f7a";
    const MAX_MSI_BYTES: usize = 32 * 1024 * 1024;

    // Download the pinned MSI into memory with a strict size cap.
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(120))
        .build()?;
    let mut response = client
        .get(URL)
        .send()
        .await
        .context("download WinFsp")?
        .error_for_status()
        .context("WinFsp download HTTP error")?;

    let total = response.content_length().unwrap_or(0);
    anyhow::ensure!(
        total <= MAX_MSI_BYTES as u64,
        "WinFsp installer exceeds maximum allowed size"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.context("WinFsp download chunk")? {
        anyhow::ensure!(
            bytes.len().saturating_add(chunk.len()) <= MAX_MSI_BYTES,
            "WinFsp installer exceeds maximum allowed size"
        );
        bytes.extend_from_slice(&chunk);
        progress(bytes.len() as u64, total);
    }

    let digest = format!("{:x}", Sha256::digest(&bytes));
    anyhow::ensure!(
        digest == EXPECTED_SHA256,
        "WinFsp installer checksum mismatch: expected {EXPECTED_SHA256}, got {digest}"
    );

    let mut installer = tempfile::Builder::new()
        .prefix("atlas-winfsp-")
        .suffix(".msi")
        .tempfile()
        .context("create temporary WinFsp MSI file")?;
    installer.write_all(&bytes).context("write MSI bytes")?;
    installer.as_file().sync_all().context("sync MSI file")?;
    // MSI opens the package itself; close the write handle before invoking it.
    let installer = installer.into_temp_path();

    // Run the installer from System32. /passive shows a progress bar but no dialogs
    // (UAC is still triggered by Windows for the kernel driver installation).
    let mut cmd = tokio::process::Command::new(system32_exe("msiexec.exe"));
    cmd.arg("/i")
        .arg(&installer)
        .args(["/passive", "/norestart"]);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);
    let status = cmd.status().await.context("run msiexec")?;

    if matches!(status.code(), Some(1641 | 3010)) {
        anyhow::bail!("WinFsp was installed. Restart Windows, then retry mounting.");
    }
    if status.code() == Some(1602) {
        anyhow::bail!("WinFsp installation was cancelled.");
    }
    anyhow::ensure!(
        status.success(),
        "WinFsp installer exited with code {}",
        status.code().unwrap_or(-1)
    );
    Ok(())
}
