//! Recursive folder-size resolution for file listings.
//!
//! Tier 1 asks `atlas-search-service` (instant O(1) lookups backed by NTFS MFT
//! `$DATA` sizes + live USN Journal deltas when the elevated service is active).
//! Tier 2 computes any remaining directories on bounded background threads with
//! immediate cancellation and zero cloud-placeholder hydration.

use crate::search::service::WindowsServiceBackend;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Resolve recursive byte sizes for `dirs`, emitting batches progressively via
/// `emit`. Directories in `cached_skip` still check the live MFT/USN service
/// (so cached entries update instantly when files changed) but skip the slower
/// fallback disk walk.
pub fn resolve_folder_sizes(
    dirs: &[PathBuf],
    cached_skip: &HashSet<PathBuf>,
    cancel: &Arc<AtomicBool>,
    mut emit: impl FnMut(Vec<(PathBuf, u64)>),
) {
    if dirs.is_empty() || cancel.load(Ordering::Relaxed) {
        return;
    }

    // Tier 1: instant lookup against the live MFT/USN ledger in atlas-search-service.
    let mut unresolved = Vec::new();
    let mut service_hits = Vec::new();
    match WindowsServiceBackend::new().folder_sizes(dirs) {
        Ok(sizes) if sizes.len() == dirs.len() => {
            for (dir, size) in dirs.iter().zip(sizes) {
                match size {
                    Some(bytes) => service_hits.push((dir.clone(), bytes)),
                    None if !cached_skip.contains(dir) => unresolved.push(dir.clone()),
                    None => {}
                }
            }
        }
        _ => {
            for dir in dirs {
                if !cached_skip.contains(dir) {
                    unresolved.push(dir.clone());
                }
            }
        }
    }

    if !service_hits.is_empty() && !cancel.load(Ordering::Relaxed) {
        emit(service_hits);
    }

    if unresolved.is_empty() || cancel.load(Ordering::Relaxed) {
        return;
    }

    // Tier 2: bounded parallel directory walk for non-NTFS, removable, Linux,
    // or unelevated/MSIX sessions where the MFT ledger isn't active.
    let excluded_mounts = linux_excluded_mount_roots();
    let worker_count = std::thread::available_parallelism()
        .map_or(2, |n| n.get().clamp(2, 4))
        .min(unresolved.len());

    if worker_count <= 1 {
        let mut batch = Vec::new();
        let mut last_flush = Instant::now();
        for dir in &unresolved {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            if let Some(bytes) = walk_dir_size_with_exclusions(dir, cancel, &excluded_mounts) {
                batch.push((dir.clone(), bytes));
                if last_flush.elapsed() >= Duration::from_millis(50) || batch.len() >= 16 {
                    emit(std::mem::take(&mut batch));
                    last_flush = Instant::now();
                }
            }
        }
        if !batch.is_empty() && !cancel.load(Ordering::Relaxed) {
            emit(batch);
        }
        return;
    }

    let queue = Arc::new(unresolved);
    let excluded_mounts = Arc::new(excluded_mounts);
    let next_idx = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = flume::unbounded::<(PathBuf, u64)>();

    let mut handles = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let queue = Arc::clone(&queue);
        let excluded_mounts = Arc::clone(&excluded_mounts);
        let next_idx = Arc::clone(&next_idx);
        let cancel = Arc::clone(cancel);
        let tx = tx.clone();
        handles.push(std::thread::spawn(move || loop {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let idx = next_idx.fetch_add(1, Ordering::Relaxed);
            let Some(dir) = queue.get(idx) else {
                break;
            };
            if let Some(bytes) = walk_dir_size_with_exclusions(dir, &cancel, &excluded_mounts) {
                if tx.send((dir.clone(), bytes)).is_err() {
                    break;
                }
            }
        }));
    }
    drop(tx);

    let mut batch = Vec::new();
    let mut last_flush = Instant::now();
    loop {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        match rx.recv_timeout(Duration::from_millis(40)) {
            Ok(item) => {
                batch.push(item);
                while let Ok(more) = rx.try_recv() {
                    batch.push(more);
                }
                if last_flush.elapsed() >= Duration::from_millis(40) || batch.len() >= 16 {
                    emit(std::mem::take(&mut batch));
                    last_flush = Instant::now();
                }
            }
            Err(flume::RecvTimeoutError::Timeout) => {
                if !batch.is_empty() {
                    emit(std::mem::take(&mut batch));
                    last_flush = Instant::now();
                }
            }
            Err(flume::RecvTimeoutError::Disconnected) => break,
        }
    }
    if !batch.is_empty() && !cancel.load(Ordering::Relaxed) {
        emit(batch);
    }
    for handle in handles {
        let _ = handle.join();
    }
}

/// Returns `true` for Linux FUSE and network filesystem types whose directory
/// walks can block on user-space daemons or remote I/O (and stall `systemd-sleep`).
///
/// Explicitly preserves `fuseblk` (used by local NTFS drives via `ntfs-3g`).
pub fn is_excluded_remote_fstype(fstype: &str) -> bool {
    fstype == "fuse"
        || fstype.starts_with("fuse.")
        || matches!(fstype, "nfs" | "nfs4" | "cifs" | "smb3" | "davfs" | "9p")
}

/// `mountinfo` writes space, tab, newline and backslash as `\ooo` octal escapes.
fn unescape_mountinfo(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        // A byte needs at most \377, so the first digit is 0-3.
        let octal = bytes.get(i + 1..i + 4).filter(|d| {
            (b'0'..=b'3').contains(&d[0]) && d[1..].iter().all(|b| (b'0'..=b'7').contains(b))
        });
        match (bytes[i], octal) {
            (b'\\', Some(d)) => {
                out.push((d[0] - b'0') * 64 + (d[1] - b'0') * 8 + (d[2] - b'0'));
                i += 4;
            }
            (b, _) => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

/// Extract `(mount_point, fs_type)` from one `/proc/self/mountinfo` line.
///
/// Format: `<id> <parent> <maj:min> <root> <mount_point> <opts> [opt...] - <fs_type> <src> <super_opts>`
fn parse_mountinfo_line(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let mut fields = line.split(|&b| b == b' ');
    let _mount_id = fields.next()?;
    let _parent_id = fields.next()?;
    let _major_minor = fields.next()?;
    let _root = fields.next()?;
    let mount_point = fields.next()?;
    let _mount_options = fields.next()?;
    // Zero or more optional fields precede the "-" separator; the filesystem
    // type is always the field immediately following "-".
    fields.find(|&field| field == b"-")?;
    let fs_type = fields.next()?;
    if mount_point.is_empty() || mount_point == b"/" || fs_type.is_empty() {
        return None;
    }
    Some((mount_point, fs_type))
}

fn bytes_to_path(bytes: Vec<u8>) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        PathBuf::from(std::ffi::OsString::from_vec(bytes))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(String::from_utf8_lossy(&bytes).into_owned())
    }
}

/// Parse `/proc/self/mountinfo` bytes and return all mount points whose
/// filesystem type is an excluded FUSE or network filesystem.
pub fn parse_excluded_mountinfo(table: &[u8]) -> Vec<PathBuf> {
    let mut mounts = Vec::new();
    for line in table.split(|&b| b == b'\n') {
        let Some((mount_point, fs_type)) = parse_mountinfo_line(line) else {
            continue;
        };
        let Ok(fs_type) = std::str::from_utf8(fs_type) else {
            continue;
        };
        if !is_excluded_remote_fstype(fs_type) {
            continue;
        }
        let path = bytes_to_path(unescape_mountinfo(mount_point));
        if !mounts.contains(&path) {
            mounts.push(path);
        }
    }
    mounts
}

#[cfg(target_os = "linux")]
fn atlas_cloud_mount_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let configured = crate::util::config::data_dir().join("mounts");
    if configured.is_absolute() {
        roots.push(configured);
    }
    if let Some(xdg_data) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        let path = PathBuf::from(xdg_data).join("atlas").join("mounts");
        if path.is_absolute() && !roots.contains(&path) {
            roots.push(path);
        }
    }
    if let Some(home) = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(dirs::home_dir)
    {
        let path = home
            .join(".local")
            .join("share")
            .join("atlas")
            .join("mounts");
        if path.is_absolute() && !roots.contains(&path) {
            roots.push(path);
        }
    }
    roots
}

/// Active Linux FUSE / network mount points plus Atlas's own cloud mount root.
///
/// Reads `/proc/self/mountinfo` (in-memory procfs, never blocks on hung mounts)
/// so mounts added after startup are excluded immediately.
#[cfg_attr(not(target_os = "linux"), allow(clippy::missing_const_for_fn))]
pub fn linux_excluded_mount_roots() -> Vec<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        #[allow(clippy::disallowed_methods)] // reason: procfs is in memory and never blocks
        let mut roots = fs::read("/proc/self/mountinfo")
            .map_or_else(|_| Vec::new(), |table| parse_excluded_mountinfo(&table));
        for candidate in atlas_cloud_mount_roots() {
            if !roots.contains(&candidate) {
                roots.push(candidate);
            }
        }
        roots
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

/// Whether `path` lies at or beneath any excluded mount root (component-aware).
pub fn is_excluded_mount_path(path: &Path, excluded_roots: &[PathBuf]) -> bool {
    excluded_roots.iter().any(|root| path.starts_with(root))
}

/// Iterative, symlink-safe recursive byte total for one directory.
/// Never opens file contents, so cloud placeholders (OneDrive/iCloud) are never hydrated.
pub fn walk_dir_size(root: &Path, cancel: &AtomicBool) -> Option<u64> {
    let excluded_mounts = linux_excluded_mount_roots();
    walk_dir_size_with_exclusions(root, cancel, &excluded_mounts)
}

fn walk_dir_size_with_exclusions(
    root: &Path,
    cancel: &AtomicBool,
    excluded_mounts: &[PathBuf],
) -> Option<u64> {
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    if is_excluded_mount_path(root, excluded_mounts) {
        return None;
    }
    // Links, junctions, and cloud-only folders: the top folder of OneDrive or
    // Dropbox is a reparse point as well, so only skip symlinks and folders
    // whose attributes indicate listing would hydrate them.
    if let Ok(meta) = fs::symlink_metadata(root) {
        if meta.file_type().is_symlink() {
            return Some(0);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if atlas_win_space::directory::attributes_require_hydration(meta.file_attributes()) {
                return Some(0);
            }
        }
    }

    let mut total: u64 = 0;
    let mut stack = vec![root.to_path_buf()];
    let mut visited: u32 = 0;

    while let Some(dir) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited = visited.wrapping_add(1);
            if visited & 0x7f == 0 && cancel.load(Ordering::Relaxed) {
                return None;
            }
            let child_path = (!excluded_mounts.is_empty()).then(|| entry.path());
            if child_path
                .as_deref()
                .is_some_and(|path| is_excluded_mount_path(path, excluded_mounts))
            {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if !ft.is_dir() {
                if let Ok(meta) = entry.metadata() {
                    total = total.saturating_add(meta.len());
                }
                continue;
            }
            // Listing a folder that is only in the cloud would fetch it.
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if entry.metadata().is_ok_and(|meta| {
                    atlas_win_space::directory::attributes_require_hydration(meta.file_attributes())
                }) {
                    continue;
                }
            }
            stack.push(child_path.unwrap_or_else(|| entry.path()));
        }
    }

    Some(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walk_dir_size_sums_nested_files_and_honors_cancel() {
        let root = std::env::temp_dir().join(format!(
            "atlas-folder-size-test-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let nested = root.join("a").join("b");
        fs::create_dir_all(&nested).unwrap();
        fs::write(root.join("one.bin"), vec![0u8; 120]).unwrap();
        fs::write(nested.join("two.bin"), vec![1u8; 380]).unwrap();

        let cancel = AtomicBool::new(false);
        assert_eq!(walk_dir_size(&root, &cancel), Some(500));

        cancel.store(true, Ordering::Relaxed);
        assert_eq!(walk_dir_size(&root, &cancel), None);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_excluded_mountinfo_filters_fuse_and_network_mounts_only() {
        let table = b"\
22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw\n\
23 22 259:3 / /home rw,relatime shared:2 - btrfs /dev/nvme0n1p3 rw\n\
24 22 8:1 / /mnt/Windows\\040NTFS rw,relatime shared:3 - fuseblk /dev/sda1 rw\n\
25 22 0:45 / /mnt/Google\\040Drive rw,nosuid,nodev shared:4 - fuse.rclone gdrive: rw\n\
26 22 0:46 / /mnt/Remote\\040SSH rw,nosuid,nodev shared:5 master:1 - fuse.sshfs user@host:/ rw\n\
27 22 0:47 / /run/user/1000/gvfs rw,nosuid,nodev - fuse.gvfsd-fuse gvfsd-fuse rw\n\
28 22 0:48 / /mnt/PlainFuse rw - fuse custom rw\n\
29 22 0:49 / /mnt/NasShare rw,relatime shared:6 - nfs4 10.0.0.2:/export rw\n\
30 22 0:50 / /mnt/SmbShare rw - cifs //10.0.0.3/share rw\n\
31 22 0:51 / /mnt/Smb3Share rw - smb3 //10.0.0.3/share3 rw\n\
32 22 0:52 / /mnt/WebDav rw - davfs https://example.com/dav rw\n\
33 22 0:53 / /mnt/VmHost rw - 9p hostshare rw\n";

        let excluded = parse_excluded_mountinfo(table);
        let expected: Vec<PathBuf> = [
            "/mnt/Google Drive",
            "/mnt/Remote SSH",
            "/run/user/1000/gvfs",
            "/mnt/PlainFuse",
            "/mnt/NasShare",
            "/mnt/SmbShare",
            "/mnt/Smb3Share",
            "/mnt/WebDav",
            "/mnt/VmHost",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect();

        assert_eq!(excluded, expected);
        assert!(!is_excluded_mount_path(Path::new("/"), &excluded));
        assert!(!is_excluded_mount_path(Path::new("/home/user"), &excluded));
        assert!(!is_excluded_mount_path(
            Path::new("/mnt/Windows NTFS/Games"),
            &excluded
        ));
        assert!(is_excluded_mount_path(
            Path::new("/mnt/Google Drive/Photos"),
            &excluded
        ));
        assert!(!is_excluded_mount_path(
            Path::new("/mnt/Google Drive Backup/Photos"),
            &excluded
        ));
    }

    #[test]
    fn walk_dir_size_skips_excluded_mount_root_and_children() {
        let root = std::env::temp_dir().join(format!(
            "atlas-folder-size-fuse-test-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let mounted = root.join("rclone_mount");
        fs::create_dir_all(&mounted).unwrap();
        fs::write(root.join("local.bin"), vec![0u8; 100]).unwrap();
        fs::write(mounted.join("remote.bin"), vec![1u8; 400]).unwrap();

        let cancel = AtomicBool::new(false);
        let excluded = [mounted.clone()];
        assert_eq!(
            walk_dir_size_with_exclusions(&root, &cancel, &excluded),
            Some(100)
        );
        assert_eq!(
            walk_dir_size_with_exclusions(&mounted, &cancel, &excluded),
            None
        );
        assert_eq!(
            walk_dir_size_with_exclusions(&mounted.join("nested"), &cancel, &excluded),
            None
        );

        let _ = fs::remove_dir_all(&root);
    }
}
