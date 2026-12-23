//! Single-instance Named Pipe handoff and resident-mode working-set trimming.
//!
//! When an Atlas host process is already running (either with a visible window
//! or in `--background` / warm-resident mode), a newly launched `atlas.exe`
//! forwards its CLI paths over a per-user local Named Pipe in ~5 ms and exits.
//! The live host opens a new window reusing its already-initialized Direct3D 11
//! device, DirectWrite text system, themes, fonts, and Tokio runtime (~35-55 ms).
#![allow(unsafe_code)]

use std::{
    collections::hash_map::DefaultHasher,
    ffi::OsString,
    hash::{Hash, Hasher},
    path::PathBuf,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_PIPE_BUSY,
        ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    },
    Security::{
        Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT},
        EqualSid, GetTokenInformation, TokenUser, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        TOKEN_QUERY, TOKEN_USER,
    },
    Storage::FileSystem::{
        CreateFileW, FlushFileBuffers, ReadFile, WriteFile, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
        READ_CONTROL, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    },
    System::{
        Memory::SetProcessWorkingSetSizeEx,
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, SetNamedPipeHandleState,
            WaitNamedPipeW, PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE,
            PIPE_WAIT,
        },
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
    UI::WindowsAndMessaging::{AllowSetForegroundWindow, ASFW_ANY},
};

const PIPE_BUFFER_BYTES: u32 = 16 * 1024;
const CLIENT_TIMEOUT_MS: u32 = 150;
const REPLY_OK: &[u8] = b"OK";
const HEADER_OPEN: &str = "OPEN";
const HEADER_PING: &str = "PING";

/// Return `true` when single-instance handoff must be bypassed (isolated lab,
/// diagnostic, or tab-transfer runs; a custom config dir gets its own pipe).
pub fn should_bypass() -> bool {
    for var in [
        "ATLAS_NO_SINGLE_INSTANCE",
        "ATLAS_PREVIEW_LAB",
        "ATLAS_CONVERSION_LAB",
        "ATLAS_TAB_TRANSFER_TOKEN",
    ] {
        if std::env::var_os(var).is_some_and(|v| !v.is_empty()) {
            return true;
        }
    }
    false
}

/// A root override as the app resolves it: empty means unset, and a relative
/// path is anchored to this launch's working directory.
fn effective_root(var: &str) -> Option<PathBuf> {
    let value = std::env::var_os(var).filter(|v| !v.is_empty())?;
    Some(std::path::absolute(&value).unwrap_or_else(|_| value.into()))
}

/// Deterministic local Named Pipe path scoped to the current user and edition.
fn pipe_name() -> OsString {
    let mut hasher = DefaultHasher::new();
    if let Some(user) = std::env::var_os("USERNAME") {
        user.hash(&mut hasher);
    }
    if let Some(appdata) = std::env::var_os("APPDATA") {
        appdata.hash(&mut hasher);
    }
    if let Some(portable) = crate::portable_data_dir() {
        portable.hash(&mut hasher);
    }
    // Hosts using different config/data roots must not hand windows to each other.
    effective_root("ATLAS_CONFIG_DIR").hash(&mut hasher);
    effective_root("ATLAS_DATA_DIR").hash(&mut hasher);
    crate::integration::is_packaged().hash(&mut hasher);
    let tag = hasher.finish();
    OsString::from(format!(r"\\.\pipe\atlas-instance-{tag:016x}"))
}

fn encode_request(open_window: bool, paths: &[PathBuf]) -> Vec<u8> {
    let mut out = String::from(if open_window {
        HEADER_OPEN
    } else {
        HEADER_PING
    });
    if open_window {
        for path in paths {
            if let Some(text) = path.to_str() {
                if !text.contains('\n') && !text.contains('\r') {
                    out.push('\n');
                    out.push_str(text);
                }
            }
        }
    }
    out.into_bytes()
}

fn decode_request(bytes: &[u8]) -> Option<(bool, Vec<PathBuf>)> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut lines = text.split('\n');
    let header = lines.next()?;
    match header {
        HEADER_OPEN => {
            let paths = lines
                .filter(|line| !line.is_empty())
                .map(PathBuf::from)
                .collect();
            Some((true, paths))
        }
        HEADER_PING => Some((false, Vec::new())),
        _ => None,
    }
}

/// Attempt to hand off launch arguments to an already-running Atlas host.
///
/// When `open_window` is `false` (`--background` launch), this merely checks
/// whether a host is already alive so duplicate background daemons exit cleanly.
/// Verify that a kernel object (here, the single-instance Named Pipe) is owned
/// by the current user's SID so another local account cannot squat on the pipe
/// name and intercept file paths or commands.
unsafe fn pipe_owned_by_current_user(handle: HANDLE) -> bool {
    let mut owner_sid: *mut std::ffi::c_void = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    let status = GetSecurityInfo(
        handle,
        SE_KERNEL_OBJECT,
        OWNER_SECURITY_INFORMATION,
        &mut owner_sid,
        null_mut(),
        null_mut(),
        null_mut(),
        &mut sd,
    );
    if status != 0 || owner_sid.is_null() {
        if !sd.is_null() {
            let _ = LocalFree(sd);
        }
        return false;
    }

    let mut token: HANDLE = 0;
    if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
        let _ = LocalFree(sd);
        return false;
    }

    let mut needed = 0u32;
    let _ = GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed);
    let mut matches = false;
    if needed > 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER {
        let mut buf = vec![0u8; needed as usize];
        if GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        ) != 0
        {
            let user = &*(buf.as_ptr().cast::<TOKEN_USER>());
            if !user.User.Sid.is_null() {
                matches = EqualSid(owner_sid, user.User.Sid) != 0;
            }
        }
    }

    let _ = CloseHandle(token);
    if !sd.is_null() {
        let _ = LocalFree(sd);
    }
    matches
}

/// Returns `true` if a live host accepted the handoff.
pub fn try_handoff(paths: &[PathBuf], open_window: bool) -> bool {
    if should_bypass() {
        return false;
    }
    let payload = encode_request(open_window, paths);
    if payload.len() > PIPE_BUFFER_BYTES as usize {
        return false;
    }
    if open_window {
        // Grant the live host permission to bring its new window to the foreground.
        unsafe {
            let _ = AllowSetForegroundWindow(ASFW_ANY);
        }
    }
    let wide_name = super::wide(&pipe_name());
    let handle = unsafe {
        let open = || {
            CreateFileW(
                wide_name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
                0,
                null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                0,
            )
        };
        let mut h = open();
        if h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PIPE_BUSY {
            if WaitNamedPipeW(wide_name.as_ptr(), CLIENT_TIMEOUT_MS) != 0 {
                h = open();
            }
        }
        h
    };
    if handle == INVALID_HANDLE_VALUE || handle == 0 {
        return false;
    }
    if !unsafe { pipe_owned_by_current_user(handle) } {
        tracing::warn!("refusing IPC handoff: named pipe is not owned by the current user");
        unsafe {
            let _ = CloseHandle(handle);
        }
        return false;
    }
    let mut mode = PIPE_READMODE_MESSAGE;
    let _ = unsafe { SetNamedPipeHandleState(handle, &mut mode, null(), null()) };
    let mut written = 0u32;
    let wrote = unsafe {
        WriteFile(
            handle,
            payload.as_ptr().cast(),
            payload.len() as u32,
            &mut written,
            null_mut(),
        )
    };
    let mut reply = [0u8; 16];
    let mut read = 0u32;
    let ok = if wrote != 0 && written as usize == payload.len() {
        unsafe {
            ReadFile(
                handle,
                reply.as_mut_ptr().cast(),
                reply.len() as u32,
                &mut read,
                null_mut(),
            ) != 0
        }
    } else {
        false
    };
    unsafe {
        let _ = CloseHandle(handle);
    }
    ok && &reply[..read as usize] == REPLY_OK
}

/// Start listening on the per-user Named Pipe for subsequent `atlas.exe`
/// launches and invoke `on_open` whenever a client requests a new window.
pub fn start_server(on_open: impl Fn(Vec<PathBuf>) + Send + 'static) {
    if should_bypass() {
        return;
    }
    let wide_name = super::wide(&pipe_name());
    let _ = std::thread::Builder::new()
        .name("atlas-ipc-server".into())
        .stack_size(256 * 1024)
        .spawn(move || {
            let pipe = unsafe {
                CreateNamedPipeW(
                    wide_name.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_MESSAGE
                        | PIPE_READMODE_MESSAGE
                        | PIPE_WAIT
                        | PIPE_REJECT_REMOTE_CLIENTS,
                    4,
                    PIPE_BUFFER_BYTES,
                    PIPE_BUFFER_BYTES,
                    CLIENT_TIMEOUT_MS,
                    null(),
                )
            };
            if pipe == INVALID_HANDLE_VALUE || pipe == 0 {
                return;
            }
            let mut buffer = vec![0u8; PIPE_BUFFER_BYTES as usize];
            loop {
                let connected = unsafe { ConnectNamedPipe(pipe, null_mut()) } != 0
                    || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
                if !connected {
                    break;
                }
                let mut bytes_read = 0u32;
                let read_ok = unsafe {
                    ReadFile(
                        pipe,
                        buffer.as_mut_ptr().cast(),
                        buffer.len() as u32,
                        &mut bytes_read,
                        null_mut(),
                    )
                };
                if read_ok != 0 && bytes_read > 0 {
                    if let Some((open_window, paths)) =
                        decode_request(&buffer[..bytes_read as usize])
                    {
                        let mut written = 0u32;
                        unsafe {
                            let _ = WriteFile(
                                pipe,
                                REPLY_OK.as_ptr().cast(),
                                REPLY_OK.len() as u32,
                                &mut written,
                                null_mut(),
                            );
                            let _ = FlushFileBuffers(pipe);
                        }
                        if open_window {
                            on_open(paths);
                        }
                    }
                }
                unsafe {
                    let _ = DisconnectNamedPipe(pipe);
                }
            }
            unsafe {
                let _ = CloseHandle(pipe);
            }
        });
}

/// Hint Windows to trim unused physical pages from this process's working set.
/// Called when a warm-resident host has zero open windows so idle RAM stays low.
pub fn trim_working_set() {
    unsafe {
        let _ = SetProcessWorkingSetSizeEx(GetCurrentProcess(), usize::MAX, usize::MAX, 0);
    }
}

/// Opt out of Windows 11 automatic EcoQoS ("Efficiency Mode") throttling when
/// the window is unfocused. Atlas already parks at 0 FPS when idle, so keeping
/// execution speed unthrottled preserves full responsiveness during side-by-side
/// unfocused browsing, drag-and-drop, and background directory/file operations.
pub fn disable_power_throttling() {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

    #[repr(C)]
    struct ProcessPowerThrottlingState {
        version: u32,
        control_mask: u32,
        state_mask: u32,
    }
    const PROCESS_POWER_THROTTLING_INFO_CLASS: u32 = 4; // ProcessPowerThrottling
    const PROCESS_POWER_THROTTLING_CURRENT_VERSION: u32 = 1;
    const PROCESS_POWER_THROTTLING_EXECUTION_SPEED: u32 = 0x1;

    type SetProcessInformationFn = unsafe extern "system" fn(
        process: windows_sys::Win32::Foundation::HANDLE,
        info_class: u32,
        info: *const core::ffi::c_void,
        info_size: u32,
    ) -> i32;

    let kernel32 = super::wide(std::ffi::OsStr::new("kernel32.dll"));
    unsafe {
        let module = GetModuleHandleW(kernel32.as_ptr());
        if module == 0 {
            return;
        }
        let Some(proc) = GetProcAddress(module, b"SetProcessInformation\0".as_ptr()) else {
            return;
        };
        let set_process_information: SetProcessInformationFn = core::mem::transmute(proc);
        let state = ProcessPowerThrottlingState {
            version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            control_mask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
            state_mask: 0,
        };
        let _ = set_process_information(
            GetCurrentProcess(),
            PROCESS_POWER_THROTTLING_INFO_CLASS,
            (&raw const state).cast(),
            core::mem::size_of::<ProcessPowerThrottlingState>() as u32,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_open_and_ping_payloads() {
        let paths = vec![PathBuf::from(r"C:\Users\demo"), PathBuf::from(r"D:\Work")];
        let encoded = encode_request(true, &paths);
        assert_eq!(decode_request(&encoded), Some((true, paths)));

        let empty = encode_request(true, &[]);
        assert_eq!(decode_request(&empty), Some((true, Vec::new())));

        let ping = encode_request(false, &[PathBuf::from(r"C:\ignored")]);
        assert_eq!(decode_request(&ping), Some((false, Vec::new())));
    }
}
