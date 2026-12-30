//! Isolated OS FFI boundary for AI-Cleaner.
//!
//! Safety Constitution S9: This is the ONLY module in the workspace permitted
//! to invoke OS FFI (`unsafe`). Every `unsafe` block carries an explicit
//! `// SAFETY:` comment documenting the exact memory, handle, and bounds
//! invariants. All remaining modules enforce `#![forbid(unsafe_code)]`.

#![allow(unsafe_code)]
// This is the ONLY module permitted to contain `unsafe`. Every `unsafe` block
// here must carry a `// SAFETY:` comment naming the invariant that makes it
// sound (pointer validity, buffer length, NUL termination, lifetime).
// CI fails the build if `unsafe` appears anywhere else.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

/// Protocol of a real OS listening socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SocketProtocol {
    Tcp,
    Udp,
}

/// Real OS socket listener entry returned by `list_listening_sockets()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawSocketListener {
    pub protocol: SocketProtocol,
    pub local_ip: IpAddr,
    pub port: u16,
    pub pid: u32,
}

/// Real OS-level volume/filesystem identity returned by `statfs` / `GetVolumeInformationW`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsFsIdentity {
    /// Lowercase hex filesystem identifier (`volume_serial` + fs type on Windows;
    /// `f_fsid` + optional btrfs `subvol_id` on Linux/macOS).
    pub device_hex: String,
    /// Filesystem name reported directly by the OS (`NTFS`, `ext4`, `btrfs`, `apfs`, ...).
    pub fs_kind: String,
    /// Btrfs subvolume tree ID when running on Linux btrfs, otherwise `None`.
    pub btrfs_subvol_id: Option<u64>,
}

/// Persisted cursor for incremental scans (NTFS USN journal or mtime timestamp).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IncrementalCursor {
    NtfsUsn {
        volume_root: String,
        journal_id: u64,
        next_usn: i64,
    },
    MtimeSweep {
        last_scan_secs: u64,
    },
}

/// Outcome of querying an OS incremental change journal.
#[derive(Debug, Clone)]
pub enum JournalQueryOutcome {
    /// Journal read succeeded; `changed_paths` lists affected file/dir paths.
    Changes {
        changed_paths: Vec<PathBuf>,
        next_cursor: IncrementalCursor,
        overflowed: bool,
    },
    /// Journal is unavailable (e.g., non-NTFS volume or unelevated `ERROR_ACCESS_DENIED`).
    Unavailable { reason: String },
}

/// Physical 512-byte block unit used by POSIX `st_blocks` (`sys/stat.h`).
#[cfg(unix)]
pub const POSIX_STAT_BLOCK_BYTES: u64 = 512;

// ============================================================================
// Windows implementation
// ============================================================================
#[cfg(target_os = "windows")]
mod imp {
    use super::*;
    use std::ffi::OsString;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_HANDLE_EOF, ERROR_JOURNAL_NOT_ACTIVE,
        FILETIME, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE, MAX_PATH,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
        MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_LISTENER, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ExtendedFileIdType, FileIdType, FileStandardInfo,
        GetFileInformationByHandleEx, GetFinalPathNameByHandleW, GetVolumeInformationW,
        OpenFileById, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_DESCRIPTOR,
        FILE_ID_DESCRIPTOR_0, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FILE_STANDARD_INFO, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Ioctl::{
        CREATE_USN_JOURNAL_DATA, FSCTL_CREATE_USN_JOURNAL, FSCTL_QUERY_USN_JOURNAL,
        FSCTL_READ_USN_JOURNAL, READ_USN_JOURNAL_DATA_V0, USN_JOURNAL_DATA_V0, USN_RECORD_V2,
        USN_RECORD_V3,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
    };
    use windows_sys::Win32::System::RestartManager::{
        RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
        RM_PROCESS_INFO,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetProcessTimes, OpenProcess, OpenProcessToken,
        QueryFullProcessImageNameW, TerminateProcess, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    use crate::long_path::{strip_extended_prefix, to_extended_path};

    /// USN journal output buffer size (64 KiB, matches standard Win32 USN page batching).
    const USN_READ_BUFFER_BYTES: usize = 64 * 1024;
    /// Default NTFS USN journal maximum size (32 MiB) when creating an absent journal.
    const USN_DEFAULT_MAX_SIZE: u64 = 32 * 1024 * 1024;
    /// Default NTFS USN journal allocation delta (4 MiB).
    const USN_DEFAULT_ALLOC_DELTA: u64 = 4 * 1024 * 1024;
    /// `VOLUME_NAME_DOS` flag (`0x0`) for `GetFinalPathNameByHandleW`.
    const VOLUME_NAME_DOS_FLAG: u32 = 0;

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is an owned valid Win32 HANDLE checked non-null and non-invalid.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn to_wide_null(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn ensure_trailing_slash(path: &Path) -> PathBuf {
        let s = path.to_string_lossy();
        if s.ends_with('\\') || s.ends_with('/') {
            path.to_path_buf()
        } else {
            PathBuf::from(format!("{s}\\"))
        }
    }

    /// Query real volume serial number and filesystem type via `GetVolumeInformationW`.
    pub fn query_fs_identity(path: &Path) -> Result<OsFsIdentity, String> {
        let stripped = strip_extended_prefix(path);
        let root = match stripped.components().next() {
            Some(std::path::Component::Prefix(p)) => {
                let mut root = PathBuf::from(p.as_os_str());
                root.push("\\");
                root
            }
            _ => ensure_trailing_slash(&stripped),
        };
        let wide_root = to_wide_null(root.as_os_str());

        let mut vol_name = [0u16; (MAX_PATH as usize) + 1];
        let mut fs_name = [0u16; (MAX_PATH as usize) + 1];
        let mut serial: u32 = 0;
        let mut max_comp: u32 = 0;
        let mut flags: u32 = 0;

        // SAFETY: `wide_root` is null-terminated UTF-16; output buffers are valid writable
        // stack arrays whose exact element counts are passed in `nVolumeNameSize` / `nFileSystemNameSize`.
        let ok = unsafe {
            GetVolumeInformationW(
                wide_root.as_ptr(),
                vol_name.as_mut_ptr(),
                vol_name.len() as u32,
                &mut serial,
                &mut max_comp,
                &mut flags,
                fs_name.as_mut_ptr(),
                fs_name.len() as u32,
            )
        };

        if ok == 0 {
            // SAFETY: `GetLastError` reads the calling thread's last error slot.
            let err = unsafe { GetLastError() };
            return Err(format!(
                "GetVolumeInformationW failed for {}: win32 error {err}",
                root.display()
            ));
        }

        let fs_len = fs_name
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(fs_name.len());
        let fs_kind = OsString::from_wide(&fs_name[..fs_len])
            .to_string_lossy()
            .to_string();

        let mut hasher = blake3::Hasher::new();
        hasher.update(&serial.to_le_bytes());
        hasher.update(b"\0");
        hasher.update(fs_kind.to_ascii_lowercase().as_bytes());
        let device_hex = format!("{:08x}-{}", serial, &hasher.finalize().to_hex()[..8]);

        Ok(OsFsIdentity {
            device_hex,
            fs_kind,
            btrfs_subvol_id: None,
        })
    }

    /// Query actual NTFS/ReFS `AllocationSize` without following symlinks/reparse points.
    pub fn query_allocated_bytes(path: &Path) -> Option<u64> {
        let ext = to_extended_path(path);
        let wide = to_wide_null(ext.as_os_str());
        // SAFETY: `wide` is null-terminated UTF-16; opens attributes-only handle without following reparse points.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let _guard = HandleGuard(handle);

        let mut info: FILE_STANDARD_INFO = unsafe {
            // SAFETY: `FILE_STANDARD_INFO` is a plain C POD struct where all-zero is valid.
            zeroed()
        };
        // SAFETY: `handle` is open and valid; `info` points to `size_of::<FILE_STANDARD_INFO>()` writable bytes.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileStandardInfo,
                (&mut info as *mut FILE_STANDARD_INFO).cast(),
                size_of::<FILE_STANDARD_INFO>() as u32,
            )
        };
        if ok == 0 {
            None
        } else {
            Some(info.AllocationSize.max(0) as u64)
        }
    }

    /// Query real OS hard-link count (`FILE_STANDARD_INFO.NumberOfLinks`) without
    /// following symlinks/reparse points.
    pub fn query_link_count(path: &Path) -> Option<u64> {
        let ext = to_extended_path(path);
        let wide = to_wide_null(ext.as_os_str());
        // SAFETY: `wide` is null-terminated UTF-16; opens attributes-only handle without following reparse points.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let _guard = HandleGuard(handle);

        let mut info: FILE_STANDARD_INFO = unsafe {
            // SAFETY: `FILE_STANDARD_INFO` is a plain C POD struct where all-zero is valid.
            zeroed()
        };
        // SAFETY: `handle` is open and valid; `info` points to `size_of::<FILE_STANDARD_INFO>()` writable bytes.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileStandardInfo,
                (&mut info as *mut FILE_STANDARD_INFO).cast(),
                size_of::<FILE_STANDARD_INFO>() as u32,
            )
        };
        if ok == 0 {
            None
        } else {
            Some(info.NumberOfLinks as u64)
        }
    }

    /// Detect processes holding open file handles inside `dir` via Windows
    /// Restart Manager (`RmStartSession` / `RmRegisterResources` / `RmGetList`).
    pub fn find_open_handles_in_dir(dir: &Path) -> Vec<u32> {
        use std::collections::BTreeSet;
        use walkdir::WalkDir;

        const ERROR_MORE_DATA: u32 = 234;
        const BATCH_SIZE: usize = 256;

        let ext_dir = to_extended_path(dir);
        if !ext_dir.exists() {
            return Vec::new();
        }

        let mut file_wides: Vec<Vec<u16>> = Vec::new();
        for entry in WalkDir::new(&ext_dir)
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_file() {
                let clean = strip_extended_prefix(entry.path());
                file_wides.push(to_wide_null(clean.as_os_str()));
            }
        }
        if file_wides.is_empty() {
            return Vec::new();
        }

        let mut session: u32 = 0;
        let mut session_key = [0u16; (CCH_RM_SESSION_KEY as usize) + 1];
        // SAFETY: `session` and `session_key` are valid writable buffers sized per `CCH_RM_SESSION_KEY + 1`.
        let rc = unsafe { RmStartSession(&mut session, 0, session_key.as_mut_ptr()) };
        if rc != 0 {
            return Vec::new();
        }

        struct RmSessionGuard(u32);
        impl Drop for RmSessionGuard {
            fn drop(&mut self) {
                // SAFETY: `self.0` was opened by `RmStartSession`.
                unsafe {
                    RmEndSession(self.0);
                }
            }
        }
        let _guard = RmSessionGuard(session);

        for chunk in file_wides.chunks(BATCH_SIZE) {
            let ptrs: Vec<*const u16> = chunk.iter().map(|w| w.as_ptr()).collect();
            // SAFETY: `ptrs` holds `chunk.len()` valid null-terminated UTF-16 file path pointers.
            let reg_rc = unsafe {
                RmRegisterResources(
                    session,
                    ptrs.len() as u32,
                    ptrs.as_ptr(),
                    0,
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                )
            };
            if reg_rc != 0 {
                continue;
            }
        }

        let mut needed: u32 = 0;
        let mut count: u32 = 0;
        let mut reboot_reasons: u32 = 0;
        // SAFETY: First `RmGetList` call with null buffer queries `needed` entry count.
        let rc1 = unsafe {
            RmGetList(
                session,
                &mut needed,
                &mut count,
                std::ptr::null_mut(),
                &mut reboot_reasons,
            )
        };
        if rc1 != ERROR_MORE_DATA || needed == 0 {
            return Vec::new();
        }

        let mut infos: Vec<RM_PROCESS_INFO> = Vec::with_capacity(needed as usize);
        // SAFETY: `RM_PROCESS_INFO` is POD; resizing to `needed` zeroed entries prepares writable buffer.
        infos.resize_with(needed as usize, || unsafe { zeroed() });
        count = needed;
        // SAFETY: `infos` has capacity `count` writable `RM_PROCESS_INFO` structs.
        let rc2 = unsafe {
            RmGetList(
                session,
                &mut needed,
                &mut count,
                infos.as_mut_ptr(),
                &mut reboot_reasons,
            )
        };
        if rc2 != 0 && rc2 != ERROR_MORE_DATA {
            return Vec::new();
        }

        let self_pid = std::process::id();
        let mut pids = BTreeSet::new();
        for info in infos.into_iter().take(count as usize) {
            let pid = info.Process.dwProcessId;
            if pid != 0 && pid != self_pid {
                pids.insert(pid);
            }
        }
        pids.into_iter().collect()
    }

    /// Return `true` when the current Windows process token has elevated privileges.
    pub fn is_process_elevated() -> bool {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `token` is a valid out pointer.
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if opened == 0 {
            return false;
        }
        let _guard = HandleGuard(token);

        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        // SAFETY: `token` is a valid `TOKEN_QUERY` handle; `elevation` is writable for `size_of::<TOKEN_ELEVATION>()`.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            )
        };
        ok != 0 && elevation.TokenIsElevated != 0
    }

    /// Query Windows registry `HKLM\SYSTEM\CurrentControlSet\Control\FileSystem\LongPathsEnabled`.
    pub fn are_long_paths_enabled() -> Option<bool> {
        let subkey: Vec<u16> = "SYSTEM\\CurrentControlSet\\Control\\FileSystem\0"
            .encode_utf16()
            .collect();
        let value_name: Vec<u16> = "LongPathsEnabled\0".encode_utf16().collect();
        let mut hkey: HKEY = std::ptr::null_mut();

        // SAFETY: `subkey` is null-terminated UTF-16; `hkey` receives the opened key handle.
        let rc =
            unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc != 0 {
            return None;
        }

        let mut data: u32 = 0;
        let mut data_size: u32 = size_of::<u32>() as u32;
        let mut reg_type: u32 = 0;
        // SAFETY: `hkey` is open; `data` points to 4 writable bytes and `data_size` specifies 4.
        let qrc = unsafe {
            RegQueryValueExW(
                hkey,
                value_name.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                (&mut data as *mut u32).cast(),
                &mut data_size,
            )
        };
        // SAFETY: `hkey` was successfully opened by `RegOpenKeyExW`.
        unsafe {
            RegCloseKey(hkey);
        }
        if qrc == 0 {
            Some(data == 1)
        } else {
            Some(false)
        }
    }

    /// Read or initialize the NTFS USN journal for the volume containing `root_path`.
    ///
    /// Degrades gracefully with `JournalQueryOutcome::Unavailable` if the
    /// volume is not NTFS or if the current unelevated process receives `ERROR_ACCESS_DENIED`.
    pub fn read_incremental_journal(
        root_path: &Path,
        previous: Option<&IncrementalCursor>,
    ) -> JournalQueryOutcome {
        let stripped = strip_extended_prefix(root_path);
        let drive_prefix = match stripped.components().next() {
            Some(std::path::Component::Prefix(p)) => {
                let s = p.as_os_str().to_string_lossy();
                if s.len() == 2 && s.ends_with(':') {
                    s.into_owned()
                } else {
                    return JournalQueryOutcome::Unavailable {
                        reason: format!(
                            "USN journal requires a local drive letter root, got '{s}'"
                        ),
                    };
                }
            }
            _ => {
                return JournalQueryOutcome::Unavailable {
                    reason: format!("could not resolve drive letter for {}", stripped.display()),
                }
            }
        };

        let volume_device = format!(r"\\.\{drive_prefix}");
        let wide_vol: Vec<u16> = volume_device
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        // SAFETY: `wide_vol` is null-terminated `\\.\X:`; opened read-only for FSCTL journal queries.
        let vol_handle = unsafe {
            CreateFileW(
                wide_vol.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };

        if vol_handle == INVALID_HANDLE_VALUE {
            // SAFETY: reads thread-local last error from failed `CreateFileW`.
            let err = unsafe { GetLastError() };
            let detail = if err == ERROR_ACCESS_DENIED {
                "NTFS USN journal requires administrator elevation (ERROR_ACCESS_DENIED); falling back to full walk".to_string()
            } else {
                format!("failed to open volume {volume_device} (win32 error {err}); falling back to full walk")
            };
            return JournalQueryOutcome::Unavailable { reason: detail };
        }
        let _vol_guard = HandleGuard(vol_handle);

        let mut journal_data: USN_JOURNAL_DATA_V0 = unsafe {
            // SAFETY: POD struct zero-initialized before DeviceIoControl output.
            zeroed()
        };
        let mut bytes_returned: u32 = 0;

        // SAFETY: `vol_handle` is valid; `journal_data` receives `USN_JOURNAL_DATA_V0`.
        let mut queried = unsafe {
            DeviceIoControl(
                vol_handle,
                FSCTL_QUERY_USN_JOURNAL,
                std::ptr::null(),
                0,
                (&mut journal_data as *mut USN_JOURNAL_DATA_V0).cast(),
                size_of::<USN_JOURNAL_DATA_V0>() as u32,
                &mut bytes_returned,
                std::ptr::null_mut(),
            )
        };

        if queried == 0 {
            // SAFETY: reads error from failed `DeviceIoControl`.
            let err = unsafe { GetLastError() };
            if err == ERROR_JOURNAL_NOT_ACTIVE {
                let create_data = CREATE_USN_JOURNAL_DATA {
                    MaximumSize: USN_DEFAULT_MAX_SIZE,
                    AllocationDelta: USN_DEFAULT_ALLOC_DELTA,
                };
                let mut ignored: u32 = 0;
                // SAFETY: `vol_handle` is valid; `create_data` is valid input struct.
                let created = unsafe {
                    DeviceIoControl(
                        vol_handle,
                        FSCTL_CREATE_USN_JOURNAL,
                        (&create_data as *const CREATE_USN_JOURNAL_DATA).cast(),
                        size_of::<CREATE_USN_JOURNAL_DATA>() as u32,
                        std::ptr::null_mut(),
                        0,
                        &mut ignored,
                        std::ptr::null_mut(),
                    )
                };
                if created == 0 {
                    // SAFETY: reads error from failed `FSCTL_CREATE_USN_JOURNAL`.
                    let cerr = unsafe { GetLastError() };
                    return JournalQueryOutcome::Unavailable {
                        reason: format!(
                            "USN journal inactive on {volume_device} and FSCTL_CREATE_USN_JOURNAL failed (win32 error {cerr}); falling back to full walk"
                        ),
                    };
                }
                // SAFETY: retry query after journal creation.
                queried = unsafe {
                    DeviceIoControl(
                        vol_handle,
                        FSCTL_QUERY_USN_JOURNAL,
                        std::ptr::null(),
                        0,
                        (&mut journal_data as *mut USN_JOURNAL_DATA_V0).cast(),
                        size_of::<USN_JOURNAL_DATA_V0>() as u32,
                        &mut bytes_returned,
                        std::ptr::null_mut(),
                    )
                };
            } else {
                return JournalQueryOutcome::Unavailable {
                    reason: format!(
                        "FSCTL_QUERY_USN_JOURNAL failed on {volume_device} (win32 error {err}); falling back to full walk"
                    ),
                };
            }
        }

        if queried == 0 {
            return JournalQueryOutcome::Unavailable {
                reason: format!(
                    "unable to query USN journal on {volume_device}; falling back to full walk"
                ),
            };
        }

        let start_usn = match previous {
            Some(IncrementalCursor::NtfsUsn {
                journal_id,
                next_usn,
                ..
            }) if *journal_id == journal_data.UsnJournalID
                && *next_usn >= journal_data.LowestValidUsn =>
            {
                *next_usn
            }
            Some(IncrementalCursor::NtfsUsn { .. }) => {
                // Journal ID changed or cursor fell behind LowestValidUsn -> must full-walk to resync.
                return JournalQueryOutcome::Unavailable {
                    reason: format!(
                        "NTFS USN cursor on {volume_device} expired or journal rotated; running full walk to resync cursor"
                    ),
                };
            }
            _ => {
                // First run: record current NextUsn cursor after a baseline full walk.
                return JournalQueryOutcome::Unavailable {
                    reason: format!(
                        "no prior USN cursor for {volume_device}; running baseline full walk and saving NextUsn={}",
                        journal_data.NextUsn
                    ),
                };
            }
        };

        let mut read_req = READ_USN_JOURNAL_DATA_V0 {
            StartUsn: start_usn,
            ReasonMask: u32::MAX,
            ReturnOnlyOnClose: 0,
            Timeout: 0,
            BytesToWaitFor: 0,
            UsnJournalID: journal_data.UsnJournalID,
        };

        let mut buf = vec![0u8; USN_READ_BUFFER_BYTES];
        let mut changed_paths = Vec::new();

        loop {
            let mut returned: u32 = 0;
            // SAFETY: `vol_handle` is valid; `read_req` is valid input; `buf` provides `USN_READ_BUFFER_BYTES` writable bytes.
            let ok = unsafe {
                DeviceIoControl(
                    vol_handle,
                    FSCTL_READ_USN_JOURNAL,
                    (&read_req as *const READ_USN_JOURNAL_DATA_V0).cast(),
                    size_of::<READ_USN_JOURNAL_DATA_V0>() as u32,
                    buf.as_mut_ptr().cast(),
                    buf.len() as u32,
                    &mut returned,
                    std::ptr::null_mut(),
                )
            };

            if ok == 0 {
                // SAFETY: reads error from failed `FSCTL_READ_USN_JOURNAL`.
                let err = unsafe { GetLastError() };
                if err == ERROR_HANDLE_EOF {
                    break;
                }
                return JournalQueryOutcome::Unavailable {
                    reason: format!(
                        "FSCTL_READ_USN_JOURNAL failed on {volume_device} (win32 error {err}); falling back to full walk"
                    ),
                };
            }

            let ret_len = returned as usize;
            if ret_len <= size_of::<i64>() {
                break;
            }

            // First 8 bytes of output buffer are the next USN to continue from.
            // SAFETY: `ret_len > 8` checked immediately above, so `buf[..8]` is in-bounds.
            let next_usn = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<i64>()) };
            let mut offset = size_of::<i64>();

            while offset + size_of::<u32>() + size_of::<u16>() * 2 <= ret_len {
                // SAFETY: offset + 8 <= ret_len verified; `read_unaligned` handles arbitrary record alignment.
                let record_len = unsafe {
                    std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<u32>()) as usize
                };
                if record_len == 0 || offset + record_len > ret_len {
                    break;
                }
                // SAFETY: offset + 6 <= ret_len verified.
                let major_ver = unsafe {
                    std::ptr::read_unaligned(
                        buf.as_ptr().add(offset + size_of::<u32>()).cast::<u16>(),
                    )
                };

                if major_ver == 2 && record_len >= size_of::<USN_RECORD_V2>() {
                    // SAFETY: `record_len >= size_of::<USN_RECORD_V2>()` and `offset + record_len <= ret_len`.
                    let rec = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<USN_RECORD_V2>())
                    };
                    if let Some(resolved) =
                        resolve_usn_v2_path(vol_handle, &rec, &buf[offset..offset + record_len])
                    {
                        changed_paths.push(resolved);
                    }
                } else if major_ver == 3 && record_len >= size_of::<USN_RECORD_V3>() {
                    // SAFETY: `record_len >= size_of::<USN_RECORD_V3>()` and `offset + record_len <= ret_len`.
                    let rec = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<USN_RECORD_V3>())
                    };
                    if let Some(resolved) =
                        resolve_usn_v3_path(vol_handle, &rec, &buf[offset..offset + record_len])
                    {
                        changed_paths.push(resolved);
                    }
                }

                offset += record_len;
            }

            if next_usn <= read_req.StartUsn {
                break;
            }
            read_req.StartUsn = next_usn;
        }

        JournalQueryOutcome::Changes {
            changed_paths,
            next_cursor: IncrementalCursor::NtfsUsn {
                volume_root: drive_prefix,
                journal_id: journal_data.UsnJournalID,
                next_usn: read_req.StartUsn,
            },
            overflowed: false,
        }
    }

    /// Capture a baseline NTFS USN cursor without needing historical records.
    pub fn snapshot_baseline_cursor(root_path: &Path) -> Option<IncrementalCursor> {
        let stripped = strip_extended_prefix(root_path);
        let drive_prefix = match stripped.components().next() {
            Some(std::path::Component::Prefix(p)) => {
                let s = p.as_os_str().to_string_lossy();
                if s.len() == 2 && s.ends_with(':') {
                    s.into_owned()
                } else {
                    return None;
                }
            }
            _ => return None,
        };
        let volume_device = format!(r"\\.\{drive_prefix}");
        let wide_vol: Vec<u16> = volume_device
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `wide_vol` is null-terminated `\\.\X:`.
        let vol_handle = unsafe {
            CreateFileW(
                wide_vol.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if vol_handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let _guard = HandleGuard(vol_handle);
        let mut journal_data: USN_JOURNAL_DATA_V0 = unsafe {
            // SAFETY: zero-initialized POD struct.
            zeroed()
        };
        let mut bytes_returned: u32 = 0;
        // SAFETY: `vol_handle` is valid; `journal_data` receives `USN_JOURNAL_DATA_V0`.
        let ok = unsafe {
            DeviceIoControl(
                vol_handle,
                FSCTL_QUERY_USN_JOURNAL,
                std::ptr::null(),
                0,
                (&mut journal_data as *mut USN_JOURNAL_DATA_V0).cast(),
                size_of::<USN_JOURNAL_DATA_V0>() as u32,
                &mut bytes_returned,
                std::ptr::null_mut(),
            )
        };
        if ok != 0 {
            Some(IncrementalCursor::NtfsUsn {
                volume_root: drive_prefix,
                journal_id: journal_data.UsnJournalID,
                next_usn: journal_data.NextUsn,
            })
        } else {
            None
        }
    }

    fn resolve_usn_v2_path(
        vol_handle: HANDLE,
        rec: &USN_RECORD_V2,
        raw_rec: &[u8],
    ) -> Option<PathBuf> {
        let name = extract_utf16_name(
            raw_rec,
            rec.FileNameOffset as usize,
            rec.FileNameLength as usize,
        )?;
        let desc = FILE_ID_DESCRIPTOR {
            dwSize: size_of::<FILE_ID_DESCRIPTOR>() as u32,
            Type: FileIdType,
            Anonymous: FILE_ID_DESCRIPTOR_0 {
                FileId: rec.ParentFileReferenceNumber as i64,
            },
        };
        resolve_parent_plus_name(vol_handle, &desc, &name)
    }

    fn resolve_usn_v3_path(
        vol_handle: HANDLE,
        rec: &USN_RECORD_V3,
        raw_rec: &[u8],
    ) -> Option<PathBuf> {
        let name = extract_utf16_name(
            raw_rec,
            rec.FileNameOffset as usize,
            rec.FileNameLength as usize,
        )?;
        let desc = FILE_ID_DESCRIPTOR {
            dwSize: size_of::<FILE_ID_DESCRIPTOR>() as u32,
            Type: ExtendedFileIdType,
            Anonymous: FILE_ID_DESCRIPTOR_0 {
                ExtendedFileId: rec.ParentFileReferenceNumber,
            },
        };
        resolve_parent_plus_name(vol_handle, &desc, &name)
    }

    fn extract_utf16_name(raw_rec: &[u8], offset: usize, byte_len: usize) -> Option<OsString> {
        if offset.checked_add(byte_len)? > raw_rec.len() || !byte_len.is_multiple_of(2) {
            return None;
        }
        let slice = &raw_rec[offset..offset + byte_len];
        let u16s: Vec<u16> = slice
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        Some(OsString::from_wide(&u16s))
    }

    fn resolve_parent_plus_name(
        vol_handle: HANDLE,
        parent_desc: &FILE_ID_DESCRIPTOR,
        child_name: &OsString,
    ) -> Option<PathBuf> {
        // SAFETY: `vol_handle` and `parent_desc` are valid; opens parent dir handle without following reparse points.
        let parent_h = unsafe {
            OpenFileById(
                vol_handle,
                parent_desc,
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            )
        };
        if parent_h == INVALID_HANDLE_VALUE {
            return None;
        }
        let _guard = HandleGuard(parent_h);

        let mut buf = vec![0u16; 1024];
        // SAFETY: `parent_h` is valid; `buf` is writable for `buf.len()` UTF-16 elements.
        let len = unsafe {
            GetFinalPathNameByHandleW(
                parent_h,
                buf.as_mut_ptr(),
                buf.len() as u32,
                VOLUME_NAME_DOS_FLAG,
            )
        };
        if len == 0 || (len as usize) >= buf.len() {
            return None;
        }
        let parent_path = PathBuf::from(OsString::from_wide(&buf[..len as usize]));
        Some(strip_extended_prefix(&parent_path).join(child_name))
    }

    /// Enumerate live TCP LISTEN and UDP bound sockets via `GetExtendedTcpTable`
    /// (`TCP_TABLE_OWNER_PID_LISTENER`) and `GetExtendedUdpTable` (`UDP_TABLE_OWNER_PID`)
    /// across both IPv4 (`AF_INET`) and IPv6 (`AF_INET6`).
    pub fn list_listening_sockets() -> Vec<RawSocketListener> {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let mut out = Vec::new();
        const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
        const NO_ERROR: u32 = 0;

        let mut size: u32 = 0;
        // SAFETY: Query required buffer size with null pointer.
        let rc = unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if (rc == ERROR_INSUFFICIENT_BUFFER || rc == NO_ERROR) && size >= size_of::<u32>() as u32 {
            let mut buf = vec![0u8; size as usize];
            // SAFETY: `buf` is at least `size` writable bytes.
            let rc2 = unsafe {
                GetExtendedTcpTable(
                    buf.as_mut_ptr().cast(),
                    &mut size,
                    0,
                    AF_INET as u32,
                    TCP_TABLE_OWNER_PID_LISTENER,
                    0,
                )
            };
            if rc2 == NO_ERROR && buf.len() >= size_of::<u32>() {
                // SAFETY: First 4 bytes hold `dwNumEntries` in `MIB_TCPTABLE_OWNER_PID`.
                let num = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<u32>()) } as usize;
                let rows_offset = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
                let row_size = size_of::<MIB_TCPROW_OWNER_PID>();
                for i in 0..num {
                    let off = rows_offset + i * row_size;
                    if off + row_size > buf.len() {
                        break;
                    }
                    // SAFETY: Bounds verified immediately above.
                    let row = unsafe {
                        std::ptr::read_unaligned(
                            buf.as_ptr().add(off).cast::<MIB_TCPROW_OWNER_PID>(),
                        )
                    };
                    let ip = IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()));
                    let port = u16::from_be(row.dwLocalPort as u16);
                    out.push(RawSocketListener {
                        protocol: SocketProtocol::Tcp,
                        local_ip: ip,
                        port,
                        pid: row.dwOwningPid,
                    });
                }
            }
        }

        let mut size6: u32 = 0;
        // SAFETY: Query required buffer size for IPv6 table.
        let rc6 = unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size6,
                0,
                AF_INET6 as u32,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if (rc6 == ERROR_INSUFFICIENT_BUFFER || rc6 == NO_ERROR) && size6 >= size_of::<u32>() as u32
        {
            let mut buf = vec![0u8; size6 as usize];
            // SAFETY: `buf` is sized for `size6` bytes.
            let rc2 = unsafe {
                GetExtendedTcpTable(
                    buf.as_mut_ptr().cast(),
                    &mut size6,
                    0,
                    AF_INET6 as u32,
                    TCP_TABLE_OWNER_PID_LISTENER,
                    0,
                )
            };
            if rc2 == NO_ERROR && buf.len() >= size_of::<u32>() {
                // SAFETY: First 4 bytes hold `dwNumEntries`.
                let num = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<u32>()) } as usize;
                let rows_offset = std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
                let row_size = size_of::<MIB_TCP6ROW_OWNER_PID>();
                for i in 0..num {
                    let off = rows_offset + i * row_size;
                    if off + row_size > buf.len() {
                        break;
                    }
                    // SAFETY: Bounds verified immediately above.
                    let row = unsafe {
                        std::ptr::read_unaligned(
                            buf.as_ptr().add(off).cast::<MIB_TCP6ROW_OWNER_PID>(),
                        )
                    };
                    let ip = IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr));
                    let port = u16::from_be(row.dwLocalPort as u16);
                    out.push(RawSocketListener {
                        protocol: SocketProtocol::Tcp,
                        local_ip: ip,
                        port,
                        pid: row.dwOwningPid,
                    });
                }
            }
        }

        let mut usize4: u32 = 0;
        // SAFETY: Query required buffer size for UDP IPv4 table.
        let urc = unsafe {
            GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut usize4,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if (urc == ERROR_INSUFFICIENT_BUFFER || urc == NO_ERROR)
            && usize4 >= size_of::<u32>() as u32
        {
            let mut buf = vec![0u8; usize4 as usize];
            // SAFETY: `buf` is sized for `usize4` bytes.
            let urc2 = unsafe {
                GetExtendedUdpTable(
                    buf.as_mut_ptr().cast(),
                    &mut usize4,
                    0,
                    AF_INET as u32,
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            };
            if urc2 == NO_ERROR && buf.len() >= size_of::<u32>() {
                // SAFETY: First 4 bytes hold `dwNumEntries`.
                let num = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<u32>()) } as usize;
                let rows_offset = std::mem::offset_of!(MIB_UDPTABLE_OWNER_PID, table);
                let row_size = size_of::<MIB_UDPROW_OWNER_PID>();
                for i in 0..num {
                    let off = rows_offset + i * row_size;
                    if off + row_size > buf.len() {
                        break;
                    }
                    // SAFETY: Bounds verified immediately above.
                    let row = unsafe {
                        std::ptr::read_unaligned(
                            buf.as_ptr().add(off).cast::<MIB_UDPROW_OWNER_PID>(),
                        )
                    };
                    let ip = IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()));
                    let port = u16::from_be(row.dwLocalPort as u16);
                    out.push(RawSocketListener {
                        protocol: SocketProtocol::Udp,
                        local_ip: ip,
                        port,
                        pid: row.dwOwningPid,
                    });
                }
            }
        }

        let mut usize6: u32 = 0;
        // SAFETY: Query required buffer size for UDP IPv6 table.
        let urc6 = unsafe {
            GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut usize6,
                0,
                AF_INET6 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if (urc6 == ERROR_INSUFFICIENT_BUFFER || urc6 == NO_ERROR)
            && usize6 >= size_of::<u32>() as u32
        {
            let mut buf = vec![0u8; usize6 as usize];
            // SAFETY: `buf` is sized for `usize6` bytes.
            let urc2 = unsafe {
                GetExtendedUdpTable(
                    buf.as_mut_ptr().cast(),
                    &mut usize6,
                    0,
                    AF_INET6 as u32,
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            };
            if urc2 == NO_ERROR && buf.len() >= size_of::<u32>() {
                // SAFETY: First 4 bytes hold `dwNumEntries`.
                let num = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<u32>()) } as usize;
                let rows_offset = std::mem::offset_of!(MIB_UDP6TABLE_OWNER_PID, table);
                let row_size = size_of::<MIB_UDP6ROW_OWNER_PID>();
                for i in 0..num {
                    let off = rows_offset + i * row_size;
                    if off + row_size > buf.len() {
                        break;
                    }
                    // SAFETY: Bounds verified immediately above.
                    let row = unsafe {
                        std::ptr::read_unaligned(
                            buf.as_ptr().add(off).cast::<MIB_UDP6ROW_OWNER_PID>(),
                        )
                    };
                    let ip = IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr));
                    let port = u16::from_be(row.dwLocalPort as u16);
                    out.push(RawSocketListener {
                        protocol: SocketProtocol::Udp,
                        local_ip: ip,
                        port,
                        pid: row.dwOwningPid,
                    });
                }
            }
        }

        out
    }

    /// Query real process start time (Unix seconds) via `GetProcessTimes` and full
    /// executable path via `QueryFullProcessImageNameW`.
    pub fn query_process_times_and_image(pid: u32) -> (Option<u64>, Option<PathBuf>) {
        const WINDOWS_TO_UNIX_EPOCH_100NS: u64 = 116_444_736_000_000_000;

        // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` for `pid`.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return (None, None);
        }
        let _guard = HandleGuard(handle);

        let mut creation: FILETIME = unsafe {
            // SAFETY: POD zero initialization.
            zeroed()
        };
        let mut exit_t: FILETIME = unsafe {
            // SAFETY: POD zero initialization.
            zeroed()
        };
        let mut kernel_t: FILETIME = unsafe {
            // SAFETY: POD zero initialization.
            zeroed()
        };
        let mut user_t: FILETIME = unsafe {
            // SAFETY: POD zero initialization.
            zeroed()
        };

        // SAFETY: `handle` is valid; pointers receive `FILETIME` values.
        let ok_times = unsafe {
            GetProcessTimes(
                handle,
                &mut creation,
                &mut exit_t,
                &mut kernel_t,
                &mut user_t,
            )
        };
        let start_unix = if ok_times != 0 {
            let ticks = ((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64);
            ticks
                .checked_sub(WINDOWS_TO_UNIX_EPOCH_100NS)
                .map(|d| d / 10_000_000)
        } else {
            None
        };

        let mut buf = vec![0u16; 1024];
        let mut len: u32 = buf.len() as u32;
        // SAFETY: `handle` is valid; `buf` has `len` writable UTF-16 elements.
        let ok_img = unsafe {
            QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
        };
        let image = if ok_img != 0 && len > 0 {
            Some(PathBuf::from(OsString::from_wide(&buf[..len as usize])))
        } else {
            None
        };

        (start_unix, image)
    }

    pub fn terminate_process_graceful(pid: u32) -> std::io::Result<()> {
        let _ = std::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string()])
            .output();
        Ok(())
    }

    pub fn terminate_process_force(pid: u32) -> std::io::Result<()> {
        // SAFETY: `OpenProcess` with `PROCESS_TERMINATE` on `pid`.
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if handle.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let _guard = HandleGuard(handle);
        // SAFETY: `handle` is an open `PROCESS_TERMINATE` handle.
        let ok = unsafe { TerminateProcess(handle, 1) };
        if ok == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

// ============================================================================
// Unix implementation (Linux + macOS)
// ============================================================================
#[cfg(unix)]
mod imp {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    pub fn query_fs_identity(path: &Path) -> Result<OsFsIdentity, String> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|e| format!("interior NUL in path {}: {e}", path.display()))?;

        // SAFETY: `statfs` is initialized to zero and populated by POSIX/BSD/Linux `libc::statfs`.
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c_path` is NUL-terminated and `st` is valid writable memory.
        let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut st) };
        if rc != 0 {
            return Err(format!(
                "statfs failed for {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }

        let (fs_kind, btrfs_subvol_id) = decode_unix_fs(&st, path);
        let mut hasher = blake3::Hasher::new();
        // SAFETY: `st.f_fsid` is a plain C struct of integers returned by `statfs`.
        let fsid_bytes: &[u8] = unsafe {
            std::slice::from_raw_parts(
                (&st.f_fsid as *const libc::fsid_t).cast::<u8>(),
                std::mem::size_of::<libc::fsid_t>(),
            )
        };
        hasher.update(fsid_bytes);
        hasher.update(b"\0");
        hasher.update(fs_kind.as_bytes());
        if let Some(subvol) = btrfs_subvol_id {
            hasher.update(b"\0btrfs:");
            hasher.update(&subvol.to_le_bytes());
        }
        let device_hex = hasher.finalize().to_hex()[..16].to_string();

        Ok(OsFsIdentity {
            device_hex,
            fs_kind,
            btrfs_subvol_id,
        })
    }

    #[cfg(target_os = "linux")]
    fn decode_unix_fs(st: &libc::statfs, path: &Path) -> (String, Option<u64>) {
        // Linux `statfs.f_type` magic constants from `<linux/magic.h>`.
        const BTRFS_SUPER_MAGIC: i64 = 0x9123_683E;
        const EXT4_SUPER_MAGIC: i64 = 0xEF53;
        const XFS_SUPER_MAGIC: i64 = 0x5846_5342;
        const NFS_SUPER_MAGIC: i64 = 0x6969;
        const SMB_SUPER_MAGIC: i64 = 0x517B;
        const SMB2_MAGIC_NUMBER: i64 = 0xFE53_4D42_u32 as i64;
        const OVERLAYFS_SUPER_MAGIC: i64 = 0x794C_7630;
        const V9FS_MAGIC: i64 = 0x0102_1997;
        const FUSE_SUPER_MAGIC: i64 = 0x6573_5546;
        const ZFS_SUPER_MAGIC: i64 = 0x2FC1_2FC1;
        const TMPFS_MAGIC: i64 = 0x0102_1994;

        let ftype = st.f_type as i64;
        let name = match ftype {
            BTRFS_SUPER_MAGIC => "btrfs".to_string(),
            EXT4_SUPER_MAGIC => "ext4".to_string(),
            XFS_SUPER_MAGIC => "xfs".to_string(),
            NFS_SUPER_MAGIC => "nfs".to_string(),
            SMB_SUPER_MAGIC | SMB2_MAGIC_NUMBER => "smb".to_string(),
            OVERLAYFS_SUPER_MAGIC => "overlayfs".to_string(),
            V9FS_MAGIC => "9p".to_string(),
            FUSE_SUPER_MAGIC => "fuse".to_string(),
            ZFS_SUPER_MAGIC => "zfs".to_string(),
            TMPFS_MAGIC => "tmpfs".to_string(),
            other => format!("linux-0x{other:x}"),
        };

        let subvol = if ftype == BTRFS_SUPER_MAGIC {
            query_btrfs_subvol_id(path)
        } else {
            None
        };
        (name, subvol)
    }

    #[cfg(target_os = "linux")]
    fn query_btrfs_subvol_id(path: &Path) -> Option<u64> {
        use std::os::unix::io::AsRawFd;

        // `BTRFS_IOC_GET_SUBVOL_INFO` (`_IOR(0x94, 60, struct btrfs_ioctl_get_subvol_info_args)` = 0x8200_943c
        // / `FS_IOC_GET_SUBVOL_INFO` = 0x8020_943c or 512-byte struct depending on kernel header).
        // `btrfs_ioctl_get_subvol_info_args` is 512 bytes with `treeid: u64` at offset 0.
        const FS_IOC_GET_SUBVOL_INFO: libc::Ioctl = 0x8200_943c_u32 as libc::Ioctl;

        #[repr(C)]
        struct BtrfsSubvolInfoArgs {
            treeid: u64,
            _rest: [u8; 504],
        }

        let file = std::fs::File::open(path).ok()?;
        let mut args = BtrfsSubvolInfoArgs {
            treeid: 0,
            _rest: [0u8; 504],
        };
        // SAFETY: `file` is a valid open fd on btrfs; `args` matches the 512-byte kernel `btrfs_ioctl_get_subvol_info_args` layout.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_GET_SUBVOL_INFO, &mut args) };
        if rc == 0 && args.treeid != 0 {
            Some(args.treeid)
        } else {
            None
        }
    }

    #[cfg(target_os = "macos")]
    fn decode_unix_fs(st: &libc::statfs, _path: &Path) -> (String, Option<u64>) {
        // Safe NUL-terminated extraction without raw pointer dereference.
        let bytes: Vec<u8> = st
            .f_fstypename
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c as u8)
            .collect();
        (String::from_utf8_lossy(&bytes).to_string(), None)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn decode_unix_fs(_st: &libc::statfs, _path: &Path) -> (String, Option<u64>) {
        ("unix-fs".to_string(), None)
    }

    pub fn query_allocated_bytes(path: &Path) -> Option<u64> {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(path).ok()?;
        Some(meta.blocks().saturating_mul(POSIX_STAT_BLOCK_BYTES))
    }

    pub fn query_link_count(path: &Path) -> Option<u64> {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(path).ok()?;
        Some(meta.nlink())
    }

    pub fn find_open_handles_in_dir(dir: &Path) -> Vec<u32> {
        use std::collections::BTreeSet;
        let Ok(canon_dir) = std::fs::canonicalize(dir) else {
            return Vec::new();
        };
        let self_pid = std::process::id();
        let mut pids = BTreeSet::new();

        #[cfg(target_os = "linux")]
        {
            if let Ok(proc_entries) = std::fs::read_dir("/proc") {
                for proc_entry in proc_entries.flatten() {
                    let Ok(pid) = proc_entry.file_name().to_string_lossy().parse::<u32>() else {
                        continue;
                    };
                    if pid == 0 || pid == self_pid {
                        continue;
                    }
                    let proc_path = proc_entry.path();
                    if let Ok(cwd) = std::fs::read_link(proc_path.join("cwd")) {
                        if cwd.starts_with(&canon_dir) {
                            pids.insert(pid);
                            continue;
                        }
                    }
                    if let Ok(fds) = std::fs::read_dir(proc_path.join("fd")) {
                        for fd in fds.flatten() {
                            if let Ok(target) = std::fs::read_link(fd.path()) {
                                if target.starts_with(&canon_dir) {
                                    pids.insert(pid);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }

        #[cfg(target_os = "macos")]
        {
            if let Ok(out) = std::process::Command::new("lsof")
                .args(["-F", "p", "+D"])
                .arg(&canon_dir)
                .output()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    if let Some(rest) = line.strip_prefix('p') {
                        if let Ok(pid) = rest.trim().parse::<u32>() {
                            if pid != 0 && pid != self_pid {
                                pids.insert(pid);
                            }
                        }
                    }
                }
            }
        }

        pids.into_iter().collect()
    }

    /// Copy-on-write reflink clone using platform FFI:
    /// - macOS APFS: `clonefile(2)`
    /// - Linux btrfs / XFS: `ioctl(dst_fd, FICLONE, src_fd)` (`0x4004_9409`)
    ///
    /// Preserves the real OS `io::Error` (`ENOTSUP` / `EOPNOTSUPP` vs `EXDEV`).
    pub fn reflink_file(src: &Path, dst: &Path) -> std::io::Result<()> {
        #[cfg(target_os = "macos")]
        {
            extern "C" {
                fn clonefile(
                    src: *const libc::c_char,
                    dst: *const libc::c_char,
                    flags: u32,
                ) -> libc::c_int;
            }
            let c_src = CString::new(src.as_os_str().as_bytes())
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
            let c_dst = CString::new(dst.as_os_str().as_bytes())
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
            // SAFETY: `c_src` and `c_dst` are valid NUL-terminated OS byte strings
            // that outlive the `clonefile(2)` call; `flags = 0` performs a standard clone.
            let rc = unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) };
            if rc == 0 {
                Ok(())
            } else {
                let err = std::io::Error::last_os_error();
                let _ = std::fs::remove_file(dst);
                Err(err)
            }
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::io::AsRawFd;
            // Linux `<linux/fs.h>` `FICLONE` (`_IOW(0x94, 9, int)` = 0x4004_9409).
            const FICLONE: libc::Ioctl = 0x4004_9409_u32 as libc::Ioctl;
            let src_file = std::fs::File::open(src)?;
            let dst_file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dst)?;
            // SAFETY: `dst_file` and `src_file` are valid open file descriptors;
            // `FICLONE` takes `src_fd` as an `int` and clones extents into `dst_file`.
            let rc = unsafe { libc::ioctl(dst_file.as_raw_fd(), FICLONE, src_file.as_raw_fd()) };
            if rc == 0 {
                Ok(())
            } else {
                let err = std::io::Error::last_os_error();
                drop(dst_file);
                let _ = std::fs::remove_file(dst);
                Err(err)
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (src, dst);
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "reflink not supported on this Unix platform",
            ))
        }
    }

    pub fn try_reflink_file(src: &Path, dst: &Path) -> std::io::Result<bool> {
        match reflink_file(src, dst) {
            Ok(()) => Ok(true),
            Err(e) if super::is_reflink_unsupported_error(&e) => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub fn list_listening_sockets() -> Vec<RawSocketListener> {
        #[cfg(target_os = "linux")]
        {
            if let Some(list) = parse_linux_proc_net_listen() {
                return list;
            }
            return parse_linux_ss_fallback();
        }
        #[cfg(target_os = "macos")]
        {
            return parse_macos_lsof_fallback();
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            Vec::new()
        }
    }

    #[cfg(target_os = "linux")]
    fn parse_linux_proc_net_listen() -> Option<Vec<RawSocketListener>> {
        use std::collections::HashMap;
        let tcp4 = std::fs::read_to_string("/proc/net/tcp").ok();
        let tcp6 = std::fs::read_to_string("/proc/net/tcp6").ok();
        if tcp4.is_none() && tcp6.is_none() {
            return None;
        }

        let mut inode_to_pid: HashMap<u64, u32> = HashMap::new();
        if let Ok(proc_entries) = std::fs::read_dir("/proc") {
            for entry in proc_entries.flatten() {
                let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                    continue;
                };
                if let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) {
                    for fd in fds.flatten() {
                        if let Ok(target) = std::fs::read_link(fd.path()) {
                            let s = target.to_string_lossy();
                            if let Some(inner) =
                                s.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']'))
                            {
                                if let Ok(ino) = inner.parse::<u64>() {
                                    inode_to_pid.insert(ino, pid);
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut out = Vec::new();
        for (content, is_v6) in [(tcp4, false), (tcp6, true)] {
            let Some(text) = content else {
                continue;
            };
            for line in text.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 10 || cols[3] != "0A" {
                    continue;
                }
                let Some((ip, port)) = parse_proc_net_addr(cols[1], is_v6) else {
                    continue;
                };
                let Ok(inode) = cols[9].parse::<u64>() else {
                    continue;
                };
                if let Some(&pid) = inode_to_pid.get(&inode) {
                    out.push(RawSocketListener {
                        protocol: SocketProtocol::Tcp,
                        local_ip: ip,
                        port,
                        pid,
                    });
                }
            }
        }
        Some(out)
    }

    #[cfg(target_os = "linux")]
    fn parse_proc_net_addr(hex_addr_port: &str, is_v6: bool) -> Option<(IpAddr, u16)> {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let (addr_hex, port_hex) = hex_addr_port.split_once(':')?;
        let port = u16::from_str_radix(port_hex, 16).ok()?;
        if !is_v6 {
            let raw = u32::from_str_radix(addr_hex, 16).ok()?;
            Some((IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes())), port))
        } else if addr_hex.len() == 32 {
            let mut bytes = [0u8; 16];
            for i in 0..4 {
                let word = u32::from_str_radix(&addr_hex[i * 8..(i + 1) * 8], 16).ok()?;
                bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
            }
            Some((IpAddr::V6(Ipv6Addr::from(bytes)), port))
        } else {
            None
        }
    }

    #[cfg(target_os = "linux")]
    fn parse_linux_ss_fallback() -> Vec<RawSocketListener> {
        let Ok(out) = std::process::Command::new("ss").args(["-Hlptn"]).output() else {
            return Vec::new();
        };
        let mut results = Vec::new();
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 5 {
                continue;
            }
            if let Some((ip, port)) = parse_ip_port_str(cols[3]) {
                if let Some(pid_pos) = line.find("pid=") {
                    let rest = &line[pid_pos + 4..];
                    let pid_str: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                    if let Ok(pid) = pid_str.parse::<u32>() {
                        results.push(RawSocketListener {
                            protocol: SocketProtocol::Tcp,
                            local_ip: ip,
                            port,
                            pid,
                        });
                    }
                }
            }
        }
        results
    }

    #[cfg(target_os = "macos")]
    fn parse_macos_lsof_fallback() -> Vec<RawSocketListener> {
        let Ok(out) = std::process::Command::new("lsof")
            .args(["-iTCP", "-sTCP:LISTEN", "-P", "-n", "-Fpn"])
            .output()
        else {
            return Vec::new();
        };
        let mut results = Vec::new();
        let mut cur_pid: Option<u32> = None;
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if let Some(pid_s) = line.strip_prefix('p') {
                cur_pid = pid_s.trim().parse::<u32>().ok();
            } else if let Some(addr_s) = line.strip_prefix('n') {
                if let (Some(pid), Some((ip, port))) = (cur_pid, parse_ip_port_str(addr_s.trim())) {
                    results.push(RawSocketListener {
                        protocol: SocketProtocol::Tcp,
                        local_ip: ip,
                        port,
                        pid,
                    });
                }
            }
        }
        results
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn parse_ip_port_str(s: &str) -> Option<(IpAddr, u16)> {
        use std::net::Ipv4Addr;
        let (host, port_s) = s.rsplit_once(':')?;
        let port = port_s.parse::<u16>().ok()?;
        let clean_host = host.trim_start_matches('[').trim_end_matches(']');
        if clean_host == "*" {
            return Some((IpAddr::V4(Ipv4Addr::UNSPECIFIED), port));
        }
        clean_host.parse::<IpAddr>().ok().map(|ip| (ip, port))
    }

    pub fn query_process_times_and_image(_pid: u32) -> (Option<u64>, Option<PathBuf>) {
        (None, None)
    }

    pub fn terminate_process_graceful(pid: u32) -> std::io::Result<()> {
        if pid == 0 || pid > i32::MAX as u32 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to signal invalid PID 0 or out-of-range PID",
            ));
        }
        // SAFETY: `pid` is validated in `1..=i32::MAX`; `libc::kill` sends `SIGTERM` to that single PID.
        let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    pub fn terminate_process_force(pid: u32) -> std::io::Result<()> {
        if pid == 0 || pid > i32::MAX as u32 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to signal invalid PID 0 or out-of-range PID",
            ));
        }
        // SAFETY: `pid` is validated in `1..=i32::MAX`; `libc::kill` sends `SIGKILL` to that single PID.
        let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    pub fn is_process_elevated() -> bool {
        // SAFETY: `geteuid()` is a trivial thread-safe POSIX syscall with no pointer arguments.
        unsafe { libc::geteuid() == 0 }
    }

    #[cfg(target_os = "linux")]
    pub fn read_inotify_limit() -> Option<u64> {
        let text = std::fs::read_to_string("/proc/sys/fs/inotify/max_user_watches").ok()?;
        text.trim().parse::<u64>().ok()
    }

    #[cfg(not(target_os = "linux"))]
    pub fn read_inotify_limit() -> Option<u64> {
        None
    }

    pub fn read_incremental_journal(
        _root_path: &Path,
        previous: Option<&IncrementalCursor>,
    ) -> JournalQueryOutcome {
        #[cfg(target_os = "linux")]
        {
            if let Some(limit) = read_inotify_limit() {
                if previous.is_none() {
                    return JournalQueryOutcome::Unavailable {
                        reason: format!(
                            "no persistent inotify cursor for offline scan (fs.inotify.max_user_watches={limit}); running full walk"
                        ),
                    };
                }
            }
        }
        let _ = previous;
        JournalQueryOutcome::Unavailable {
            reason: "offline incremental journal requires a running watcher daemon on Unix; falling back to full walk".to_string(),
        }
    }

    pub fn snapshot_baseline_cursor(_root_path: &Path) -> Option<IncrementalCursor> {
        Some(IncrementalCursor::MtimeSweep {
            last_scan_secs: crate::lock::unix_now_secs(),
        })
    }
}

/// Query real OS filesystem identity for `path`.
pub fn query_os_fs_identity(path: &Path) -> Result<OsFsIdentity, String> {
    imp::query_fs_identity(path)
}

/// Query true allocated disk bytes (`AllocationSize` on Windows, `st_blocks * 512` on Unix)
/// without following symlinks.
pub fn query_allocated_bytes(path: &Path) -> Option<u64> {
    imp::query_allocated_bytes(path)
}

/// Query real OS hard-link count (`NumberOfLinks` on Windows, `st_nlink` on Unix)
/// without following symlinks.
pub fn query_link_count(path: &Path) -> Option<u64> {
    imp::query_link_count(path)
}

/// Detect running processes holding open handles or working directories inside `dir`.
pub fn find_open_handles_in_dir(dir: &Path) -> Vec<u32> {
    imp::find_open_handles_in_dir(dir)
}

/// Returns `true` when `err` indicates the filesystem or OS does not support CoW reflinks
/// (`ENOTSUP` / `EOPNOTSUPP` on Unix, or `ErrorKind::Unsupported`).
pub fn is_reflink_unsupported_error(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        err.kind() == std::io::ErrorKind::Unsupported
            || matches!(
                err.raw_os_error(),
                Some(libc::ENOTSUP) | Some(libc::EOPNOTSUPP)
            )
    }
    #[cfg(not(unix))]
    {
        err.kind() == std::io::ErrorKind::Unsupported
    }
}

/// Returns `true` when `err` indicates a cross-volume / cross-device operation (`EXDEV` / win32 17).
pub fn is_cross_device_error(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::EXDEV)
    }
    #[cfg(target_os = "windows")]
    {
        err.raw_os_error() == Some(17)
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = err;
        false
    }
}

/// Create a copy-on-write clone of `src` at `dst` using platform FFI:
/// - macOS APFS: `clonefile(2)`
/// - Linux btrfs / XFS: `ioctl(dst_fd, FICLONE, src_fd)`
///
/// Preserves the real OS error (`ENOTSUP`/`EOPNOTSUPP` vs `EXDEV`).
pub fn reflink_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        imp::reflink_file(src, dst)
    }
    #[cfg(not(unix))]
    {
        let _ = (src, dst);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "reflink not supported on this OS",
        ))
    }
}

/// Attempt OS copy-on-write reflink (`clonefile` on macOS APFS, `FICLONE` on Linux btrfs/XFS).
/// Returns `Ok(true)` if reflinked, `Ok(false)` on `ENOTSUP`/`EOPNOTSUPP`/unsupported OS,
/// and `Err(e)` on `EXDEV` or other real I/O errors.
pub fn try_reflink_file(src: &Path, dst: &Path) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        imp::try_reflink_file(src, dst)
    }
    #[cfg(not(unix))]
    {
        let _ = (src, dst);
        Ok(false)
    }
}

/// Enumerate live OS listening sockets mapped to owning PIDs.
pub fn list_listening_sockets() -> Vec<RawSocketListener> {
    imp::list_listening_sockets()
}

/// Query real process creation time (Unix seconds) and full executable path.
pub fn query_process_times_and_image(pid: u32) -> (Option<u64>, Option<PathBuf>) {
    imp::query_process_times_and_image(pid)
}

/// Request graceful termination (`SIGTERM` on Unix, `taskkill /PID` without `/F` on Windows).
pub fn terminate_process_graceful(pid: u32) -> std::io::Result<()> {
    imp::terminate_process_graceful(pid)
}

/// Force-terminate a process after graceful timeout (`SIGKILL` / `TerminateProcess`).
pub fn terminate_process_force(pid: u32) -> std::io::Result<()> {
    imp::terminate_process_force(pid)
}

/// Return `true` if the current process is elevated (Administrator on Windows, euid 0 on Unix).
pub fn is_process_elevated() -> bool {
    imp::is_process_elevated()
}

/// Return the real OS user ID (`getuid()`) on Unix, or `None` on non-Unix.
pub fn current_uid() -> Option<u32> {
    #[cfg(unix)]
    {
        // SAFETY: `getuid()` is a trivial thread-safe POSIX syscall with no pointer arguments.
        Some(unsafe { libc::getuid() })
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// On Windows, check `HKLM\...\FileSystem\LongPathsEnabled`. Returns `None` on non-Windows.
pub fn are_long_paths_enabled() -> Option<bool> {
    #[cfg(target_os = "windows")]
    {
        imp::are_long_paths_enabled()
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

/// On Linux, read `/proc/sys/fs/inotify/max_user_watches` without modifying it.
pub fn read_inotify_limit() -> Option<u64> {
    #[cfg(unix)]
    {
        imp::read_inotify_limit()
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Query incremental OS change journal (NTFS USN on Windows; mtime/inotify fallback on Unix).
pub fn read_incremental_journal(
    root_path: &Path,
    previous: Option<&IncrementalCursor>,
) -> JournalQueryOutcome {
    imp::read_incremental_journal(root_path, previous)
}

/// Capture an initial baseline incremental cursor after a full scan.
pub fn snapshot_baseline_cursor(root_path: &Path) -> Option<IncrementalCursor> {
    imp::snapshot_baseline_cursor(root_path)
}

/// Human-readable OS name & version reported live by `sysinfo`.
pub fn os_long_version() -> String {
    sysinfo::System::long_os_version().unwrap_or_else(|_| std::env::consts::OS.to_string())
}

static RENAME_DURABLE_CALLS: AtomicU64 = AtomicU64::new(0);

/// Number of completed `rename_durable` calls in this process (used for runtime
/// path verification without source grepping).
pub fn rename_durable_call_count() -> u64 {
    RENAME_DURABLE_CALLS.load(Ordering::Relaxed)
}

/// Rename `src` to `dst` and make the directory entry durable.
///
/// POSIX: `fs::rename` is atomic within one filesystem; fsync the parent
/// directory afterwards so the new name survives a power loss.
/// Windows: `std::fs::rename` calls `MoveFileExW` WITHOUT
/// `MOVEFILE_WRITE_THROUGH`, so NTFS may return before the rename is on disk.
/// We call `MoveFileExW` directly with the write-through flag.
pub fn rename_durable(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };

        let ext_src = crate::long_path::to_extended_path(src);
        let ext_dst = crate::long_path::to_extended_path(dst);
        // NUL-terminated UTF-16 buffers, both live for the duration of the call.
        let s: Vec<u16> = ext_src.as_os_str().encode_wide().chain(Some(0)).collect();
        let d: Vec<u16> = ext_dst.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: both pointers reference valid NUL-terminated UTF-16 buffers
        // created above; MoveFileExW does not retain them beyond the call.
        let ok = unsafe {
            MoveFileExW(
                s.as_ptr(),
                d.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        // Flush the file's own data. NTFS journals the directory change, so
        // there is no separate directory-fsync step on Windows.
        // Windows FlushFileBuffers (called by `sync_all`) requires write access
        // (`GENERIC_WRITE`), unlike POSIX `fsync` on a read-only fd.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&ext_dst)?
            .sync_all()?;
        RENAME_DURABLE_CALLS.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    #[cfg(not(windows))]
    {
        use std::fs::{self, File};
        fs::rename(src, dst)?;
        // The rename itself is atomic, but its durability depends on the
        // parent directory being flushed. Opening a directory read-only and
        // calling sync_all is the documented POSIX way to do that.
        let parent = dst
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        File::open(&parent)?.sync_all()?;
        RENAME_DURABLE_CALLS.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

/// Move a file or directory to the OS Recycle Bin / Trash.
///
/// - Windows: `SHFileOperationW` (`FO_DELETE` with `FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT`).
/// - macOS: atomic/unique move into `$HOME/.Trash`.
/// - Linux/other Unix: FreeDesktop Trash (`$XDG_DATA_HOME/Trash/files` + `info/*.trashinfo`).
pub fn move_to_os_trash(path: &Path) -> std::io::Result<()> {
    let clean = crate::long_path::strip_extended_prefix(path);
    if !crate::long_path::to_extended_path(&clean).exists() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("path does not exist: {}", clean.display()),
        ));
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::Shell::{
            SHFileOperationW, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT,
            FO_DELETE, SHFILEOPSTRUCTW,
        };

        // SHFileOperationW rejects `\\?\` extended prefixes and requires a double-NUL terminated UTF-16 list.
        let mut from_wide: Vec<u16> = clean.as_os_str().encode_wide().collect();
        from_wide.push(0);
        from_wide.push(0);

        let mut op = SHFILEOPSTRUCTW {
            hwnd: std::ptr::null_mut(),
            wFunc: FO_DELETE,
            pFrom: from_wide.as_ptr(),
            pTo: std::ptr::null(),
            fFlags: (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT) as u16,
            fAnyOperationsAborted: 0,
            hNameMappings: std::ptr::null_mut(),
            lpszProgressTitle: std::ptr::null(),
        };

        // SAFETY: `from_wide` is double-NUL-terminated UTF-16 and lives for the entire `SHFileOperationW` call;
        // `op.pTo` and `op.lpszProgressTitle` are null as unused for `FO_DELETE`.
        let rc = unsafe { SHFileOperationW(&mut op) };
        if rc != 0 || op.fAnyOperationsAborted != 0 {
            return Err(std::io::Error::other(format!(
                "SHFileOperationW failed moving '{}' to Recycle Bin (code {rc}, aborted={})",
                clean.display(),
                op.fAnyOperationsAborted
            )));
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME").ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "HOME environment variable unset",
            )
        })?;
        let trash_dir = PathBuf::from(home).join(".Trash");
        std::fs::create_dir_all(&trash_dir)?;
        let base_name = clean
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "deleted-project".to_string());
        let mut dest = trash_dir.join(&base_name);
        if dest.exists() {
            let ts = crate::lock::unix_now_secs();
            dest = trash_dir.join(format!("{base_name}-{ts}-{}", uuid::Uuid::new_v4()));
        }
        std::fs::rename(&clean, &dest)
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let data_home = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("share"))
            })
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "neither XDG_DATA_HOME nor HOME is set",
                )
            })?;
        let trash_files = data_home.join("Trash").join("files");
        let trash_info = data_home.join("Trash").join("info");
        std::fs::create_dir_all(&trash_files)?;
        std::fs::create_dir_all(&trash_info)?;

        let base_name = clean
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "deleted-project".to_string());
        let mut entry_name = base_name.clone();
        if trash_files.join(&entry_name).exists()
            || trash_info.join(format!("{entry_name}.trashinfo")).exists()
        {
            entry_name = format!("{base_name}-{}", uuid::Uuid::new_v4());
        }
        let info_path = trash_info.join(format!("{entry_name}.trashinfo"));
        let info_body = format!(
            "[Trash Info]\nPath={}\nDeletionDate=1970-01-01T00:00:00\n",
            clean.display()
        );
        std::fs::write(&info_path, info_body)?;
        let dest = trash_files.join(&entry_name);
        if let Err(err) = std::fs::rename(&clean, &dest) {
            let _ = std::fs::remove_file(&info_path);
            return Err(err);
        }
        Ok(())
    }
}
