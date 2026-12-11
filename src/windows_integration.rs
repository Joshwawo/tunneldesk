use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND, LPARAM, WPARAM,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_SZ, RegCloseKey, RegCreateKeyExW,
    RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
    Shell_NotifyIconW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, HICON, HWND_BROADCAST, IDI_APPLICATION, IMAGE_ICON, LR_DEFAULTSIZE,
    LR_SHARED, LoadIconW, LoadImageW, PostMessageW, RegisterWindowMessageW, SM_CXICON, SM_CXSMICON,
    SM_CYICON, SM_CYSMICON,
};
use windows::core::PCWSTR;

const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE_NAME: &str = "TunnelDesk";
const TRAY_ICON_ID: u32 = 1;
const APP_ICON_RESOURCE_ID: usize = 1;

/// Loads the embedded TunnelDesk icon (resource ID 1) at standard large or small (titlebar/tray)
/// size, falling back to `IDI_APPLICATION` if unavailable.
pub fn load_app_icon(small: bool) -> HICON {
    let hinstance = unsafe { GetModuleHandleW(None) }.ok();
    if let Some(hinst) = hinstance {
        let (cx, cy) = unsafe {
            if small {
                (GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON))
            } else {
                (GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON))
            }
        };
        let loaded = unsafe {
            LoadImageW(
                Some(hinst.into()),
                PCWSTR(APP_ICON_RESOURCE_ID as *const u16),
                IMAGE_ICON,
                cx,
                cy,
                LR_SHARED | LR_DEFAULTSIZE,
            )
        };
        if let Ok(handle) = loaded
            && !handle.0.is_null()
        {
            return HICON(handle.0);
        }
    }
    unsafe { LoadIconW(None, IDI_APPLICATION) }.unwrap_or_default()
}

/// Enforces a single running instance per database path using a Windows named mutex.
pub struct SingleInstanceGuard {
    mutex: HANDLE,
    restore_msg: u32,
}

impl SingleInstanceGuard {
    /// Tries to acquire the single-instance lock for `scope_key` (e.g., database path).
    /// Returns `Ok(Some(guard))` if this is the primary instance, or `Ok(None)` after
    /// notifying the existing instance to restore its window.
    pub fn acquire_or_notify(scope_key: &Path) -> Result<Option<Self>, String> {
        let hash = fnv1a_64(scope_key.to_string_lossy().to_ascii_lowercase().as_bytes());
        let mutex_name = to_wide_null(&format!("Local\\TunnelDesk_SingleInstance_{hash:016x}"));
        let msg_name = to_wide_null(&format!("TunnelDesk_RestoreInstance_{hash:016x}"));

        let restore_msg = unsafe { RegisterWindowMessageW(PCWSTR(msg_name.as_ptr())) };
        let mutex = unsafe { CreateMutexW(None, false, PCWSTR(mutex_name.as_ptr())) }
            .map_err(|err| format!("No se pudo crear el mutex de instancia única: {err}"))?;

        let already_exists = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        if already_exists {
            if restore_msg != 0 {
                unsafe {
                    let _ = PostMessageW(Some(HWND_BROADCAST), restore_msg, WPARAM(0), LPARAM(0));
                }
            }
            unsafe {
                let _ = CloseHandle(mutex);
            }
            return Ok(None);
        }

        Ok(Some(Self { mutex, restore_msg }))
    }

    pub fn restore_message_id(&self) -> u32 {
        self.restore_msg
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.mutex.is_invalid() && !self.mutex.0.is_null() {
            unsafe {
                let _ = CloseHandle(self.mutex);
            }
            self.mutex = HANDLE::default();
        }
    }
}

/// Manages the Windows notification area (system tray) icon for TunnelDesk.
pub struct TrayIcon {
    hwnd: HWND,
    callback_msg: u32,
    added: bool,
}

impl TrayIcon {
    pub fn new(hwnd: HWND, callback_msg: u32, tooltip: &str) -> Self {
        let mut tray = Self {
            hwnd,
            callback_msg,
            added: false,
        };
        tray.add(tooltip);
        tray
    }

    pub fn add(&mut self, tooltip: &str) {
        let data = build_notify_icon_data(self.hwnd, self.callback_msg, tooltip);
        let ok = unsafe { Shell_NotifyIconW(NIM_ADD, &data) }.as_bool();
        self.added = ok;
    }

    pub fn update_tooltip(&self, tooltip: &str) {
        if !self.added {
            return;
        }
        let data = build_notify_icon_data(self.hwnd, self.callback_msg, tooltip);
        unsafe {
            let _ = Shell_NotifyIconW(NIM_MODIFY, &data);
        }
    }

    pub fn remove(&mut self) {
        if !self.added {
            return;
        }
        let data = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: TRAY_ICON_ID,
            ..Default::default()
        };
        unsafe {
            let _ = Shell_NotifyIconW(NIM_DELETE, &data);
        }
        self.added = false;
    }
}

impl Drop for TrayIcon {
    fn drop(&mut self) {
        self.remove();
    }
}

pub fn register_taskbar_created_message() -> u32 {
    let name = to_wide_null("TaskbarCreated");
    unsafe { RegisterWindowMessageW(PCWSTR(name.as_ptr())) }
}

/// Enables or disables starting TunnelDesk with Windows for the current user (`HKCU\...\Run`).
pub fn set_start_with_windows(
    enabled: bool,
    exe_path: &Path,
    start_minimized: bool,
) -> Result<(), String> {
    set_run_registry_entry(
        RUN_SUBKEY,
        RUN_VALUE_NAME,
        enabled,
        exe_path,
        start_minimized,
    )
}

pub fn is_start_with_windows_enabled() -> bool {
    has_run_registry_entry(RUN_SUBKEY, RUN_VALUE_NAME)
}

fn set_run_registry_entry(
    subkey: &str,
    value_name: &str,
    enabled: bool,
    exe_path: &Path,
    start_minimized: bool,
) -> Result<(), String> {
    let subkey_w = to_wide_null(subkey);
    let value_w = to_wide_null(value_name);
    let mut hkey = HKEY::default();

    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey_w.as_ptr()),
            Some(0),
            PCWSTR::null(),
            Default::default(),
            KEY_SET_VALUE,
            None,
            &mut hkey,
            None,
        )
    };
    if status.is_err() {
        return Err(format!(
            "No se pudo abrir la clave de inicio de Windows en el Registro ({:?}).",
            status
        ));
    }

    let result = if enabled {
        let cmd = if start_minimized {
            format!("\"{}\" --minimized", exe_path.display())
        } else {
            format!("\"{}\"", exe_path.display())
        };
        let wide_val = to_wide_null(&cmd);
        let bytes = unsafe {
            std::slice::from_raw_parts(
                wide_val.as_ptr().cast::<u8>(),
                wide_val.len() * std::mem::size_of::<u16>(),
            )
        };
        let set_status =
            unsafe { RegSetValueExW(hkey, PCWSTR(value_w.as_ptr()), Some(0), REG_SZ, Some(bytes)) };
        if set_status.is_err() {
            Err(format!(
                "No se pudo registrar el inicio con Windows ({:?}).",
                set_status
            ))
        } else {
            Ok(())
        }
    } else {
        let _ = unsafe { RegDeleteValueW(hkey, PCWSTR(value_w.as_ptr())) };
        Ok(())
    };

    unsafe {
        let _ = RegCloseKey(hkey);
    }
    result
}

fn has_run_registry_entry(subkey: &str, value_name: &str) -> bool {
    let subkey_w = to_wide_null(subkey);
    let value_w = to_wide_null(value_name);
    let mut hkey = HKEY::default();
    let open = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey_w.as_ptr()),
            Some(0),
            KEY_QUERY_VALUE,
            &mut hkey,
        )
    };
    if open.is_err() {
        return false;
    }
    let mut size: u32 = 0;
    let query = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(value_w.as_ptr()),
            None,
            None,
            None,
            Some(&mut size),
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    query.is_ok() && size > 0
}

fn build_notify_icon_data(hwnd: HWND, callback_msg: u32, tooltip: &str) -> NOTIFYICONDATAW {
    let icon = load_app_icon(true);
    let mut data = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: TRAY_ICON_ID,
        uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
        uCallbackMessage: callback_msg,
        hIcon: icon,
        ..Default::default()
    };

    let wide: Vec<u16> = OsStr::new(tooltip).encode_wide().collect();
    let max_len = data.szTip.len().saturating_sub(1);
    let copy_len = wide.len().min(max_len);
    data.szTip[..copy_len].copy_from_slice(&wide[..copy_len]);
    data.szTip[copy_len] = 0;
    data
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn to_wide_null(text: &str) -> Vec<u16> {
    OsStr::new(text)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn single_instance_guard_blocks_duplicate_for_same_scope() {
        let scope = PathBuf::from(format!(
            r"C:\Temp\tunneldesk-single-instance-test-{}.db",
            std::process::id()
        ));
        let first = SingleInstanceGuard::acquire_or_notify(&scope)
            .expect("first acquire")
            .expect("must own primary instance");
        let second = SingleInstanceGuard::acquire_or_notify(&scope).expect("second acquire");
        assert!(
            second.is_none(),
            "Una segunda instancia para la misma BD debe detectarse como duplicada"
        );
        drop(first);

        let third = SingleInstanceGuard::acquire_or_notify(&scope)
            .expect("third acquire")
            .expect("must re-acquire after drop");
        drop(third);
    }

    #[test]
    fn registry_startup_helper_writes_and_deletes_cleanly() {
        let test_subkey = format!(r"Software\TunnelDeskTest_{}", std::process::id());
        let val_name = "TestEntry";
        let exe = PathBuf::from(r"C:\Program Files\TunnelDesk\TunnelDesk.exe");

        assert!(!has_run_registry_entry(&test_subkey, val_name));
        set_run_registry_entry(&test_subkey, val_name, true, &exe, true).expect("set reg");
        assert!(has_run_registry_entry(&test_subkey, val_name));
        set_run_registry_entry(&test_subkey, val_name, false, &exe, true).expect("delete reg");
        assert!(!has_run_registry_entry(&test_subkey, val_name));

        // Clean up temporary test key under HKCU\Software
        let subkey_w = to_wide_null(&test_subkey);
        unsafe {
            let _ = windows::Win32::System::Registry::RegDeleteKeyW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey_w.as_ptr()),
            );
        }
    }
}
