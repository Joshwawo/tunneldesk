use std::ffi::OsStr;
use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use std::sync::Mutex;

static SPAWN_LOCK: Mutex<()> = Mutex::new(());
use windows::Win32::Foundation::{
    CloseHandle, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, STILL_ACTIVE,
    SetHandleInformation, WAIT_OBJECT_0,
};
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CreateProcessW, GetExitCodeProcess, PROCESS_INFORMATION,
    ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
};
use windows::core::{PCWSTR, PWSTR};

struct SafeHandle(HANDLE);

impl SafeHandle {
    fn is_valid(&self) -> bool {
        !self.0.is_invalid() && !self.0.0.is_null()
    }

    fn raw(&self) -> HANDLE {
        self.0
    }

    fn into_raw(self) -> HANDLE {
        let raw = self.0;
        std::mem::forget(self);
        raw
    }
}

impl Drop for SafeHandle {
    fn drop(&mut self) {
        if self.is_valid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
            self.0 = INVALID_HANDLE_VALUE;
        }
    }
}

/// A managed `ssh.exe` process bound to a dedicated Windows Job Object from creation.
///
/// The process is created with `CREATE_SUSPENDED | CREATE_NO_WINDOW`, immediately
/// assigned to a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, and only then
/// resumed. Closing or dropping this struct — or forcefully terminating TunnelDesk —
/// closes the Job Object handle and causes Windows to terminate only this process tree.
pub struct ManagedSshProcess {
    job: SafeHandle,
    process: SafeHandle,
    pid: u32,
    stderr_read: Option<File>,
}

// Handles are kernel objects safe to send between threads.
unsafe impl Send for ManagedSshProcess {}

impl ManagedSshProcess {
    pub fn spawn(exe_path: &Path, args: &[String]) -> Result<Self, String> {
        // 1. Create dedicated Job Object with KILL_ON_JOB_CLOSE.
        let job_raw = unsafe { CreateJobObjectW(None, PCWSTR::null()) }
            .map_err(|err| format!("No se pudo crear el Job Object de Windows: {err}"))?;
        let job = SafeHandle(job_raw);

        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        unsafe {
            SetInformationJobObject(
                job.raw(),
                JobObjectExtendedLimitInformation,
                std::ptr::addr_of!(limits).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        }
        .map_err(|err| format!("No se pudo configurar el Job Object de Windows: {err}"))?;

        // 2. Serialize inheritable handle creation + CreateProcessW + child handle closure
        //    so concurrent spawns in the same process cannot inherit each other's pipe handles.
        let _spawn_guard = SPAWN_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let inheritable_sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: true.into(),
        };

        let nul_wide = to_wide_null(OsStr::new("NUL"));
        let stdin_nul = SafeHandle(
            unsafe {
                CreateFileW(
                    PCWSTR(nul_wide.as_ptr()),
                    FILE_GENERIC_READ.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    Some(&inheritable_sa),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    None,
                )
            }
            .map_err(|err| format!("No se pudo abrir NUL para stdin de SSH: {err}"))?,
        );
        let stdout_nul = SafeHandle(
            unsafe {
                CreateFileW(
                    PCWSTR(nul_wide.as_ptr()),
                    FILE_GENERIC_WRITE.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    Some(&inheritable_sa),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    None,
                )
            }
            .map_err(|err| format!("No se pudo abrir NUL para stdout de SSH: {err}"))?,
        );

        let mut stderr_read_raw = HANDLE::default();
        let mut stderr_write_raw = HANDLE::default();
        unsafe {
            CreatePipe(
                &mut stderr_read_raw,
                &mut stderr_write_raw,
                Some(&inheritable_sa),
                0,
            )
        }
        .map_err(|err| format!("No se pudo crear la tubería stderr para SSH: {err}"))?;

        let stderr_read = SafeHandle(stderr_read_raw);
        let stderr_write = SafeHandle(stderr_write_raw);

        // Ensure parent's read end is NOT inherited by ssh.exe.
        unsafe {
            SetHandleInformation(stderr_read.raw(), HANDLE_FLAG_INHERIT.0, Default::default())
        }
        .map_err(|err| format!("No se pudo asegurar la herencia de stderr: {err}"))?;

        // 3. Build exact application path and quoted command line (no shell).
        let app_wide = to_wide_null(exe_path.as_os_str());
        let mut cmdline_wide = build_command_line(exe_path, args);

        let startup = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: stdin_nul.raw(),
            hStdOutput: stdout_nul.raw(),
            hStdError: stderr_write.raw(),
            ..Default::default()
        };

        let mut proc_info = PROCESS_INFORMATION::default();
        unsafe {
            CreateProcessW(
                PCWSTR(app_wide.as_ptr()),
                Some(PWSTR(cmdline_wide.as_mut_ptr())),
                None,
                None,
                true,
                CREATE_SUSPENDED | CREATE_NO_WINDOW,
                None,
                PCWSTR::null(),
                &startup,
                &mut proc_info,
            )
        }
        .map_err(|err| format!("No se pudo iniciar ssh.exe: {err}"))?;

        let process = SafeHandle(proc_info.hProcess);
        let thread = SafeHandle(proc_info.hThread);
        let pid = proc_info.dwProcessId;

        // 4. Immediately assign suspended process to the Job Object.
        if let Err(err) = unsafe { AssignProcessToJobObject(job.raw(), process.raw()) } {
            unsafe {
                let _ = TerminateProcess(process.raw(), 1);
            }
            return Err(format!(
                "No se pudo asociar ssh.exe al Job Object de Windows: {err}"
            ));
        }

        // 5. Resume the main thread now that the process is safely inside the Job Object.
        let resume = unsafe { ResumeThread(thread.raw()) };
        if resume == u32::MAX {
            unsafe {
                let _ = TerminateJobObject(job.raw(), 1);
            }
            return Err(
                "No se pudo reanudar el proceso ssh.exe tras asignarlo al Job Object.".to_string(),
            );
        }

        // Drop child-side handles before releasing SPAWN_LOCK so no other spawn can inherit them.
        drop(stdin_nul);
        drop(stdout_nul);
        drop(stderr_write);
        drop(_spawn_guard);

        let stderr_file = unsafe { File::from_raw_handle(stderr_read.into_raw().0) };

        Ok(Self {
            job,
            process,
            pid,
            stderr_read: Some(stderr_file),
        })
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn take_stderr(&mut self) -> Option<File> {
        self.stderr_read.take()
    }

    /// Returns `Ok(Some(exit_code))` if the process has exited, or `Ok(None)` if still running.
    pub fn try_wait(&self) -> Result<Option<u32>, String> {
        let wait = unsafe { WaitForSingleObject(self.process.raw(), 0) };
        if wait != WAIT_OBJECT_0 {
            return Ok(None);
        }
        let mut code: u32 = 0;
        unsafe { GetExitCodeProcess(self.process.raw(), &mut code) }
            .map_err(|err| format!("No se pudo obtener el código de salida de ssh.exe: {err}"))?;
        if code == STILL_ACTIVE.0 as u32 {
            Ok(None)
        } else {
            Ok(Some(code))
        }
    }

    /// Terminates only the processes belonging to this Job Object and waits briefly for exit.
    pub fn terminate(&self) {
        unsafe {
            let _ = TerminateJobObject(self.job.raw(), 1);
            let _ = WaitForSingleObject(self.process.raw(), 3000);
        }
    }
}

impl Drop for ManagedSshProcess {
    fn drop(&mut self) {
        self.terminate();
    }
}

fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

pub fn build_command_line(exe_path: &Path, args: &[String]) -> Vec<u16> {
    let mut cmd = quote_windows_arg(&exe_path.to_string_lossy());
    for arg in args {
        cmd.push(' ');
        cmd.push_str(&quote_windows_arg(arg));
    }
    OsStr::new(&cmd)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Quotes an argument according to Windows `CommandLineToArgvW` rules.
pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
        return arg.to_string();
    }

    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;

    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }

    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_windows_arguments_correctly() {
        assert_eq!(quote_windows_arg("-N"), "-N");
        assert_eq!(
            quote_windows_arg(r"C:\Program Files\Key File\id_ed25519"),
            r#""C:\Program Files\Key File\id_ed25519""#
        );
        assert_eq!(
            quote_windows_arg(r#"C:\dir with space\"#),
            r#""C:\dir with space\\""#
        );
    }
}
