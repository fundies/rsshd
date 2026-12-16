#![allow(non_snake_case)]

use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread;

use anyhow::{anyhow, Result};
use russh::server::Handle as SshHandle;
use russh::ChannelId;
use tokio::runtime::Handle as TokioHandle;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE, STILL_ACTIVE,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::Console::{
    ClosePseudoConsole, CreatePseudoConsole, ResizePseudoConsole, COORD, HPCON,
};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
    InitializeProcThreadAttributeList, UpdateProcThreadAttribute, WaitForSingleObject,
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

use crate::log_warn;
use crate::policy::{
    decode_pty_ctrl, decode_pty_init, encode_env_block, encode_pty_init, encode_pty_resize,
    format_pty_helper_cmdline, normalize_pty_size, PtyHelperCtrl, PtyHelperHandles, PtyHelperInit,
};
use crate::win_auth::{to_wide, CreateEnvironmentBlock, DestroyEnvironmentBlock};

const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;
const PROC_THREAD_ATTRIBUTE_JOB_LIST: usize = 0x0002_000D;
const PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE: usize = 0x0002_0016;
const INFINITE: u32 = 0xFFFF_FFFF;

struct SendHandle(HANDLE);
unsafe impl Send for SendHandle {}
unsafe impl Sync for SendHandle {}

pub struct SendHpcon(HPCON);
unsafe impl Send for SendHpcon {}
unsafe impl Sync for SendHpcon {}

pub struct WinJob {
    job: HANDLE,
}
unsafe impl Send for WinJob {}
unsafe impl Sync for WinJob {}

impl WinJob {
    pub fn new() -> Result<Self> {
        unsafe {
            let job = CreateJobObjectW(null(), null());
            if job.is_null() {
                return Err(anyhow!("CreateJobObjectW failed: win32 {}", GetLastError()));
            }
            let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &ext as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) == 0
            {
                let err = GetLastError();
                CloseHandle(job);
                return Err(anyhow!("SetInformationJobObject failed: win32 {err}"));
            }
            Ok(Self { job })
        }
    }

    pub fn raw(&self) -> HANDLE {
        self.job
    }

    pub fn terminate(&self) {
        unsafe {
            if !self.job.is_null() {
                TerminateJobObject(self.job, 1);
            }
        }
    }
}

impl Drop for WinJob {
    fn drop(&mut self) {
        unsafe {
            if !self.job.is_null() && self.job != INVALID_HANDLE_VALUE {
                CloseHandle(self.job);
                self.job = null_mut();
            }
        }
    }
}

fn build_env_block(token: HANDLE, extra_env: &[(String, String)]) -> Vec<u16> {
    let mut base = Vec::new();
    unsafe {
        let mut raw_env: *mut core::ffi::c_void = null_mut();
        if CreateEnvironmentBlock(&mut raw_env, token, 0) != 0 && !raw_env.is_null() {
            let mut p = raw_env as *const u16;
            loop {
                if *p == 0 {
                    break;
                }
                let mut len = 0usize;
                while *p.add(len) != 0 {
                    len += 1;
                }
                let entry = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
                if let Some((k, v)) = entry.split_once('=') {
                    base.push((k.to_string(), v.to_string()));
                }
                p = p.add(len + 1);
            }
            DestroyEnvironmentBlock(raw_env);
        }
    }
    encode_env_block(&base, extra_env, Some(r"C:\Program Files\OpenSSH"))
}

fn create_pipe_pair(read_inheritable: bool, write_inheritable: bool) -> Result<(HANDLE, HANDLE)> {
    unsafe {
        let mut sa: SECURITY_ATTRIBUTES = std::mem::zeroed();
        sa.nLength = std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32;
        sa.bInheritHandle = 1;
        let mut r: HANDLE = null_mut();
        let mut w: HANDLE = null_mut();
        if CreatePipe(&mut r, &mut w, &sa, 0) == 0 {
            return Err(anyhow!("CreatePipe failed: win32 {}", GetLastError()));
        }
        if !read_inheritable {
            SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0);
        }
        if !write_inheritable {
            SetHandleInformation(w, HANDLE_FLAG_INHERIT, 0);
        }
        Ok((r, w))
    }
}

pub enum ActiveChannel {
    Pipe {
        stdin_tx: Option<Sender<Vec<u8>>>,
        job: Arc<WinJob>,
    },
    Pty {
        stdin_tx: Option<Sender<Vec<u8>>>,
        ctrl_tx: Option<Sender<Vec<u8>>>,
        job: Arc<WinJob>,
    },
}

impl ActiveChannel {
    pub fn write_stdin(&self, data: &[u8]) {
        let tx = match self {
            ActiveChannel::Pipe { stdin_tx, .. } | ActiveChannel::Pty { stdin_tx, .. } => stdin_tx,
        };
        if let Some(ref sender) = tx {
            let _ = sender.send(data.to_vec());
        }
    }

    pub fn send_eof(&mut self) {
        match self {
            ActiveChannel::Pipe { stdin_tx, .. } => {
                let _ = stdin_tx.take();
            }
            ActiveChannel::Pty { stdin_tx, .. } => {
                if let Some(ref sender) = stdin_tx {
                    let _ = sender.send(vec![0x04]);
                }
            }
        }
    }

    pub fn resize(&self, cols: u32, rows: u32) {
        if let ActiveChannel::Pty {
            ctrl_tx: Some(ref tx),
            ..
        } = self
        {
            let _ = tx.send(encode_pty_resize(cols, rows));
        }
    }

    pub fn send_ctrl_c_or_kill(&self, hard_kill: bool) {
        if !hard_kill {
            if let ActiveChannel::Pty {
                stdin_tx: Some(ref tx),
                ..
            } = self
            {
                let _ = tx.send(vec![0x03]);
                return;
            }
        }
        self.kill();
    }

    pub fn kill(&self) {
        match self {
            ActiveChannel::Pipe { job, .. } | ActiveChannel::Pty { job, .. } => {
                job.terminate();
            }
        }
    }
}

impl Drop for ActiveChannel {
    fn drop(&mut self) {
        self.kill();
    }
}

fn spawn_stdin_writer(in_w: HANDLE) -> Sender<Vec<u8>> {
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let handle = SendHandle(in_w);
    thread::spawn(move || {
        let h = handle;
        while let Ok(chunk) = rx.recv() {
            let mut offset = 0usize;
            while offset < chunk.len() {
                let mut written: u32 = 0;
                let ok = unsafe {
                    WriteFile(
                        h.0,
                        chunk[offset..].as_ptr(),
                        (chunk.len() - offset) as u32,
                        &mut written,
                        null_mut(),
                    )
                };
                if ok == 0 || written == 0 {
                    unsafe {
                        CloseHandle(h.0);
                    }
                    return;
                }
                offset += written as usize;
            }
        }
        unsafe {
            CloseHandle(h.0);
        }
    });
    tx
}

fn spawn_pipe_reader(
    rd: HANDLE,
    channel_id: ChannelId,
    ssh_handle: SshHandle,
    rt: TokioHandle,
    is_stderr: bool,
) -> thread::JoinHandle<()> {
    let handle = SendHandle(rd);
    thread::spawn(move || {
        let h = handle;
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let mut got: u32 = 0;
            let ok = unsafe {
                ReadFile(
                    h.0,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut got,
                    null_mut(),
                )
            };
            if ok == 0 || got == 0 {
                break;
            }
            let data = bytes::Bytes::copy_from_slice(&buf[..got as usize]);
            let send_res = if is_stderr {
                rt.block_on(ssh_handle.extended_data(channel_id, 1, data))
            } else {
                rt.block_on(ssh_handle.data(channel_id, data))
            };
            if send_res.is_err() {
                break;
            }
        }
        unsafe {
            CloseHandle(h.0);
        }
    })
}

#[allow(clippy::too_many_arguments, clippy::not_unsafe_ptr_arg_deref)]
pub fn spawn_pipe_process(
    token: HANDLE,
    app_path: &str,
    cmdline: &str,
    cwd: &Path,
    extra_env: &[(String, String)],
    channel_id: ChannelId,
    ssh_handle: SshHandle,
    rt: TokioHandle,
) -> Result<ActiveChannel> {
    let job = Arc::new(WinJob::new()?);
    let (in_r, in_w) = create_pipe_pair(true, false)?;
    let (out_r, out_w) = match create_pipe_pair(false, true) {
        Ok(p) => p,
        Err(e) => unsafe {
            CloseHandle(in_r);
            CloseHandle(in_w);
            return Err(e);
        },
    };
    let (err_r, err_w) = match create_pipe_pair(false, true) {
        Ok(p) => p,
        Err(e) => unsafe {
            CloseHandle(in_r);
            CloseHandle(in_w);
            CloseHandle(out_r);
            CloseHandle(out_w);
            return Err(e);
        },
    };

    let mut env_block = build_env_block(token, extra_env);
    let app_w = to_wide(app_path);
    let mut cmd_w = to_wide(cmdline);
    let cwd_w = to_wide(&cwd.to_string_lossy());

    let proc_handle = unsafe {
        let mut attr_size: usize = 0;
        InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut attr_size);
        let mut attr_buf = vec![0u8; attr_size.max(64)];
        let attr_list = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
        if InitializeProcThreadAttributeList(attr_list, 2, 0, &mut attr_size) == 0 {
            let err = GetLastError();
            CloseHandle(in_r);
            CloseHandle(in_w);
            CloseHandle(out_r);
            CloseHandle(out_w);
            CloseHandle(err_r);
            CloseHandle(err_w);
            return Err(anyhow!(
                "InitializeProcThreadAttributeList failed: win32 {err}"
            ));
        }

        let mut inherit_handles: [HANDLE; 3] = [in_r, out_w, err_w];
        let mut job_handles: [HANDLE; 1] = [job.raw()];

        let ok1 = UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            inherit_handles.as_mut_ptr() as *mut _,
            std::mem::size_of_val(&inherit_handles),
            null_mut(),
            null_mut(),
        );
        let ok2 = UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_JOB_LIST,
            job_handles.as_mut_ptr() as *mut _,
            std::mem::size_of_val(&job_handles),
            null_mut(),
            null_mut(),
        );

        let mut siex: STARTUPINFOEXW = std::mem::zeroed();
        siex.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        siex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        siex.StartupInfo.hStdInput = in_r;
        siex.StartupInfo.hStdOutput = out_w;
        siex.StartupInfo.hStdError = err_w;
        siex.lpAttributeList = attr_list;

        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let created = if ok1 != 0 && ok2 != 0 {
            CreateProcessAsUserW(
                token,
                app_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                null(),
                null(),
                1,
                CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                env_block.as_mut_ptr() as *const _,
                cwd_w.as_ptr(),
                &siex.StartupInfo,
                &mut pi,
            )
        } else {
            0
        };
        let err = GetLastError();
        DeleteProcThreadAttributeList(attr_list);
        CloseHandle(in_r);
        CloseHandle(out_w);
        CloseHandle(err_w);

        if created == 0 {
            CloseHandle(in_w);
            CloseHandle(out_r);
            CloseHandle(err_r);
            return Err(anyhow!("CreateProcessAsUserW(pipe) failed: win32 {err}"));
        }
        CloseHandle(pi.hThread);
        SendHandle(pi.hProcess)
    };

    let stdin_tx = spawn_stdin_writer(in_w);
    let out_join = spawn_pipe_reader(out_r, channel_id, ssh_handle.clone(), rt.clone(), false);
    let err_join = spawn_pipe_reader(err_r, channel_id, ssh_handle.clone(), rt.clone(), true);

    let job_wait = Arc::clone(&job);
    thread::spawn(move || {
        let ph = proc_handle;
        let exit_code = unsafe {
            WaitForSingleObject(ph.0, INFINITE);
            let mut code: u32 = 1;
            GetExitCodeProcess(ph.0, &mut code);
            CloseHandle(ph.0);
            if code == STILL_ACTIVE as u32 {
                1
            } else {
                code
            }
        };
        let _ = out_join.join();
        let _ = err_join.join();
        let _ = rt.block_on(ssh_handle.exit_status_request(channel_id, exit_code));
        let _ = rt.block_on(ssh_handle.eof(channel_id));
        let _ = rt.block_on(ssh_handle.close(channel_id));
        drop(job_wait);
    });

    Ok(ActiveChannel::Pipe {
        stdin_tx: Some(stdin_tx),
        job,
    })
}

fn read_pipe_line(rd: HANDLE, max_len: usize) -> Option<Vec<u8>> {
    let mut line = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let mut got: u32 = 0;
        let ok = unsafe { ReadFile(rd, byte.as_mut_ptr(), 1, &mut got, null_mut()) };
        if ok == 0 || got == 0 {
            return if line.is_empty() { None } else { Some(line) };
        }
        line.push(byte[0]);
        if byte[0] == b'\n' || line.len() >= max_len {
            return Some(line);
        }
    }
}

/// Runs inside the user-token helper process (`rsshd.exe --pty-helper <in_r> <out_w> <ctrl_r>`).
///
/// Creating the Windows PseudoConsole (`CreatePseudoConsole`) inside a process running under
/// the authenticated user's primary token ensures `conhost.exe --headless` is owned by the user
/// (matching Microsoft Win32-OpenSSH) rather than `NT AUTHORITY\SYSTEM`. This prevents
/// Cygwin/MSYS2 console applications (`bash`, `cat`, `less`, etc.) from deadlocking inside
/// `fhandler_console` across a `user -> SYSTEM` `conhost.exe` security boundary.
pub fn run_pty_helper(handles: PtyHelperHandles) -> i32 {
    let in_r = handles.in_r as HANDLE;
    let out_w = handles.out_w as HANDLE;
    let ctrl_r = handles.ctrl_r as HANDLE;

    unsafe {
        // Prevent the spawned shell from inheriting the raw ConPTY / control pipes.
        SetHandleInformation(in_r, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(out_w, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(ctrl_r, HANDLE_FLAG_INHERIT, 0);
    }

    let init_line = match read_pipe_line(ctrl_r, 64 * 1024) {
        Some(l) => l,
        None => {
            unsafe {
                CloseHandle(in_r);
                CloseHandle(out_w);
                CloseHandle(ctrl_r);
            }
            return 126;
        }
    };
    let init = match decode_pty_init(&init_line) {
        Ok(i) => i,
        Err(_) => {
            unsafe {
                CloseHandle(in_r);
                CloseHandle(out_w);
                CloseHandle(ctrl_r);
            }
            return 126;
        }
    };

    let (x, y) = normalize_pty_size(init.cols, init.rows);
    let mut hpcon: HPCON = 0;
    let hr = unsafe { CreatePseudoConsole(COORD { X: x, Y: y }, in_r, out_w, 0, &mut hpcon) };
    if hr != 0 {
        unsafe {
            CloseHandle(in_r);
            CloseHandle(out_w);
            CloseHandle(ctrl_r);
        }
        return 126;
    }

    let app_w = to_wide(&init.app);
    let mut cmd_w = to_wide(&init.cmdline);

    let child_proc = unsafe {
        let mut attr_size: usize = 0;
        InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut attr_size);
        let mut attr_buf = vec![0u8; attr_size.max(64)];
        let attr_list = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
        if InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) == 0 {
            ClosePseudoConsole(hpcon);
            CloseHandle(in_r);
            CloseHandle(out_w);
            CloseHandle(ctrl_r);
            return 126;
        }

        let ok1 = UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
            hpcon as *mut core::ffi::c_void,
            std::mem::size_of::<HPCON>(),
            null_mut(),
            null_mut(),
        );

        let mut siex: STARTUPINFOEXW = std::mem::zeroed();
        siex.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        siex.lpAttributeList = attr_list;

        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let created = if ok1 != 0 {
            CreateProcessW(
                app_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                null(),
                null(),
                0,
                EXTENDED_STARTUPINFO_PRESENT,
                null(),
                null(),
                &siex.StartupInfo,
                &mut pi,
            )
        } else {
            0
        };
        DeleteProcThreadAttributeList(attr_list);
        // conhost.exe now holds duplicated references to in_r and out_w; close our copies so
        // ClosePseudoConsole produces a clean EOF on the daemon's out_r pipe.
        CloseHandle(in_r);
        CloseHandle(out_w);

        if created == 0 {
            ClosePseudoConsole(hpcon);
            CloseHandle(ctrl_r);
            return 127;
        }
        CloseHandle(pi.hThread);
        pi.hProcess
    };

    let hpcon_arc = Arc::new(Mutex::new(Some(SendHpcon(hpcon))));
    let hpcon_ctrl = Arc::clone(&hpcon_arc);
    let ctrl_handle = SendHandle(ctrl_r);
    thread::spawn(move || {
        let h = ctrl_handle;
        while let Some(line) = read_pipe_line(h.0, 4096) {
            if let Ok(PtyHelperCtrl::Resize { cols, rows }) = decode_pty_ctrl(&line) {
                let guard = hpcon_ctrl.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(ref pc) = *guard {
                    let (nx, ny) = normalize_pty_size(cols, rows);
                    unsafe {
                        ResizePseudoConsole(pc.0, COORD { X: nx, Y: ny });
                    }
                }
            }
        }
        unsafe {
            CloseHandle(h.0);
        }
    });

    let exit_code = unsafe {
        WaitForSingleObject(child_proc, INFINITE);
        let mut code: u32 = 1;
        GetExitCodeProcess(child_proc, &mut code);
        CloseHandle(child_proc);
        if code == STILL_ACTIVE as u32 {
            1
        } else {
            code
        }
    };

    let taken = hpcon_arc.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(pc) = taken {
        unsafe {
            ClosePseudoConsole(pc.0);
        }
    }
    exit_code as i32
}

#[allow(clippy::too_many_arguments, clippy::not_unsafe_ptr_arg_deref)]
pub fn spawn_pty_process(
    token: HANDLE,
    app_path: &str,
    cmdline: &str,
    cwd: &Path,
    extra_env: &[(String, String)],
    cols: u32,
    rows: u32,
    channel_id: ChannelId,
    ssh_handle: SshHandle,
    rt: TokioHandle,
) -> Result<ActiveChannel> {
    let job = Arc::new(WinJob::new()?);
    let self_exe = std::env::current_exe()
        .map_err(|e| anyhow!("resolving current rsshd executable for pty helper: {e}"))?;
    let self_exe_str = self_exe.to_string_lossy().into_owned();

    let (pty_in_r, pty_in_w) = create_pipe_pair(true, false)?;
    let (pty_out_r, pty_out_w) = match create_pipe_pair(false, true) {
        Ok(p) => p,
        Err(e) => unsafe {
            CloseHandle(pty_in_r);
            CloseHandle(pty_in_w);
            return Err(e);
        },
    };
    let (ctrl_r, ctrl_w) = match create_pipe_pair(true, false) {
        Ok(p) => p,
        Err(e) => unsafe {
            CloseHandle(pty_in_r);
            CloseHandle(pty_in_w);
            CloseHandle(pty_out_r);
            CloseHandle(pty_out_w);
            return Err(e);
        },
    };

    let helper_handles = PtyHelperHandles {
        in_r: pty_in_r as usize,
        out_w: pty_out_w as usize,
        ctrl_r: ctrl_r as usize,
    };
    let helper_cmdline = format_pty_helper_cmdline(&self_exe_str, helper_handles);
    let init_bytes = encode_pty_init(&PtyHelperInit {
        app: app_path.to_string(),
        cmdline: cmdline.to_string(),
        cols,
        rows,
    })?;

    let mut env_block = build_env_block(token, extra_env);
    let app_w = to_wide(&self_exe_str);
    let mut cmd_w = to_wide(&helper_cmdline);
    let cwd_w = to_wide(&cwd.to_string_lossy());

    let proc_handle = unsafe {
        let mut attr_size: usize = 0;
        InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut attr_size);
        let mut attr_buf = vec![0u8; attr_size.max(64)];
        let attr_list = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
        if InitializeProcThreadAttributeList(attr_list, 2, 0, &mut attr_size) == 0 {
            let err = GetLastError();
            CloseHandle(pty_in_r);
            CloseHandle(pty_in_w);
            CloseHandle(pty_out_r);
            CloseHandle(pty_out_w);
            CloseHandle(ctrl_r);
            CloseHandle(ctrl_w);
            return Err(anyhow!(
                "InitializeProcThreadAttributeList(pty) failed: win32 {err}"
            ));
        }

        let mut inherit_handles: [HANDLE; 3] = [pty_in_r, pty_out_w, ctrl_r];
        let mut job_handles: [HANDLE; 1] = [job.raw()];
        let ok1 = UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            inherit_handles.as_mut_ptr() as *mut _,
            std::mem::size_of_val(&inherit_handles),
            null_mut(),
            null_mut(),
        );
        let ok2 = UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_JOB_LIST,
            job_handles.as_mut_ptr() as *mut _,
            std::mem::size_of_val(&job_handles),
            null_mut(),
            null_mut(),
        );

        let mut siex: STARTUPINFOEXW = std::mem::zeroed();
        siex.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        siex.lpAttributeList = attr_list;

        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let created = if ok1 != 0 && ok2 != 0 {
            CreateProcessAsUserW(
                token,
                app_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                null(),
                null(),
                1,
                CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                env_block.as_mut_ptr() as *const _,
                cwd_w.as_ptr(),
                &siex.StartupInfo,
                &mut pi,
            )
        } else {
            0
        };
        let err = GetLastError();
        DeleteProcThreadAttributeList(attr_list);
        CloseHandle(pty_in_r);
        CloseHandle(pty_out_w);
        CloseHandle(ctrl_r);

        if created == 0 {
            CloseHandle(pty_in_w);
            CloseHandle(pty_out_r);
            CloseHandle(ctrl_w);
            log_warn!("CreateProcessAsUserW(pty-helper) failed: win32 {err}");
            return Err(anyhow!(
                "CreateProcessAsUserW(pty-helper) failed: win32 {err}"
            ));
        }
        CloseHandle(pi.hThread);
        SendHandle(pi.hProcess)
    };

    let stdin_tx = spawn_stdin_writer(pty_in_w);
    let ctrl_tx = spawn_stdin_writer(ctrl_w);
    let _ = ctrl_tx.send(init_bytes);
    let out_join = spawn_pipe_reader(pty_out_r, channel_id, ssh_handle.clone(), rt.clone(), false);

    let job_wait = Arc::clone(&job);
    thread::spawn(move || {
        let ph = proc_handle;
        let exit_code = unsafe {
            WaitForSingleObject(ph.0, INFINITE);
            let mut code: u32 = 1;
            GetExitCodeProcess(ph.0, &mut code);
            CloseHandle(ph.0);
            if code == STILL_ACTIVE as u32 {
                1
            } else {
                code
            }
        };
        let _ = out_join.join();
        let _ = rt.block_on(ssh_handle.exit_status_request(channel_id, exit_code));
        let _ = rt.block_on(ssh_handle.eof(channel_id));
        let _ = rt.block_on(ssh_handle.close(channel_id));
        drop(job_wait);
    });

    Ok(ActiveChannel::Pty {
        stdin_tx: Some(stdin_tx),
        ctrl_tx: Some(ctrl_tx),
        job,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_and_terminates_win_job_cleanly() {
        let job = WinJob::new().expect("CreateJobObjectW");
        assert!(!job.raw().is_null());
        job.terminate();
    }
}
