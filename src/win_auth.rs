#![allow(non_snake_case)]

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use anyhow::{anyhow, Result};
use russh::keys::PublicKey;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, LocalFree, HANDLE, HLOCAL, LUID};
use windows_sys::Win32::Security::Authentication::Identity::{
    KerbS4ULogon, LsaDeregisterLogonProcess, LsaFreeReturnBuffer, LsaLogonUser,
    LsaLookupAuthenticationPackage, LsaRegisterLogonProcess, MsV1_0S4ULogon, KERB_S4U_LOGON,
    LSA_STRING, LSA_UNICODE_STRING, MSV1_0_S4U_LOGON, SECURITY_LOGON_TYPE,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, DuplicateTokenEx, GetTokenInformation, LogonUserW, LookupAccountNameW,
    LookupPrivilegeValueW, SecurityImpersonation, TokenGroups, TokenPrimary,
    LOGON32_LOGON_NETWORK_CLEARTEXT, LOGON32_PROVIDER_DEFAULT, LUID_AND_ATTRIBUTES, QUOTA_LIMITS,
    SE_PRIVILEGE_ENABLED, SID_NAME_USE, TOKEN_ADJUST_PRIVILEGES, TOKEN_ALL_ACCESS, TOKEN_GROUPS,
    TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_SOURCE,
};
use windows_sys::Win32::System::SystemInformation::{
    ComputerNameDnsDomain, ComputerNameNetBIOS, GetComputerNameExW,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::config::AppConfig;
use crate::lockout::LockoutGuard;
use crate::policy::{
    authorized_keys_file_contains, evaluate_token_groups, is_pre_auth_denied, parse_ssh_username,
};
use crate::{log_err, log_info, log_warn};

#[allow(clippy::upper_case_acronyms)]
#[repr(C)]
struct PROFILEINFOW {
    dwSize: u32,
    dwFlags: u32,
    lpUserName: *mut u16,
    lpProfilePath: *mut u16,
    lpDefaultPath: *mut u16,
    lpServerName: *mut u16,
    lpPolicyPath: *mut u16,
    hProfile: HANDLE,
}

const PI_NOUI: u32 = 0x0000_0001;

#[link(name = "userenv")]
extern "system" {
    fn LoadUserProfileW(hToken: HANDLE, lpProfileInfo: *mut PROFILEINFOW) -> i32;
    fn UnloadUserProfile(hToken: HANDLE, hProfile: HANDLE) -> i32;
    fn GetUserProfileDirectoryW(hToken: HANDLE, lpProfileDir: *mut u16, lpcchSize: *mut u32)
        -> i32;
    pub fn CreateEnvironmentBlock(
        lpEnvironment: *mut *mut core::ffi::c_void,
        hToken: HANDLE,
        bInherit: i32,
    ) -> i32;
    pub fn DestroyEnvironmentBlock(lpEnvironment: *mut core::ffi::c_void) -> i32;
}

const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as isize;
const KEY_READ: u32 = 0x0002_0019;

#[link(name = "advapi32")]
extern "system" {
    fn RegOpenKeyExW(
        hKey: isize,
        lpSubKey: *const u16,
        ulOptions: u32,
        samDesired: u32,
        phkResult: *mut isize,
    ) -> u32;
    fn RegQueryValueExW(
        hKey: isize,
        lpValueName: *const u16,
        lpReserved: *mut u32,
        lpType: *mut u32,
        lpData: *mut u8,
        lpcbData: *mut u32,
    ) -> u32;
    fn RegCloseKey(hKey: isize) -> u32;
}

pub fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub fn from_wide_slice(w: &[u16]) -> String {
    let end = w.iter().position(|&c| c == 0).unwrap_or(w.len());
    String::from_utf16_lossy(&w[..end])
}

pub fn enable_required_privileges() {
    for priv_name in [
        "SeTcbPrivilege",
        "SeAssignPrimaryTokenPrivilege",
        "SeIncreaseQuotaPrivilege",
        "SeRestorePrivilege",
        "SeBackupPrivilege",
        "SeImpersonatePrivilege",
    ] {
        enable_priv(priv_name);
    }
}

fn enable_priv(name: &str) {
    unsafe {
        let mut htok: HANDLE = null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut htok,
        ) == 0
        {
            log_warn!(
                "enable_priv {name}: OpenProcessToken err {}",
                GetLastError()
            );
            return;
        }
        let wname = to_wide(name);
        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        if LookupPrivilegeValueW(null(), wname.as_ptr(), &mut luid) == 0 {
            log_warn!(
                "enable_priv {name}: LookupPrivilegeValueW err {}",
                GetLastError()
            );
            CloseHandle(htok);
            return;
        }
        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        AdjustTokenPrivileges(htok, 0, &tp, 0, null_mut(), null_mut());
        let err = GetLastError();
        if err != 0 {
            log_warn!("enable_priv {name}: AdjustTokenPrivileges last_err {err}");
        }
        CloseHandle(htok);
    }
}

fn get_computer_name_ex(fmt: i32) -> String {
    unsafe {
        let mut len: u32 = 0;
        GetComputerNameExW(fmt, null_mut(), &mut len);
        if len == 0 {
            return String::new();
        }
        let mut buf = vec![0u16; len as usize];
        if GetComputerNameExW(fmt, buf.as_mut_ptr(), &mut len) != 0 {
            String::from_utf16_lossy(&buf[..len as usize])
        } else {
            String::new()
        }
    }
}

pub fn sid_to_string(psid: *const core::ffi::c_void) -> Option<String> {
    unsafe {
        let mut ptr: *mut u16 = null_mut();
        if ConvertSidToStringSidW(psid as *mut _, &mut ptr) == 0 || ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
        LocalFree(ptr as HLOCAL);
        Some(s)
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedAccount {
    pub raw_input: String,
    pub sam_user: String,
    pub domain: String,
    pub upn: Option<String>,
    pub sid: String,
    pub is_local: bool,
    pub profile_dir: Option<PathBuf>,
}

fn read_profile_dir_from_registry(sid: &str) -> Option<PathBuf> {
    unsafe {
        let subkey = to_wide(&format!(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"
        ));
        let mut hkey: isize = 0;
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return None;
        }
        let val_name = to_wide("ProfileImagePath");
        let mut vtype: u32 = 0;
        let mut cb: u32 = 0;
        let rc = RegQueryValueExW(
            hkey,
            val_name.as_ptr(),
            null_mut(),
            &mut vtype,
            null_mut(),
            &mut cb,
        );
        if rc != 0 || cb < 2 {
            RegCloseKey(hkey);
            return None;
        }
        let mut bytes = vec![0u8; cb as usize];
        let rc = RegQueryValueExW(
            hkey,
            val_name.as_ptr(),
            null_mut(),
            &mut vtype,
            bytes.as_mut_ptr(),
            &mut cb,
        );
        RegCloseKey(hkey);
        if rc != 0 {
            return None;
        }
        let (chunks, _) = bytes.as_chunks::<2>();
        let w: Vec<u16> = chunks.iter().map(|&c| u16::from_le_bytes(c)).collect();
        let s = from_wide_slice(&w);
        if s.is_empty() {
            None
        } else {
            Some(PathBuf::from(s))
        }
    }
}

pub fn resolve_account(ssh_user: &str) -> Option<ResolvedAccount> {
    let parsed = parse_ssh_username(ssh_user)?;
    unsafe {
        let wname = to_wide(&parsed.lookup_name);
        let mut sid_size: u32 = 0;
        let mut dom_size: u32 = 0;
        let mut use_type: SID_NAME_USE = 0;
        LookupAccountNameW(
            null(),
            wname.as_ptr(),
            null_mut(),
            &mut sid_size,
            null_mut(),
            &mut dom_size,
            &mut use_type,
        );
        if sid_size == 0 {
            return None;
        }
        let mut sid_buf = vec![0u8; sid_size as usize];
        let mut dom_buf = vec![0u16; dom_size.max(1) as usize];
        if LookupAccountNameW(
            null(),
            wname.as_ptr(),
            sid_buf.as_mut_ptr() as *mut _,
            &mut sid_size,
            dom_buf.as_mut_ptr(),
            &mut dom_size,
            &mut use_type,
        ) == 0
        {
            return None;
        }
        if use_type != 1 {
            return None;
        }
        let sid = sid_to_string(sid_buf.as_ptr() as *const _)?;
        let domain = from_wide_slice(&dom_buf[..dom_size as usize]);
        let local_netbios = get_computer_name_ex(ComputerNameNetBIOS);
        let is_local = domain.eq_ignore_ascii_case(&local_netbios) || domain == ".";
        let profile_dir = read_profile_dir_from_registry(&sid);

        Some(ResolvedAccount {
            raw_input: ssh_user.trim().to_string(),
            sam_user: parsed.sam_user,
            domain,
            upn: parsed.upn,
            sid,
            is_local,
            profile_dir,
        })
    }
}

pub fn candidate_pubkey_matches(cfg: &AppConfig, acct: &ResolvedAccount, key: &PublicKey) -> bool {
    if authorized_keys_file_contains(Path::new(&cfg.administrators_authorized_keys), key) {
        return true;
    }
    if let Some(ref pdir) = acct.profile_dir {
        if authorized_keys_file_contains(&pdir.join(".ssh").join("authorized_keys"), key) {
            return true;
        }
    }
    false
}

fn token_group_sids(token: HANDLE) -> Vec<String> {
    let mut result = Vec::new();
    unsafe {
        let mut needed: u32 = 0;
        GetTokenInformation(token, TokenGroups, null_mut(), 0, &mut needed);
        if needed == 0 {
            return result;
        }
        let mut buf = vec![0u8; needed as usize];
        if GetTokenInformation(
            token,
            TokenGroups,
            buf.as_mut_ptr() as *mut _,
            needed,
            &mut needed,
        ) == 0
        {
            return result;
        }
        let tg = &*(buf.as_ptr() as *const TOKEN_GROUPS);
        let count = tg.GroupCount as usize;
        let ptr = tg.Groups.as_ptr();
        for i in 0..count {
            let entry = &*ptr.add(i);
            if (entry.Attributes & 0x14) != 0 {
                if let Some(s) = sid_to_string(entry.Sid) {
                    result.push(s);
                }
            }
        }
    }
    result
}

fn s4u_logon_token(acct: &ResolvedAccount) -> Result<HANDLE> {
    unsafe {
        let mut lsa: HANDLE = null_mut();
        let mut mode: u32 = 0;
        let origin = b"rsshd\0";
        let origin_lsa = LSA_STRING {
            Length: 5,
            MaximumLength: 6,
            Buffer: origin.as_ptr() as *mut u8,
        };
        let st = LsaRegisterLogonProcess(&origin_lsa, &mut lsa, &mut mode);
        if st != 0 {
            return Err(anyhow!(
                "LsaRegisterLogonProcess failed: NTSTATUS 0x{st:08x}"
            ));
        }

        let token_res = if acct.is_local {
            s4u_msv1_0(lsa, &origin_lsa, &acct.sam_user, ".")
        } else {
            let dns_dom = get_computer_name_ex(ComputerNameDnsDomain);
            let upn = acct.upn.clone().unwrap_or_else(|| {
                if !dns_dom.is_empty() {
                    format!("{}@{}", acct.sam_user, dns_dom)
                } else {
                    acct.sam_user.clone()
                }
            });
            let realm = if !dns_dom.is_empty() {
                dns_dom
            } else {
                acct.domain.clone()
            };
            match s4u_kerberos(lsa, &origin_lsa, &upn, &realm) {
                Ok(t) => Ok(t),
                Err(ke) => {
                    log_warn!(
                        "KERB_S4U_LOGON for {} failed ({ke}), trying MSV1_0 S4U",
                        acct.raw_input
                    );
                    s4u_msv1_0(lsa, &origin_lsa, &acct.sam_user, &acct.domain)
                }
            }
        };

        LsaDeregisterLogonProcess(lsa);

        let raw_token = token_res?;
        let mut primary: HANDLE = null_mut();
        if DuplicateTokenEx(
            raw_token,
            TOKEN_ALL_ACCESS,
            null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut primary,
        ) == 0
        {
            let err = GetLastError();
            CloseHandle(raw_token);
            return Err(anyhow!("DuplicateTokenEx failed: win32 {err}"));
        }
        CloseHandle(raw_token);
        Ok(primary)
    }
}

unsafe fn s4u_msv1_0(
    lsa: HANDLE,
    origin_lsa: &LSA_STRING,
    user: &str,
    domain: &str,
) -> Result<HANDLE> {
    let pkg_name = b"MICROSOFT_AUTHENTICATION_PACKAGE_V1_0\0";
    let pkg_lsa = LSA_STRING {
        Length: (pkg_name.len() - 1) as u16,
        MaximumLength: pkg_name.len() as u16,
        Buffer: pkg_name.as_ptr() as *mut u8,
    };
    let mut auth_pkg: u32 = 0;
    let st = LsaLookupAuthenticationPackage(lsa, &pkg_lsa, &mut auth_pkg);
    if st != 0 {
        return Err(anyhow!("LsaLookupAuthenticationPackage(MSV1_0) 0x{st:08x}"));
    }

    let u16s: Vec<u16> = user.encode_utf16().collect();
    let d16s: Vec<u16> = domain.encode_utf16().collect();
    let base = std::mem::size_of::<MSV1_0_S4U_LOGON>();
    let ub = u16s.len() * 2;
    let db = d16s.len() * 2;
    let mut buf = vec![0u8; base + ub + db];
    let p = buf.as_mut_ptr();
    let s4u = p as *mut MSV1_0_S4U_LOGON;
    (*s4u).MessageType = MsV1_0S4ULogon;
    (*s4u).Flags = 0;
    let ubuf = p.add(base);
    std::ptr::copy_nonoverlapping(u16s.as_ptr() as *const u8, ubuf, ub);
    (*s4u).UserPrincipalName = LSA_UNICODE_STRING {
        Length: ub as u16,
        MaximumLength: ub as u16,
        Buffer: ubuf as *mut u16,
    };
    let dbuf = p.add(base + ub);
    std::ptr::copy_nonoverlapping(d16s.as_ptr() as *const u8, dbuf, db);
    (*s4u).DomainName = LSA_UNICODE_STRING {
        Length: db as u16,
        MaximumLength: db as u16,
        Buffer: dbuf as *mut u16,
    };

    lsa_logon_call(lsa, origin_lsa, auth_pkg, &buf)
}

unsafe fn s4u_kerberos(
    lsa: HANDLE,
    origin_lsa: &LSA_STRING,
    client_upn: &str,
    client_realm: &str,
) -> Result<HANDLE> {
    let pkg_name = b"Kerberos\0";
    let pkg_lsa = LSA_STRING {
        Length: (pkg_name.len() - 1) as u16,
        MaximumLength: pkg_name.len() as u16,
        Buffer: pkg_name.as_ptr() as *mut u8,
    };
    let mut auth_pkg: u32 = 0;
    let st = LsaLookupAuthenticationPackage(lsa, &pkg_lsa, &mut auth_pkg);
    if st != 0 {
        return Err(anyhow!(
            "LsaLookupAuthenticationPackage(Kerberos) 0x{st:08x}"
        ));
    }

    let u16s: Vec<u16> = client_upn.encode_utf16().collect();
    let r16s: Vec<u16> = client_realm.encode_utf16().collect();
    let base = std::mem::size_of::<KERB_S4U_LOGON>();
    let ub = u16s.len() * 2;
    let rb = r16s.len() * 2;
    let mut buf = vec![0u8; base + ub + rb];
    let p = buf.as_mut_ptr();
    let s4u = p as *mut KERB_S4U_LOGON;
    (*s4u).MessageType = KerbS4ULogon;
    (*s4u).Flags = 0;
    let ubuf = p.add(base);
    std::ptr::copy_nonoverlapping(u16s.as_ptr() as *const u8, ubuf, ub);
    (*s4u).ClientUpn = LSA_UNICODE_STRING {
        Length: ub as u16,
        MaximumLength: ub as u16,
        Buffer: ubuf as *mut u16,
    };
    let rbuf = p.add(base + ub);
    std::ptr::copy_nonoverlapping(r16s.as_ptr() as *const u8, rbuf, rb);
    (*s4u).ClientRealm = LSA_UNICODE_STRING {
        Length: rb as u16,
        MaximumLength: rb as u16,
        Buffer: rbuf as *mut u16,
    };

    lsa_logon_call(lsa, origin_lsa, auth_pkg, &buf)
}

unsafe fn lsa_logon_call(
    lsa: HANDLE,
    origin_lsa: &LSA_STRING,
    auth_pkg: u32,
    auth_info: &[u8],
) -> Result<HANDLE> {
    let source = TOKEN_SOURCE {
        SourceName: [
            b'r' as i8, b's' as i8, b's' as i8, b'h' as i8, b'd' as i8, 0, 0, 0,
        ],
        SourceIdentifier: LUID {
            LowPart: 0x5253,
            HighPart: 0,
        },
    };
    let mut profile: *mut core::ffi::c_void = null_mut();
    let mut profile_len: u32 = 0;
    let mut logon_id = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    let mut token: HANDLE = null_mut();
    let mut quotas: QUOTA_LIMITS = std::mem::zeroed();
    let mut sub_status: i32 = 0;

    let st = LsaLogonUser(
        lsa,
        origin_lsa,
        SECURITY_LOGON_TYPE(3),
        auth_pkg,
        auth_info.as_ptr() as *const _,
        auth_info.len() as u32,
        null(),
        &source,
        &mut profile,
        &mut profile_len,
        &mut logon_id,
        &mut token,
        &mut quotas,
        &mut sub_status,
    );
    if !profile.is_null() {
        LsaFreeReturnBuffer(profile);
    }
    if st != 0 {
        return Err(anyhow!(
            "LsaLogonUser NTSTATUS 0x{st:08x} substatus 0x{sub_status:08x}"
        ));
    }
    Ok(token)
}

pub struct AuthenticatedUser {
    token: HANDLE,
    profile_handle: HANDLE,
    pub username: String,
    pub domain: String,
    pub sid: String,
    pub profile_dir: PathBuf,
    pub is_admin: bool,
}

unsafe impl Send for AuthenticatedUser {}
unsafe impl Sync for AuthenticatedUser {}

impl AuthenticatedUser {
    pub fn token(&self) -> HANDLE {
        self.token
    }

    fn from_token(token: HANDLE, acct: &ResolvedAccount, cfg: &AppConfig) -> Result<Self> {
        let groups = token_group_sids(token);
        let is_admin = match evaluate_token_groups(cfg, &acct.sid, &groups) {
            Ok(flag) => flag,
            Err(e) => {
                unsafe {
                    CloseHandle(token);
                }
                return Err(anyhow!(
                    "policy denied login for {}\\{}: {e}",
                    acct.domain,
                    acct.sam_user
                ));
            }
        };

        let mut wuser = to_wide(&acct.sam_user);
        let mut pinfo = PROFILEINFOW {
            dwSize: std::mem::size_of::<PROFILEINFOW>() as u32,
            dwFlags: PI_NOUI,
            lpUserName: wuser.as_mut_ptr(),
            lpProfilePath: null_mut(),
            lpDefaultPath: null_mut(),
            lpServerName: null_mut(),
            lpPolicyPath: null_mut(),
            hProfile: null_mut(),
        };
        let profile_handle = unsafe {
            if LoadUserProfileW(token, &mut pinfo) != 0 {
                pinfo.hProfile
            } else {
                log_warn!(
                    "LoadUserProfileW for {}\\{} failed: win32 {} (continuing without profile hive)",
                    acct.domain,
                    acct.sam_user,
                    GetLastError()
                );
                null_mut()
            }
        };

        let profile_dir = query_user_profile_dir(token)
            .or_else(|| acct.profile_dir.clone())
            .unwrap_or_else(|| PathBuf::from(r"C:\Users\Public"));

        Ok(Self {
            token,
            profile_handle,
            username: acct.sam_user.clone(),
            domain: acct.domain.clone(),
            sid: acct.sid.clone(),
            profile_dir,
            is_admin,
        })
    }
}

impl Drop for AuthenticatedUser {
    fn drop(&mut self) {
        unsafe {
            if !self.profile_handle.is_null() {
                UnloadUserProfile(self.token, self.profile_handle);
                self.profile_handle = null_mut();
            }
            if !self.token.is_null() {
                CloseHandle(self.token);
                self.token = null_mut();
            }
        }
    }
}

fn query_user_profile_dir(token: HANDLE) -> Option<PathBuf> {
    unsafe {
        let mut len: u32 = 0;
        GetUserProfileDirectoryW(token, null_mut(), &mut len);
        if len == 0 {
            return None;
        }
        let mut buf = vec![0u16; len as usize];
        if GetUserProfileDirectoryW(token, buf.as_mut_ptr(), &mut len) != 0 {
            let s = from_wide_slice(&buf);
            if !s.is_empty() {
                return Some(PathBuf::from(s));
            }
        }
        None
    }
}

pub fn authenticate_publickey(
    cfg: &AppConfig,
    ssh_user: &str,
    verified_key: &PublicKey,
) -> Result<AuthenticatedUser> {
    let acct =
        resolve_account(ssh_user).ok_or_else(|| anyhow!("unknown Windows account '{ssh_user}'"))?;
    if is_pre_auth_denied(cfg, ssh_user, Some(&acct.sam_user), Some(&acct.sid)) {
        return Err(anyhow!("account '{ssh_user}' is denied by policy"));
    }

    let token = s4u_logon_token(&acct)?;
    let user = AuthenticatedUser::from_token(token, &acct, cfg)?;

    let authorized = if user.is_admin {
        authorized_keys_file_contains(Path::new(&cfg.administrators_authorized_keys), verified_key)
            || authorized_keys_file_contains(
                &user.profile_dir.join(".ssh").join("authorized_keys"),
                verified_key,
            )
    } else {
        authorized_keys_file_contains(
            &user.profile_dir.join(".ssh").join("authorized_keys"),
            verified_key,
        )
    };

    if !authorized {
        return Err(anyhow!(
            "verified key not authorized for {}\\{} (is_admin={})",
            user.domain,
            user.username,
            user.is_admin
        ));
    }

    log_info!(
        "pubkey auth SUCCESS for {}\\{} (sid={}, is_admin={}, home={})",
        user.domain,
        user.username,
        user.sid,
        user.is_admin,
        user.profile_dir.display()
    );
    Ok(user)
}

pub fn authenticate_password(
    cfg: &AppConfig,
    lockout: &LockoutGuard,
    ssh_user: &str,
    password: &str,
) -> Result<AuthenticatedUser> {
    let acct = match resolve_account(ssh_user) {
        Some(a) => a,
        None => {
            log_warn!("password auth rejected pre-LSA: unknown account '{ssh_user}'");
            return Err(anyhow!("unknown account"));
        }
    };
    if is_pre_auth_denied(cfg, ssh_user, Some(&acct.sam_user), Some(&acct.sid)) {
        log_warn!(
            "password auth rejected pre-LSA: denied account '{ssh_user}' (sid={})",
            acct.sid
        );
        return Err(anyhow!("account denied"));
    }
    if let Err(retry_secs) = lockout.check_allowed(&acct.sid) {
        log_warn!(
            "password auth blocked by lockout guard for {}\\{} (sid={}, retry_in={}s)",
            acct.domain,
            acct.sam_user,
            acct.sid,
            retry_secs
        );
        return Err(anyhow!("lockout guard active"));
    }

    let mut token: HANDLE = null_mut();
    let ok = unsafe {
        let mut wpass = to_wide(password);
        let res = if let Some(ref upn) = acct.upn {
            let wupn = to_wide(upn);
            LogonUserW(
                wupn.as_ptr(),
                null(),
                wpass.as_ptr(),
                LOGON32_LOGON_NETWORK_CLEARTEXT,
                LOGON32_PROVIDER_DEFAULT,
                &mut token,
            )
        } else {
            let wuser = to_wide(&acct.sam_user);
            let wdom = to_wide(if acct.is_local { "." } else { &acct.domain });
            LogonUserW(
                wuser.as_ptr(),
                wdom.as_ptr(),
                wpass.as_ptr(),
                LOGON32_LOGON_NETWORK_CLEARTEXT,
                LOGON32_PROVIDER_DEFAULT,
                &mut token,
            )
        };
        for c in &mut wpass {
            std::ptr::write_volatile(c, 0);
        }
        res
    };

    if ok == 0 {
        let err = unsafe { GetLastError() };
        let fails = lockout.record_failure(&acct.sid);
        log_warn!(
            "password auth FAILED for {}\\{} (sid={}, win32={}, failures={}/{})",
            acct.domain,
            acct.sam_user,
            acct.sid,
            err,
            fails,
            cfg.max_password_failures_per_window
        );
        return Err(anyhow!("LogonUserW failed: win32 {err}"));
    }

    lockout.record_success(&acct.sid);
    let user = match AuthenticatedUser::from_token(token, &acct, cfg) {
        Ok(u) => u,
        Err(e) => {
            log_err!("password auth post-logon policy reject: {e}");
            return Err(e);
        }
    };

    log_info!(
        "password auth SUCCESS for {}\\{} (sid={}, is_admin={}, home={})",
        user.domain,
        user.username,
        user.sid,
        user.is_admin,
        user.profile_dir.display()
    );
    Ok(user)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_builtin_administrator_and_rejects_unknown() {
        let admin = resolve_account("Administrator");
        assert!(admin.is_some());
        let a = admin.unwrap();
        assert!(a.sid.starts_with("S-1-5-21-"));
        assert!(a.is_local);

        assert!(resolve_account("nonexistent_rsshd_test_user_99999").is_none());
    }
}
