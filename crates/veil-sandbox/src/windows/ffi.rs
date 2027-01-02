//! Safe RAII Win32 FFI wrappers for the Windows AppContainer / Job Object /
//! hidden desktop sandbox backend (`docs/architecture/05` §2.2).
//!
//! This module is the ONLY file in `veil-sandbox` permitted to contain `unsafe`
//! (enforced by `scripts/audit-unsafe.sh`). Every `unsafe` block wraps exactly
//! one FFI call or pointer operation, carries a `// SAFETY:` justification, and
//! converts Win32 failures into typed [`SandboxError::NativeSandbox`] variants
//! carrying only static reason codes — never raw paths, SIDs, or Win32 error
//! messages.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs::File;
use std::mem::{size_of, size_of_val};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
use std::path::Path;
use std::ptr;
use std::slice;

use windows_sys::core::PWSTR;
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, SetHandleInformation, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE,
    HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, STILL_ACTIVE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, EqualSid, FreeSid, GetAce, GetAclInformation, GetSecurityDescriptorControl,
    GetSecurityDescriptorDacl, GetTokenInformation, TokenUser, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
    ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, INHERITED_ACE,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    SECURITY_CAPABILITIES, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_BASIC_LIMIT_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PROCESS_MEMORY,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, CreateDesktopW, DESKTOP_CREATEMENU, DESKTOP_CREATEWINDOW, DESKTOP_ENUMERATE,
    DESKTOP_HOOKCONTROL, DESKTOP_READOBJECTS, DESKTOP_WRITEOBJECTS, HDESK,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess, GetExitCodeProcess,
    InitializeProcThreadAttributeList, OpenProcessToken, ResumeThread, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    STARTUPINFOW,
};

use crate::error::{Result, SandboxError};

/// `ACCESS_ALLOWED_ACE_TYPE` from WinNT (`0u8`).
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;

/// Minimum access mask for an isolated hidden desktop created for a worker.
/// Deliberately omits `DESKTOP_SWITCHDESKTOP` so the worker can never switch
/// the interactive user onto the hidden desktop.
const HIDDEN_DESKTOP_ACCESS: u32 = DESKTOP_READOBJECTS
    | DESKTOP_CREATEWINDOW
    | DESKTOP_CREATEMENU
    | DESKTOP_HOOKCONTROL
    | DESKTOP_ENUMERATE
    | DESKTOP_WRITEOBJECTS
    | READ_CONTROL
    | WRITE_DAC;

/// Win32 `GetLastError()` wrapper (kept inside the FFI module).
fn last_win32_error() -> u32 {
    // SAFETY: `GetLastError` reads the calling thread's last-error slot and
    // has no preconditions.
    unsafe { windows_sys::Win32::Foundation::GetLastError() }
}

/// Convert a Win32 `BOOL` return into a typed error (`0` means failure).
fn bool_ok(status: i32, reason: &'static str) -> Result<()> {
    if status == 0 {
        Err(SandboxError::native_sandbox(reason))
    } else {
        Ok(())
    }
}

/// Convert a Win32 `WIN32_ERROR` return into a typed error (`ERROR_SUCCESS`
/// / `0` means success).
fn error_code_ok(status: u32, reason: &'static str) -> Result<()> {
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(SandboxError::native_sandbox(reason))
    }
}

/// Convert a Win32 `HRESULT` return into a typed error (`< 0` means failure).
fn hresult_ok(hr: i32, reason: &'static str) -> Result<()> {
    if hr < 0 {
        Err(SandboxError::native_sandbox(reason))
    } else {
        Ok(())
    }
}

/// Encode a Rust UTF-8 string as a NUL-terminated UTF-16 buffer.
#[must_use]
pub fn to_wide_nul(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Encode a filesystem [`Path`] as a NUL-terminated UTF-16 buffer without
/// lossy UTF-8 conversion.
fn path_to_wide_nul(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Quote a single executable path into a NUL-terminated UTF-16 command line
/// suitable for `CreateProcessW`'s mutable `lpCommandLine`.
fn quoted_command_line(executable: &Path) -> Vec<u16> {
    let mut wide = Vec::new();
    wide.push(u16::from(b'"'));
    for unit in executable.as_os_str().encode_wide() {
        wide.push(unit);
    }
    wide.push(u16::from(b'"'));
    wide.push(0);
    wide
}

/// Copy a NUL-terminated UTF-16 Win32 string pointer into a Rust `String`.
///
/// # Safety
///
/// `ptr` must be non-null and point to a readable NUL-terminated UTF-16 buffer.
unsafe fn wide_ptr_to_string(ptr: PWSTR) -> String {
    let mut len = 0usize;
    loop {
        // SAFETY: caller guarantees `ptr` points to a valid NUL-terminated
        // UTF-16 buffer; each step stays within that allocation.
        let cursor = unsafe { ptr.add(len) };
        // SAFETY: `cursor` points to a readable code unit inside the
        // NUL-terminated buffer guaranteed by the caller.
        let unit = unsafe { *cursor };
        if unit == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: `len` stops before the NUL terminator, so `ptr..ptr+len` is a
    // valid readable slice of UTF-16 code units.
    let units = unsafe { slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(units)
}

/// RAII wrapper for memory allocated by the Win32 local allocator (`LocalFree`).
struct OwnedLocalAlloc {
    ptr: *mut c_void,
}

impl OwnedLocalAlloc {
    /// Wrap a non-null local-allocator pointer.
    ///
    /// # Safety
    ///
    /// `ptr` must be null or allocated by the Win32 local allocator and not
    /// freed elsewhere.
    unsafe fn from_raw(ptr: *mut c_void) -> Self {
        Self { ptr }
    }
}

impl Drop for OwnedLocalAlloc {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` was allocated by the Win32 local allocator
            // and is freed exactly once here.
            let _ = unsafe { LocalFree(self.ptr) };
            self.ptr = ptr::null_mut();
        }
    }
}

/// Outcome of waiting on a Win32 handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitOutcome {
    /// The handle became signaled (`WAIT_OBJECT_0`).
    Signaled,
    /// The wait timed out (`WAIT_TIMEOUT`).
    TimedOut,
}

/// RAII wrapper around an owned Win32 `HANDLE` (process, thread, pipe, file,
/// token, or job). Closes the handle exactly once on drop (including unwinds).
pub struct OwnedHandle {
    handle: HANDLE,
}

impl OwnedHandle {
    /// Take ownership of a raw Win32 handle.
    ///
    /// # Safety
    ///
    /// `handle` must be a valid, owned kernel handle (or null /
    /// `INVALID_HANDLE_VALUE`) that will not be closed elsewhere.
    #[must_use]
    pub unsafe fn from_raw_handle(handle: HANDLE) -> Self {
        Self { handle }
    }

    /// Borrow the underlying raw handle.
    #[must_use]
    pub fn raw(&self) -> HANDLE {
        self.handle
    }

    /// Consume the wrapper and return the raw handle without closing it.
    #[must_use]
    pub fn into_raw(self) -> HANDLE {
        let handle = self.handle;
        std::mem::forget(self);
        handle
    }

    /// Convert an owned pipe handle into a safe [`std::fs::File`].
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::NativeSandbox`] if the handle is null or
    /// `INVALID_HANDLE_VALUE`.
    pub fn into_file(self) -> Result<File> {
        if self.handle.is_null() || self.handle == INVALID_HANDLE_VALUE {
            return Err(SandboxError::native_sandbox("invalid_pipe_handle"));
        }
        let raw = self.into_raw();
        // SAFETY: `raw` is a valid, uniquely owned synchronous pipe handle
        // transferred to `File`, which assumes sole closing responsibility.
        let file = unsafe { File::from_raw_handle(raw as RawHandle) };
        Ok(file)
    }

    /// Toggle `HANDLE_FLAG_INHERIT` on this handle.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::NativeSandbox`] if `SetHandleInformation` fails.
    pub fn set_inheritable(&self, inheritable: bool) -> Result<()> {
        let flags = if inheritable { HANDLE_FLAG_INHERIT } else { 0 };
        // SAFETY: `self.handle` is a valid kernel handle owned by `self`.
        let status = unsafe { SetHandleInformation(self.handle, HANDLE_FLAG_INHERIT, flags) };
        bool_ok(status, "handle_inherit_flag")
    }

    /// Wait up to `timeout_ms` milliseconds for the handle to become signaled.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::NativeSandbox`] if the wait fails.
    pub fn wait_ms(&self, timeout_ms: u32) -> Result<WaitOutcome> {
        // SAFETY: `self.handle` is a valid kernel handle owned by `self`.
        let status = unsafe { WaitForSingleObject(self.handle, timeout_ms) };
        if status == WAIT_OBJECT_0 {
            Ok(WaitOutcome::Signaled)
        } else if status == WAIT_TIMEOUT {
            Ok(WaitOutcome::TimedOut)
        } else {
            Err(SandboxError::native_sandbox("wait_failed"))
        }
    }

    /// Wait indefinitely for the handle to become signaled.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::NativeSandbox`] if the wait fails.
    pub fn wait_indefinite(&self, reason: &'static str) -> Result<()> {
        // SAFETY: `self.handle` is a valid kernel handle owned by `self`.
        let status = unsafe { WaitForSingleObject(self.handle, u32::MAX) };
        if status == WAIT_OBJECT_0 {
            Ok(())
        } else {
            Err(SandboxError::native_sandbox(reason))
        }
    }

    /// Terminate the process referenced by this handle.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::NativeSandbox`] if `TerminateProcess` fails.
    pub fn terminate_process(&self, exit_code: u32) -> Result<()> {
        // SAFETY: `self.handle` is a valid process handle owned by `self`.
        let status = unsafe { TerminateProcess(self.handle, exit_code) };
        bool_ok(status, "process_terminate")
    }

    /// Query the exit code of a process handle, returning `None` if it is
    /// still running (`STILL_ACTIVE`).
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::NativeSandbox`] if `GetExitCodeProcess` fails.
    pub fn process_exit_code(&self) -> Result<Option<i32>> {
        let mut code: u32 = 0;
        // SAFETY: `self.handle` is a valid process handle and `code` is a
        // writable local `u32`.
        let status = unsafe { GetExitCodeProcess(self.handle, &mut code) };
        bool_ok(status, "process_exit_code")?;
        if code == STILL_ACTIVE as u32 {
            Ok(None)
        } else {
            Ok(Some(code as i32))
        }
    }

    /// Resume a suspended thread handle.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::NativeSandbox`] if `ResumeThread` returns
    /// `(DWORD)-1`.
    fn resume_thread(&self) -> Result<()> {
        // SAFETY: `self.handle` is a valid thread handle owned by `self`.
        let prev_suspend_count = unsafe { ResumeThread(self.handle) };
        if prev_suspend_count == u32::MAX {
            Err(SandboxError::native_sandbox("thread_resume"))
        } else {
            Ok(())
        }
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            // SAFETY: `self.handle` is a valid, uniquely owned kernel handle
            // closed exactly once on drop.
            let _ = unsafe { CloseHandle(self.handle) };
            self.handle = ptr::null_mut();
        }
    }
}

impl AsRawHandle for OwnedHandle {
    fn as_raw_handle(&self) -> RawHandle {
        self.handle as RawHandle
    }
}

/// RAII wrapper around a Win32 SID freed via `FreeSid` on drop.
pub struct OwnedSid {
    sid: PSID,
}

impl OwnedSid {
    /// Take ownership of a SID pointer allocated by Win32.
    ///
    /// # Safety
    ///
    /// `sid` must be non-null, valid, and allocated so `FreeSid` can release it.
    #[must_use]
    pub unsafe fn from_raw_sid(sid: PSID) -> Self {
        Self { sid }
    }

    /// Borrow the raw SID pointer.
    #[must_use]
    pub fn raw(&self) -> PSID {
        self.sid
    }

    /// Render the SID in canonical SDDL string form (e.g. `S-1-15-2-...`).
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::NativeSandbox`] if conversion fails.
    pub fn to_sddl_string(&self) -> Result<String> {
        let mut string_sid: PWSTR = ptr::null_mut();
        // SAFETY: `self.sid` is a valid SID; on success `string_sid` receives a
        // Win32 local-allocator NUL-terminated UTF-16 string freed below.
        let status = unsafe { ConvertSidToStringSidW(self.sid, &mut string_sid) };
        bool_ok(status, "sid_to_string")?;
        if string_sid.is_null() {
            return Err(SandboxError::native_sandbox("sid_to_string"));
        }
        // SAFETY: `string_sid` was allocated by `ConvertSidToStringSidW` and
        // must be freed with `LocalFree`.
        let _guard = unsafe { OwnedLocalAlloc::from_raw(string_sid.cast()) };
        // SAFETY: `ConvertSidToStringSidW` guarantees a NUL-terminated UTF-16
        // string on success, and `_guard` keeps it alive until return.
        let rendered = unsafe { wide_ptr_to_string(string_sid) };
        Ok(rendered)
    }
}

impl Drop for OwnedSid {
    fn drop(&mut self) {
        if !self.sid.is_null() {
            // SAFETY: `self.sid` is uniquely owned and released once via `FreeSid`.
            let _ = unsafe { FreeSid(self.sid) };
            self.sid = ptr::null_mut();
        }
    }
}

/// A freshly created per-session zero-capability AppContainer profile.
///
/// Created with `pCapabilities = NULL` and `dwCapabilityCount = 0` (no
/// internet client, no private network, no user profile/Documents access).
/// Calls `DeleteAppContainerProfile` and frees the SID on drop.
pub struct AppContainerProfile {
    name_wide: Vec<u16>,
    sid: OwnedSid,
}

impl AppContainerProfile {
    /// Create a new zero-capability AppContainer profile named `name`.
    ///
    /// Fails closed if a profile with `name` already exists or cannot be
    /// created (sessions always use fresh CSPRNG-suffixed names).
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::NativeSandbox`] with reason code
    /// `appcontainer_profile` or `appcontainer_sid`.
    pub fn create(name: &str) -> Result<Self> {
        if name.is_empty() {
            return Err(SandboxError::native_sandbox("appcontainer_profile"));
        }
        let name_wide = to_wide_nul(name);
        let display_wide = to_wide_nul("Veil Document Worker");
        let desc_wide = to_wide_nul("Isolated zero-capability document processing session");
        let mut sid: PSID = ptr::null_mut();
        // SAFETY: all string pointers are NUL-terminated UTF-16 slices kept
        // alive across the call; capability array is null with count 0 (zero
        // capabilities); `sid` receives a Win32-allocated SID on success.
        let hr = unsafe {
            CreateAppContainerProfile(
                name_wide.as_ptr(),
                display_wide.as_ptr(),
                desc_wide.as_ptr(),
                ptr::null(),
                0,
                &mut sid,
            )
        };
        hresult_ok(hr, "appcontainer_profile")?;
        if sid.is_null() {
            // Best-effort cleanup of the newly created profile before failing.
            // SAFETY: `name_wide` is a valid NUL-terminated UTF-16 profile name.
            let _ = unsafe { DeleteAppContainerProfile(name_wide.as_ptr()) };
            return Err(SandboxError::native_sandbox("appcontainer_sid"));
        }
        // SAFETY: `CreateAppContainerProfile` succeeded and returned a valid
        // non-null SID owned by this wrapper.
        let sid = unsafe { OwnedSid::from_raw_sid(sid) };
        Ok(Self { name_wide, sid })
    }

    /// Borrow the zero-capability AppContainer SID.
    #[must_use]
    pub fn sid(&self) -> &OwnedSid {
        &self.sid
    }
}

impl Drop for AppContainerProfile {
    fn drop(&mut self) {
        // SAFETY: `self.name_wide` is a valid NUL-terminated UTF-16 profile
        // name created by `Self::create`; best-effort removal on teardown.
        let _ = unsafe { DeleteAppContainerProfile(self.name_wide.as_ptr()) };
    }
}

/// An isolated hidden Win32 desktop (`CreateDesktopW`).
pub struct HiddenDesktop {
    desktop: HDESK,
    name: String,
}

impl HiddenDesktop {
    /// Create a hidden desktop named `name`.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::NativeSandbox`] with reason code
    /// `hidden_desktop` if `CreateDesktopW` fails.
    pub fn create(name: &str) -> Result<Self> {
        if name.is_empty() {
            return Err(SandboxError::native_sandbox("hidden_desktop"));
        }
        let name_wide = to_wide_nul(name);
        // SAFETY: `name_wide` is a valid NUL-terminated UTF-16 desktop name;
        // device, devmode, and security-attribute pointers are null; returns
        // null on failure which is checked below.
        let desktop = unsafe {
            CreateDesktopW(
                name_wide.as_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                HIDDEN_DESKTOP_ACCESS,
                ptr::null(),
            )
        };
        if desktop.is_null() {
            return Err(SandboxError::native_sandbox("hidden_desktop"));
        }
        Ok(Self {
            desktop,
            name: name.to_owned(),
        })
    }

    /// Desktop name suitable for `STARTUPINFOW::lpDesktop`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Raw desktop handle.
    #[must_use]
    pub fn raw(&self) -> HDESK {
        self.desktop
    }
}

impl Drop for HiddenDesktop {
    fn drop(&mut self) {
        if !self.desktop.is_null() {
            // SAFETY: `self.desktop` is a valid desktop handle uniquely owned
            // by this wrapper and closed exactly once on drop.
            let _ = unsafe { CloseDesktop(self.desktop) };
            self.desktop = ptr::null_mut();
        }
    }
}

/// A Win32 Job Object enforcing `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, explicit
/// process & job memory caps, and an active-process limit.
pub struct JobObject {
    handle: OwnedHandle,
}

impl JobObject {
    /// Create an unnamed Job Object with kill-on-close, memory, and
    /// active-process limits applied before any worker is assigned.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::NativeSandbox`] with reason code
    /// `job_object_create` or `job_object_limits`.
    pub fn create(memory_limit_bytes: usize, max_active_processes: u32) -> Result<Self> {
        if memory_limit_bytes == 0 || max_active_processes == 0 {
            return Err(SandboxError::native_sandbox("job_object_limits"));
        }
        // SAFETY: creating an unnamed Job Object with default attributes has
        // no pointer preconditions; returns null on failure.
        let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if raw.is_null() {
            return Err(SandboxError::native_sandbox("job_object_create"));
        }
        // SAFETY: `raw` is a valid non-null job handle returned by
        // `CreateJobObjectW` and uniquely owned by this wrapper.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        let job = Self { handle };
        job.apply_limits(memory_limit_bytes, max_active_processes)?;
        Ok(job)
    }

    fn apply_limits(&self, memory_limit_bytes: usize, max_active_processes: u32) -> Result<()> {
        let info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
            BasicLimitInformation: JOBOBJECT_BASIC_LIMIT_INFORMATION {
                LimitFlags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                    | JOB_OBJECT_LIMIT_PROCESS_MEMORY
                    | JOB_OBJECT_LIMIT_JOB_MEMORY
                    | JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
                ActiveProcessLimit: max_active_processes,
                ..JOBOBJECT_BASIC_LIMIT_INFORMATION::default()
            },
            ProcessMemoryLimit: memory_limit_bytes,
            JobMemoryLimit: memory_limit_bytes,
            ..JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default()
        };
        let info_len = u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
            .map_err(|_| SandboxError::native_sandbox("job_object_limits"))?;
        // SAFETY: `self.handle` is a valid job handle, and `&raw const info`
        // points to an initialized `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` of
        // length `info_len` valid for the duration of the call.
        let status = unsafe {
            SetInformationJobObject(
                self.handle.raw(),
                JobObjectExtendedLimitInformation,
                (&raw const info).cast::<c_void>(),
                info_len,
            )
        };
        bool_ok(status, "job_object_limits")
    }

    /// Assign a process handle (ideally still suspended) to this Job Object.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::NativeSandbox`] with reason code
    /// `job_object_assign` if assignment fails.
    pub fn assign(&self, process: &OwnedHandle) -> Result<()> {
        // SAFETY: both `self.handle` (job) and `process` (process) are valid
        // kernel handles owned by their wrappers.
        let status = unsafe { AssignProcessToJobObject(self.handle.raw(), process.raw()) };
        bool_ok(status, "job_object_assign")
    }
}

/// An anonymous OS pipe pair with non-inheritable handles by default.
pub struct AnonymousPipePair {
    read: OwnedHandle,
    write: OwnedHandle,
}

impl AnonymousPipePair {
    /// Create a synchronous anonymous pipe pair with buffer hint `buffer_size`.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::NativeSandbox`] with reason code `pipe_create`.
    pub fn new(buffer_size: u32) -> Result<Self> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>())
                .map_err(|_| SandboxError::native_sandbox("pipe_create"))?,
            lpSecurityDescriptor: ptr::null_mut(),
            bInheritHandle: 0,
        };
        let mut read: HANDLE = ptr::null_mut();
        let mut write: HANDLE = ptr::null_mut();
        // SAFETY: `read`/`write` are writable locals and `sa` is initialized
        // and valid for the duration of the call.
        let status = unsafe { CreatePipe(&mut read, &mut write, &sa, buffer_size) };
        bool_ok(status, "pipe_create")?;
        // SAFETY: `CreatePipe` succeeded, so `read` is a valid owned handle.
        let read = unsafe { OwnedHandle::from_raw_handle(read) };
        // SAFETY: `CreatePipe` succeeded, so `write` is a valid owned handle.
        let write = unsafe { OwnedHandle::from_raw_handle(write) };
        Ok(Self { read, write })
    }

    /// Consume the pair into `(read_end, write_end)`.
    #[must_use]
    pub fn into_parts(self) -> (OwnedHandle, OwnedHandle) {
        (self.read, self.write)
    }
}

/// RAII wrapper for a Win32 `PROC_THREAD_ATTRIBUTE_LIST` with guaranteed
/// pointer alignment.
struct OwnedAttributeList {
    // `u64` storage guarantees 8-byte alignment on all Windows targets.
    storage: Vec<u64>,
    initialized: bool,
}

impl OwnedAttributeList {
    fn new(attribute_count: u32) -> Result<Self> {
        let mut bytes_needed: usize = 0;
        // Sizing call: intentionally fails with `ERROR_INSUFFICIENT_BUFFER`.
        // SAFETY: null list pointer queries the required buffer size into
        // `bytes_needed`.
        let _ = unsafe {
            InitializeProcThreadAttributeList(
                ptr::null_mut(),
                attribute_count,
                0,
                &mut bytes_needed,
            )
        };
        if bytes_needed == 0 {
            return Err(SandboxError::native_sandbox("attribute_list_size"));
        }
        let words = bytes_needed.div_ceil(size_of::<u64>());
        let mut storage = vec![0u64; words];
        let list_ptr = storage.as_mut_ptr().cast::<c_void>() as LPPROC_THREAD_ATTRIBUTE_LIST;
        // SAFETY: `storage` is 8-byte aligned and at least `bytes_needed` bytes
        // long; on success `DeleteProcThreadAttributeList` runs in `Drop`.
        let status = unsafe {
            InitializeProcThreadAttributeList(list_ptr, attribute_count, 0, &mut bytes_needed)
        };
        bool_ok(status, "attribute_list_init")?;
        Ok(Self {
            storage,
            initialized: true,
        })
    }

    fn as_mut_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.storage.as_mut_ptr().cast::<c_void>() as LPPROC_THREAD_ATTRIBUTE_LIST
    }

    /// Update one attribute in the list.
    ///
    /// # Safety
    ///
    /// The memory pointed to by `value` must remain alive and unmoved until
    /// this `OwnedAttributeList` is dropped.
    unsafe fn update(&mut self, attribute: usize, value: *const c_void, size: usize) -> Result<()> {
        let list_ptr = self.as_mut_ptr();
        // SAFETY: `list_ptr` is initialized by `Self::new`, and the caller
        // guarantees `value` stays valid and readable for `size` bytes until
        // this attribute list is dropped.
        let status = unsafe {
            UpdateProcThreadAttribute(
                list_ptr,
                0,
                attribute,
                value,
                size,
                ptr::null_mut(),
                ptr::null(),
            )
        };
        bool_ok(status, "attribute_list_update")
    }
}

impl Drop for OwnedAttributeList {
    fn drop(&mut self) {
        if self.initialized {
            let list_ptr = self.as_mut_ptr();
            // SAFETY: `list_ptr` was successfully initialized by
            // `InitializeProcThreadAttributeList` and is deleted once here.
            unsafe { DeleteProcThreadAttributeList(list_ptr) };
            self.initialized = false;
        }
    }
}

/// Result of launching a sandboxed process inside an AppContainer, hidden
/// desktop, and Job Object.
pub struct SpawnedProcess {
    /// Owned process handle (assigned to the Job Object before resuming).
    pub process: OwnedHandle,
    /// OS process identifier.
    pub pid: u32,
}

/// Spawn `executable` suspended inside the given zero-capability AppContainer
/// SID, isolated hidden Win32 desktop, explicit handle allowlist, cleared
/// Unicode environment, and assign it to `job` **before** resuming its main
/// thread.
///
/// If Job Object assignment or thread resume fails, the suspended process is
/// terminated and waited on immediately before returning a typed error.
///
/// # Errors
///
/// Returns [`SandboxError::NativeSandbox`] with a static reason code on any
/// Win32 primitive failure.
pub fn spawn_in_app_container(
    executable: &Path,
    current_dir: &Path,
    desktop: &HiddenDesktop,
    profile: &AppContainerProfile,
    child_stdin: &OwnedHandle,
    child_stdout: &OwnedHandle,
    job: &JobObject,
) -> Result<SpawnedProcess> {
    child_stdin.set_inheritable(true)?;
    child_stdout.set_inheritable(true)?;

    // Zero-capability security capabilities struct: kept pinned on the heap
    // until after `CreateProcessW` returns and `attr_list` is dropped.
    let security_caps = Box::new(SECURITY_CAPABILITIES {
        AppContainerSid: profile.sid().raw(),
        Capabilities: ptr::null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    });
    let handles = Box::new([child_stdin.raw(), child_stdout.raw()]);

    let mut attr_list = OwnedAttributeList::new(2)?;
    // SAFETY: `security_caps` is heap-allocated and outlives `attr_list`
    // (reverse drop order guarantees `attr_list` drops first).
    unsafe {
        attr_list.update(
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
            (&raw const *security_caps).cast::<c_void>(),
            size_of::<SECURITY_CAPABILITIES>(),
        )?;
    }
    // SAFETY: `handles` is heap-allocated and outlives `attr_list`.
    unsafe {
        attr_list.update(
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            handles.as_ptr().cast::<c_void>(),
            size_of_val(&*handles),
        )?;
    }

    let app_wide = path_to_wide_nul(executable);
    let mut cmd_wide = quoted_command_line(executable);
    let cwd_wide = path_to_wide_nul(current_dir);
    let mut desktop_wide = to_wide_nul(desktop.name());
    // Double-NUL Unicode environment block: zero inherited environment vars.
    let empty_env: [u16; 2] = [0, 0];

    let startup_cb = u32::try_from(size_of::<STARTUPINFOEXW>())
        .map_err(|_| SandboxError::native_sandbox("process_spawn"))?;
    let startup_info = STARTUPINFOEXW {
        StartupInfo: STARTUPINFOW {
            cb: startup_cb,
            lpDesktop: desktop_wide.as_mut_ptr(),
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: child_stdin.raw(),
            hStdOutput: child_stdout.raw(),
            hStdError: ptr::null_mut(),
            ..STARTUPINFOW::default()
        },
        lpAttributeList: attr_list.as_mut_ptr(),
    };

    let mut process_info = PROCESS_INFORMATION::default();
    let creation_flags = CREATE_SUSPENDED
        | EXTENDED_STARTUPINFO_PRESENT
        | CREATE_NO_WINDOW
        | CREATE_UNICODE_ENVIRONMENT;

    // SAFETY: all wide string buffers, `empty_env`, `startup_info`,
    // `attr_list`, `security_caps`, and `handles` remain live and unmoved
    // throughout `CreateProcessW`. `bInheritHandles = 1` is strictly bounded
    // to `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (only child stdin/stdout).
    let status = unsafe {
        CreateProcessW(
            app_wide.as_ptr(),
            cmd_wide.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            creation_flags,
            empty_env.as_ptr().cast::<c_void>(),
            cwd_wide.as_ptr(),
            &raw const startup_info.StartupInfo,
            &mut process_info,
        )
    };
    bool_ok(status, "process_spawn")?;

    // SAFETY: `CreateProcessW` succeeded and returned an owned process handle.
    let process = unsafe { OwnedHandle::from_raw_handle(process_info.hProcess) };
    // SAFETY: `CreateProcessW` succeeded and returned an owned thread handle.
    let thread = unsafe { OwnedHandle::from_raw_handle(process_info.hThread) };

    if let Err(err) = job.assign(&process) {
        let _ = process.terminate_process(1);
        let _ = process.wait_ms(5_000);
        return Err(err);
    }

    if let Err(err) = thread.resume_thread() {
        let _ = process.terminate_process(1);
        let _ = process.wait_ms(5_000);
        return Err(err);
    }

    Ok(SpawnedProcess {
        process,
        pid: process_info.dwProcessId,
    })
}

/// Summary returned by [`audit_path_dacl`] for verifying protected DACLs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaclAudit {
    /// Whether the object carries an explicit DACL (`SE_DACL_PRESENT`).
    pub dacl_present: bool,
    /// Whether inheritance from parent objects is blocked (`SE_DACL_PROTECTED`).
    pub dacl_protected: bool,
    /// Number of ACEs in the DACL.
    pub ace_count: u32,
    /// Number of ACEs carrying the `INHERITED_ACE` flag (must be `0`).
    pub inherited_ace_count: u32,
    /// Canonical SDDL SIDs present in `ACCESS_ALLOWED` ACEs.
    pub trustee_sids: Vec<String>,
}

/// Query the current process token's primary user SID as an SDDL string and
/// owned byte buffer (keeping the `SID` valid while the buffer lives).
fn current_user_sid() -> Result<(Vec<u64>, PSID, String)> {
    let mut token_raw: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle that never needs
    // closing; `OpenProcessToken` opens a real token handle freed by `OwnedHandle`.
    let current_process = unsafe { GetCurrentProcess() };
    // SAFETY: `current_process` is valid and `token_raw` is a writable local.
    let status = unsafe { OpenProcessToken(current_process, TOKEN_QUERY, &mut token_raw) };
    bool_ok(status, "open_process_token")?;
    // SAFETY: `OpenProcessToken` succeeded and returned an owned token handle.
    let token = unsafe { OwnedHandle::from_raw_handle(token_raw) };

    let mut needed: u32 = 0;
    // Sizing call; expected to fail with `ERROR_INSUFFICIENT_BUFFER`.
    // SAFETY: null buffer queries the required byte size into `needed`.
    let _ = unsafe { GetTokenInformation(token.raw(), TokenUser, ptr::null_mut(), 0, &mut needed) };
    if needed == 0 || last_win32_error() != ERROR_INSUFFICIENT_BUFFER {
        return Err(SandboxError::native_sandbox("token_user_size"));
    }
    let words = usize::try_from(needed)
        .map_err(|_| SandboxError::native_sandbox("token_user_size"))?
        .div_ceil(size_of::<u64>());
    let mut buf = vec![0u64; words];
    // SAFETY: `buf` is 8-byte aligned and holds at least `needed` bytes.
    let status = unsafe {
        GetTokenInformation(
            token.raw(),
            TokenUser,
            buf.as_mut_ptr().cast::<c_void>(),
            needed,
            &mut needed,
        )
    };
    bool_ok(status, "token_user")?;
    // SAFETY: `GetTokenInformation(TokenUser)` initialized a `TOKEN_USER` at
    // the start of the 8-byte aligned buffer `buf`.
    let user_sid: PSID = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    if user_sid.is_null() {
        return Err(SandboxError::native_sandbox("token_user_sid"));
    }

    let mut string_sid: PWSTR = ptr::null_mut();
    // SAFETY: `user_sid` points inside `buf`, which stays live across the call.
    let status = unsafe { ConvertSidToStringSidW(user_sid, &mut string_sid) };
    bool_ok(status, "sid_to_string")?;
    if string_sid.is_null() {
        return Err(SandboxError::native_sandbox("sid_to_string"));
    }
    // SAFETY: `string_sid` was allocated by `ConvertSidToStringSidW`.
    let _guard = unsafe { OwnedLocalAlloc::from_raw(string_sid.cast()) };
    // SAFETY: `ConvertSidToStringSidW` produced a NUL-terminated UTF-16 string.
    let sid_str = unsafe { wide_ptr_to_string(string_sid) };
    Ok((buf, user_sid, sid_str))
}

/// Return the current process user's SID in canonical SDDL string form.
///
/// # Errors
///
/// Returns [`SandboxError::NativeSandbox`] if the process token or SID cannot
/// be queried.
pub fn current_user_sid_string() -> Result<String> {
    let (_buf, _sid, sid_str) = current_user_sid()?;
    Ok(sid_str)
}

/// Open a file or directory handle with `READ_CONTROL | WRITE_DAC` for DACL
/// inspection and updates.
fn open_for_dacl(path: &Path, write_dac: bool) -> Result<OwnedHandle> {
    let wide = path_to_wide_nul(path);
    let access = if write_dac {
        READ_CONTROL | WRITE_DAC
    } else {
        READ_CONTROL
    };
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    // SAFETY: `wide` is a valid NUL-terminated UTF-16 path; `FILE_FLAG_BACKUP_SEMANTICS`
    // permits opening directory handles. Returned handle is checked below.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            share,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(SandboxError::native_sandbox("dacl_open"));
    }
    // SAFETY: `raw` is a valid owned handle returned by `CreateFileW`.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

/// Apply an SDDL-encoded protected DACL to `path` and verify readback so only
/// `allowed_sids` hold ACEs and `SE_DACL_PROTECTED` is enforced with zero
/// inherited ACEs.
fn apply_and_verify_protected_dacl(path: &Path, sddl: &str, allowed_sids: &[PSID]) -> Result<()> {
    let sddl_wide = to_wide_nul(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `sddl_wide` is NUL-terminated UTF-16; on success `sd` is allocated
    // by the Win32 local allocator and freed via `OwnedLocalAlloc`.
    let status = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    };
    bool_ok(status, "protected_dacl_sddl")?;
    if sd.is_null() {
        return Err(SandboxError::native_sandbox("protected_dacl_sddl"));
    }
    // SAFETY: `sd` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
    let _sd_guard = unsafe { OwnedLocalAlloc::from_raw(sd) };

    let mut dacl_present: i32 = 0;
    let mut dacl_defaulted: i32 = 0;
    let mut dacl: *mut ACL = ptr::null_mut();
    // SAFETY: `sd` is a valid security descriptor owned by `_sd_guard`; the
    // returned `dacl` borrows memory inside `sd`.
    let status =
        unsafe { GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted) };
    bool_ok(status, "protected_dacl_extract")?;
    if dacl_present == 0 || dacl.is_null() {
        return Err(SandboxError::native_sandbox("protected_dacl_extract"));
    }

    let handle = open_for_dacl(path, true)?;
    // SAFETY: `handle` is valid with `WRITE_DAC`, and `dacl` borrows live
    // memory inside `_sd_guard`.
    let win32_err = unsafe {
        SetSecurityInfo(
            handle.raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null(),
        )
    };
    error_code_ok(win32_err, "protected_dacl_apply")?;

    verify_handle_protected_dacl(&handle, allowed_sids)
}

/// Read back the DACL on `handle` and verify that it is present, protected
/// (`SE_DACL_PROTECTED`), has zero inherited ACEs, and grants access only to
/// SIDs in `allowed_sids`.
fn verify_handle_protected_dacl(handle: &OwnedHandle, allowed_sids: &[PSID]) -> Result<()> {
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `handle` is valid with `READ_CONTROL`; `sd` receives a
    // local-allocator descriptor freed by `_sd_guard`.
    let win32_err = unsafe {
        GetSecurityInfo(
            handle.raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    error_code_ok(win32_err, "protected_dacl_verify")?;
    if sd.is_null() {
        return Err(SandboxError::native_sandbox("protected_dacl_verify"));
    }
    // SAFETY: `sd` was allocated by `GetSecurityInfo`.
    let _sd_guard = unsafe { OwnedLocalAlloc::from_raw(sd) };

    let mut control: u16 = 0;
    let mut revision: u32 = 0;
    // SAFETY: `sd` is a valid security descriptor owned by `_sd_guard`.
    let status = unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) };
    bool_ok(status, "protected_dacl_verify")?;
    if (control & SE_DACL_PROTECTED) == 0 || dacl.is_null() {
        return Err(SandboxError::native_sandbox("protected_dacl_unprotected"));
    }

    let mut size_info = ACL_SIZE_INFORMATION::default();
    let size_info_len = u32::try_from(size_of::<ACL_SIZE_INFORMATION>())
        .map_err(|_| SandboxError::native_sandbox("protected_dacl_verify"))?;
    // SAFETY: `dacl` points inside live `sd` and `size_info` is writable.
    let status = unsafe {
        GetAclInformation(
            dacl,
            (&raw mut size_info).cast::<c_void>(),
            size_info_len,
            AclSizeInformation,
        )
    };
    bool_ok(status, "protected_dacl_verify")?;
    if size_info.AceCount == 0 {
        return Err(SandboxError::native_sandbox("protected_dacl_empty"));
    }

    for idx in 0..size_info.AceCount {
        let mut ace_ptr: *mut c_void = ptr::null_mut();
        // SAFETY: `idx < size_info.AceCount`, so `GetAce` returns a valid ACE
        // pointer inside `dacl`.
        let status = unsafe { GetAce(dacl, idx, &mut ace_ptr) };
        bool_ok(status, "protected_dacl_verify")?;
        if ace_ptr.is_null() {
            return Err(SandboxError::native_sandbox("protected_dacl_verify"));
        }
        // SAFETY: every ACE begins with an `ACE_HEADER` initialized by Win32.
        let header = unsafe { *ace_ptr.cast::<ACE_HEADER>() };
        if (u32::from(header.AceFlags) & INHERITED_ACE) != 0 {
            return Err(SandboxError::native_sandbox("protected_dacl_inherited_ace"));
        }
        if header.AceType != ACCESS_ALLOWED_ACE_TYPE {
            return Err(SandboxError::native_sandbox(
                "protected_dacl_unexpected_ace",
            ));
        }
        // SAFETY: `header.AceType == ACCESS_ALLOWED_ACE_TYPE`, so `ace_ptr`
        // points to an `ACCESS_ALLOWED_ACE` whose `SidStart` field begins the SID.
        let ace_sid = unsafe {
            (&raw const (*ace_ptr.cast::<ACCESS_ALLOWED_ACE>()).SidStart)
                .cast_mut()
                .cast::<c_void>()
        };
        let mut matched = false;
        for &allowed in allowed_sids {
            // SAFETY: both `ace_sid` and `allowed` are valid SID pointers
            // kept live across this comparison.
            let eq = unsafe { EqualSid(ace_sid, allowed) };
            if eq != 0 {
                matched = true;
                break;
            }
        }
        if !matched {
            return Err(SandboxError::native_sandbox(
                "protected_dacl_unexpected_sid",
            ));
        }
    }
    Ok(())
}

/// Apply an owner-only protected DACL (`D:P(A;OICI;FA;;;<owner_sid>)`) to a
/// directory or file path and verify readback.
///
/// # Errors
///
/// Returns [`SandboxError::NativeSandbox`] with a static reason code if the
/// DACL cannot be built, applied, or verified.
pub fn apply_owner_only_protected_dacl(path: &Path) -> Result<()> {
    let (_owner_buf, owner_sid, owner_sid_str) = current_user_sid()?;
    let sddl = format!("D:P(A;OICI;FA;;;{owner_sid_str})");
    apply_and_verify_protected_dacl(path, &sddl, &[owner_sid])
}

/// Apply a protected DACL granting full access strictly to the host owner and
/// one session's zero-capability AppContainer SID
/// (`D:P(A;OICI;FA;;;<owner_sid>)(A;OICI;FA;;;<appcontainer_sid>)`), then
/// verify readback (zero inherited ACEs, zero ambient principals).
///
/// # Errors
///
/// Returns [`SandboxError::NativeSandbox`] with a static reason code if the
/// DACL cannot be built, applied, or verified.
pub fn apply_session_scratch_dacl(path: &Path, profile: &AppContainerProfile) -> Result<()> {
    let (_owner_buf, owner_sid, owner_sid_str) = current_user_sid()?;
    let ac_sid_str = profile.sid().to_sddl_string()?;
    let sddl = format!("D:P(A;OICI;FA;;;{owner_sid_str})(A;OICI;FA;;;{ac_sid_str})");
    apply_and_verify_protected_dacl(path, &sddl, &[owner_sid, profile.sid().raw()])
}

/// Inspect the DACL on `path` for auditing and tests.
///
/// # Errors
///
/// Returns [`SandboxError::NativeSandbox`] if the security descriptor cannot
/// be read or parsed.
pub fn audit_path_dacl(path: &Path) -> Result<DaclAudit> {
    let handle = open_for_dacl(path, false)?;
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `handle` is valid with `READ_CONTROL`; `sd` is freed by `_sd_guard`.
    let win32_err = unsafe {
        GetSecurityInfo(
            handle.raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    error_code_ok(win32_err, "protected_dacl_verify")?;
    if sd.is_null() {
        return Err(SandboxError::native_sandbox("protected_dacl_verify"));
    }
    // SAFETY: `sd` was allocated by `GetSecurityInfo`.
    let _sd_guard = unsafe { OwnedLocalAlloc::from_raw(sd) };

    let mut control: u16 = 0;
    let mut revision: u32 = 0;
    // SAFETY: `sd` is valid and owned by `_sd_guard`.
    let status = unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) };
    bool_ok(status, "protected_dacl_verify")?;
    let dacl_protected = (control & SE_DACL_PROTECTED) != 0;
    let dacl_present = !dacl.is_null();
    let mut inherited_ace_count = 0u32;
    let mut ace_count = 0u32;
    let mut trustee_sids = Vec::new();

    if dacl_present {
        let mut size_info = ACL_SIZE_INFORMATION::default();
        let size_info_len = u32::try_from(size_of::<ACL_SIZE_INFORMATION>())
            .map_err(|_| SandboxError::native_sandbox("protected_dacl_verify"))?;
        // SAFETY: `dacl` points inside live `sd`.
        let status = unsafe {
            GetAclInformation(
                dacl,
                (&raw mut size_info).cast::<c_void>(),
                size_info_len,
                AclSizeInformation,
            )
        };
        bool_ok(status, "protected_dacl_verify")?;
        ace_count = size_info.AceCount;
        for idx in 0..ace_count {
            let mut ace_ptr: *mut c_void = ptr::null_mut();
            // SAFETY: `idx < ace_count`.
            let status = unsafe { GetAce(dacl, idx, &mut ace_ptr) };
            bool_ok(status, "protected_dacl_verify")?;
            if ace_ptr.is_null() {
                return Err(SandboxError::native_sandbox("protected_dacl_verify"));
            }
            // SAFETY: every ACE begins with `ACE_HEADER`.
            let header = unsafe { *ace_ptr.cast::<ACE_HEADER>() };
            if (u32::from(header.AceFlags) & INHERITED_ACE) != 0 {
                inherited_ace_count += 1;
            }
            if header.AceType == ACCESS_ALLOWED_ACE_TYPE {
                // SAFETY: `header.AceType == ACCESS_ALLOWED_ACE_TYPE`.
                let ace_sid = unsafe {
                    (&raw const (*ace_ptr.cast::<ACCESS_ALLOWED_ACE>()).SidStart)
                        .cast_mut()
                        .cast::<c_void>()
                };
                let mut string_sid: PWSTR = ptr::null_mut();
                // SAFETY: `ace_sid` points inside live `dacl`/`sd`.
                let status = unsafe { ConvertSidToStringSidW(ace_sid, &mut string_sid) };
                bool_ok(status, "sid_to_string")?;
                if !string_sid.is_null() {
                    // SAFETY: allocated by `ConvertSidToStringSidW`.
                    let _sid_guard = unsafe { OwnedLocalAlloc::from_raw(string_sid.cast()) };
                    // SAFETY: NUL-terminated UTF-16 string from `ConvertSidToStringSidW`.
                    trustee_sids.push(unsafe { wide_ptr_to_string(string_sid) });
                }
            }
        }
    }

    Ok(DaclAudit {
        dacl_present,
        dacl_protected,
        ace_count,
        inherited_ace_count,
        trustee_sids,
    })
}
