use std::ffi::{OsString, c_void};
use std::fs::{self, File};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::Path;
use std::process::{Child, Command};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER, GENERIC_READ, GENERIC_WRITE, GetLastError,
    INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    SE_FILE_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation,
    PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_ALWAYS, OPEN_EXISTING, WRITE_DAC,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

fn user_sid() -> io::Result<OsString> {
    let mut token = null_mut();
    // The handles returned by OpenProcessToken are owned by the caller.
    check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut size = 0;
    unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &mut size) };
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
        return Err(err);
    }
    // Allocate pointer-aligned storage for TOKEN_USER and its trailing SID.
    let mut storage = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
    check(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            storage.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    })?;
    let user = unsafe { &*storage.as_ptr().cast::<TOKEN_USER>() };
    let mut sid = null_mut();
    check(unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid) })?;
    let _allocation = LocalAllocation(sid.cast());
    // ConvertSidToStringSidW returns a NUL-terminated UTF-16 string.
    let len = (0..).find(|&i| unsafe { *sid.add(i) == 0 }).unwrap();
    Ok(OsString::from_wide(unsafe {
        std::slice::from_raw_parts(sid, len)
    }))
}

fn private_descriptor(directory: bool) -> io::Result<LocalAllocation> {
    let sid = user_sid()?;
    let flags = if directory { "OICI" } else { "" };
    let sddl: Vec<_> = format!(
        "D:P(A;{flags};FA;;;SY)(A;{flags};FA;;;{})",
        sid.to_string_lossy()
    )
    .encode_utf16()
    .chain([0])
    .collect();
    let mut descriptor = null_mut();
    check(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    })?;
    Ok(LocalAllocation(descriptor))
}

fn attributes(descriptor: &LocalAllocation) -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    }
}

fn wide_path(path: &Path) -> io::Result<Vec<u16>> {
    let path = std::path::absolute(path)?;
    let wide: Vec<_> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"));
    }
    Ok(wide.into_iter().chain([0]).collect())
}

/// Новый каталог только для владельца; занятое имя — ошибка.
pub fn new_private_dir(path: &Path) -> io::Result<()> {
    let descriptor = private_descriptor(true)?;
    check(unsafe { CreateDirectoryW(wide_path(path)?.as_ptr(), &attributes(&descriptor)) })
}

pub fn private_dir(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let descriptor = private_descriptor(true)?;
    let wide = wide_path(path)?;
    let created = unsafe { CreateDirectoryW(wide.as_ptr(), &attributes(&descriptor)) };
    if created == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
            return Err(err);
        }
    }
    // Открываем каталог через reparse point и проверяем, что это настоящий
    // каталог, а не подсунутая ссылка/точка монтирования. Права владельца
    // применяем и к уже существующему каталогу.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | WRITE_DAC,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    let last_error = unsafe { GetLastError() };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::from_raw_os_error(last_error as i32));
    }
    let directory = unsafe { File::from_raw_handle(handle) };
    let metadata = directory.metadata()?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a real directory",
        ));
    }
    apply_private_dacl(directory.as_raw_handle(), &descriptor)
}

pub enum PrivateFile {
    New,
    Existing,
    Replace,
}

pub fn private_file(path: &Path, mode: PrivateFile) -> io::Result<File> {
    let descriptor = private_descriptor(false)?;
    let name = wide_path(path)?;
    let disposition = match mode {
        PrivateFile::New => CREATE_NEW,
        PrivateFile::Existing => OPEN_EXISTING,
        PrivateFile::Replace => OPEN_ALWAYS,
    };
    let access = GENERIC_READ
        | WRITE_DAC
        | if matches!(mode, PrivateFile::Existing) {
            0
        } else {
            GENERIC_WRITE
        };
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            access,
            0,
            &attributes(&descriptor),
            disposition,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    let last_error = unsafe { GetLastError() };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::from_raw_os_error(last_error as i32));
    }
    // CreateFileW returned a valid owned handle. Keep it open while applying the ACL.
    let file = unsafe { File::from_raw_handle(handle) };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular file",
        ));
    }
    if matches!(mode, PrivateFile::Existing) || last_error == ERROR_ALREADY_EXISTS {
        apply_private_dacl(file.as_raw_handle(), &descriptor)?;
    }
    if matches!(mode, PrivateFile::Replace) {
        file.set_len(0)?;
    }
    Ok(file)
}

fn apply_private_dacl(handle: RawHandle, descriptor: &LocalAllocation) -> io::Result<()> {
    let mut acl = null_mut();
    let mut present = 0;
    let mut defaulted = 0;
    check(unsafe {
        GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut acl, &mut defaulted)
    })?;
    if present == 0 || acl.is_null() {
        return Err(io::Error::other("private security descriptor has no DACL"));
    }
    let result = unsafe {
        SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            acl,
            null(),
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    Ok(())
}

pub fn sparse(file: &File) -> io::Result<()> {
    let mut returned = 0;
    check(unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_SPARSE,
            null(),
            0,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
        )
    })
}

pub struct Job(OwnedHandle);

impl Job {
    pub fn new() -> io::Result<Self> {
        let handle = unsafe { CreateJobObjectW(null(), null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        check(unsafe {
            SetInformationJobObject(
                handle.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&limits).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        })?;
        Ok(Self(handle))
    }

    pub fn spawn(&self, command: &mut Command) -> io::Result<Child> {
        let mut child = command.spawn()?;
        if let Err(err) = check(unsafe {
            AssignProcessToJobObject(self.0.as_raw_handle(), child.as_raw_handle())
        }) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other(format!("assign process to job: {err}")));
        }
        Ok(child)
    }
}

/// Терминал для `wsos top`.
pub mod terminal {
    use std::mem::zeroed;
    use windows_sys::Win32::System::Console::{
        CONSOLE_SCREEN_BUFFER_INFO, ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode,
        GetConsoleScreenBufferInfo, GetStdHandle, STD_OUTPUT_HANDLE, SetConsoleMode,
    };

    /// Включает знаки управления; `false` — консоль их не понимает.
    pub fn prepare() -> bool {
        let mut mode = 0;
        // SAFETY: дескриптор вывода этого процесса; `mode` жива на время вызова.
        unsafe {
            let out = GetStdHandle(STD_OUTPUT_HANDLE);
            GetConsoleMode(out, &mut mode) != 0
                && SetConsoleMode(out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
        }
    }

    /// Столбцов и строк видимого окна.
    pub fn size() -> Option<(usize, usize)> {
        // SAFETY: структура из чисел, нули для неё верны; вызов её заполняет.
        let info = unsafe {
            let mut info: CONSOLE_SCREEN_BUFFER_INFO = zeroed();
            if GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &mut info) == 0 {
                return None;
            }
            info
        };
        let w = info.srWindow;
        let side = |from: i16, to: i16| usize::try_from(i32::from(to) - i32::from(from) + 1).ok();
        Some((side(w.Left, w.Right)?, side(w.Top, w.Bottom)?))
    }
}
