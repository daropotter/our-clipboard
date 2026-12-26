//! The Windows form of "owner-only".
//!
//! Created objects name the current user as owner and carry a protected DACL
//! (nothing is inherited from above) with one entry: full access for that user.
//! SYSTEM and Administrators get no entry. The system does not need one for a
//! user's process to use its own files, and members of Administrators can reach
//! any file anyway through privileges, as root can on Unix.
//!
//! Checks read the descriptor from an open handle. Reparse points are opened
//! themselves, never followed, and refused.
use super::acl::{Access, Entry, Principal};
use std::{
    ffi::{OsString, c_void},
    fs::{File, OpenOptions},
    io,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Component, Path, PathBuf, Prefix},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree},
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
        },
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetSecurityDescriptorControl,
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, GetTokenInformation, IsWellKnownSid,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PSID, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
        WinBuiltinAdministratorsSid, WinLocalSystemSid,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_CREATION_DISPOSITION, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK,
        GetFileInformationByHandle, GetFileType, OPEN_ALWAYS, READ_CONTROL,
    },
    System::{
        SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE},
        Threading::{
            GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
};

/// Memory that the system allocated for us and `LocalFree` releases.
struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: the pointer is null or came from a function documented to
        // allocate with LocalAlloc, and is owned by this value alone.
        unsafe { LocalFree(self.0) };
    }
}

/// The SID of the user of this process.
struct User {
    /// A `TOKEN_USER` followed by the SID it points to; `u64` for alignment.
    buffer: Vec<u64>,
}
impl User {
    fn current() -> io::Result<Self> {
        let mut token = null_mut();
        // SAFETY: the pseudo handle of this process is always valid and `token`
        // is a writable handle slot.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the call succeeded, so this is a new handle that we own.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let mut buffer = vec![0u64; 64];
        let mut length = 0;
        // SAFETY: the buffer is writable for the stated number of bytes, which
        // exceeds the largest TOKEN_USER with its SID.
        if unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                buffer.as_mut_ptr().cast(),
                (buffer.len() * 8) as u32,
                &mut length,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { buffer })
    }
    /// Valid while `self` lives.
    fn sid(&self) -> PSID {
        // SAFETY: GetTokenInformation filled the aligned buffer with a
        // TOKEN_USER; moving the Vec does not move its heap contents.
        unsafe { (*self.buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }
    fn sid_string(&self) -> io::Result<String> {
        let mut text = null_mut();
        // SAFETY: the SID is valid and `text` is a writable pointer slot.
        if unsafe { ConvertSidToStringSidW(self.sid(), &mut text) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _free = Local(text.cast());
        // SAFETY: on success `text` is a NUL-terminated UTF-16 string.
        let units = unsafe {
            let length = (0..).take_while(|&i| *text.add(i) != 0).count();
            std::slice::from_raw_parts(text, length)
        };
        String::from_utf16(units).map_err(|_| io::Error::other("invalid SID"))
    }
}

/// Run `call` with attributes which name the current user as owner and carry a
/// protected DACL with one entry: full access for that user.
pub(super) fn with_owner_only_security<T>(
    directory: bool,
    call: impl FnOnce(&SECURITY_ATTRIBUTES) -> io::Result<T>,
) -> io::Result<T> {
    let descriptor = Descriptor::owner_only(directory)?;
    let attributes = descriptor.attributes();
    call(&attributes)
}

/// Whether the process of `pid` runs as the same user as this process, from its token.
pub(super) fn process_belongs_to_current_user(pid: u32) -> io::Result<bool> {
    if pid == 0 {
        return Ok(false);
    }
    // SAFETY: the call takes plain scalar arguments and returns a handle or null.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so this is a new handle that we own.
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    let mut token = null_mut();
    // SAFETY: the process handle is open and `token` is a writable handle slot.
    if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so this is a new handle that we own.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let user = User::current()?;
    let mut buffer = vec![0u64; 64];
    let mut length = 0;
    // SAFETY: the buffer is writable for the stated number of bytes, which
    // exceeds the largest TOKEN_USER with its SID.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            (buffer.len() * 8) as u32,
            &mut length,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: GetTokenInformation filled the aligned buffer with a TOKEN_USER;
    // moving the Vec does not move its heap contents.
    let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    // SAFETY: both SIDs are valid while their owners live.
    Ok(unsafe { EqualSid(user.sid(), sid) } != 0)
}

/// A security descriptor built from SDDL text.
struct Descriptor(Local);
impl Descriptor {
    fn parse(sddl: &str) -> io::Result<Self> {
        let text: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let mut descriptor = null_mut();
        // SAFETY: `text` is NUL-terminated and `descriptor` is a writable slot.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(Local(descriptor)))
    }
    /// The descriptor of everything this module creates.
    fn owner_only(directory: bool) -> io::Result<Self> {
        let sid = User::current()?.sid_string()?;
        // A directory's entry is inherited by what is created inside it, so that
        // files made by a library (SQLite journals) start with the same access.
        let inherit = if directory { "OICI" } else { "" };
        Self::parse(&format!("O:{sid}D:P(A;{inherit};FA;;;{sid})"))
    }
    /// Valid while `self` lives.
    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0.0,
            bInheritHandle: 0,
        }
    }
    fn set_on(&self, path: &Path) -> io::Result<()> {
        let path = wide(path)?;
        let (mut owner, mut dacl) = (null_mut(), null_mut());
        let (mut defaulted, mut present) = (0, 0);
        // SAFETY: the descriptor is valid and every output is a writable slot;
        // the returned pointers point into the descriptor, which outlives them.
        if unsafe { GetSecurityDescriptorOwner(self.0.0, &mut owner, &mut defaulted) } == 0
            || unsafe {
                GetSecurityDescriptorDacl(self.0.0, &mut present, &mut dacl, &mut defaulted)
            } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if present == 0 || dacl.is_null() {
            return Err(refused());
        }
        // SAFETY: the path is NUL-terminated, and owner and DACL are valid for
        // the duration of the call.
        let status = unsafe {
            SetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                owner,
                null_mut(),
                dacl,
                null(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(())
    }
}

fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "not owner-only")
}

/// NUL-terminated, and in verbatim form so that long paths work as they do in the
/// standard library.
fn wide(path: &Path) -> io::Result<Vec<u16>> {
    let absolute = std::path::absolute(path)?;
    let verbatim = match absolute.components().next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(_) => {
                let mut text = OsString::from(r"\\?\");
                text.push(&absolute);
                PathBuf::from(text)
            }
            Prefix::UNC(..) => {
                let units: Vec<u16> = absolute.as_os_str().encode_wide().skip(2).collect();
                let mut text = OsString::from(r"\\?\UNC\");
                text.push(OsString::from_wide(&units));
                PathBuf::from(text)
            }
            _ => absolute,
        },
        _ => absolute,
    };
    let mut units: Vec<u16> = verbatim.as_os_str().encode_wide().collect();
    if units.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    units.push(0);
    Ok(units)
}

fn create(path: &Path, access: u32, disposition: FILE_CREATION_DISPOSITION) -> io::Result<File> {
    let descriptor = Descriptor::owner_only(false)?;
    let attributes = descriptor.attributes();
    let path = wide(path)?;
    // SAFETY: the path is NUL-terminated and the attributes and the descriptor
    // they name live across the call. An existing file keeps its own descriptor.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &attributes,
            disposition,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new valid handle that nothing else owns.
    Ok(unsafe { File::from_raw_handle(handle) })
}

pub(super) fn create_new(path: &Path) -> io::Result<File> {
    create(path, GENERIC_READ | GENERIC_WRITE, CREATE_NEW)
}

pub(super) fn open_lock(path: &Path, create_missing: bool) -> io::Result<File> {
    let file = if create_missing {
        create(path, GENERIC_READ | GENERIC_WRITE, OPEN_ALWAYS)?
    } else {
        OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?
    };
    verify(&file, false, false)?;
    Ok(file)
}

pub(super) fn open(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    verify(&file, false, false)?;
    Ok(file)
}

pub(super) fn create_directory(path: &Path) -> io::Result<()> {
    let descriptor = Descriptor::owner_only(true)?;
    let attributes = descriptor.attributes();
    let path = wide(path)?;
    // SAFETY: the path is NUL-terminated and the attributes and the descriptor
    // they name live across the call.
    if unsafe { CreateDirectoryW(path.as_ptr(), &attributes) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn restrict(path: &Path) -> io::Result<()> {
    Descriptor::owner_only(path.metadata()?.is_dir())?.set_on(path)
}

/// A handle that can read the descriptor and attributes of a file or directory.
fn inspect(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

pub(super) fn check(path: &Path, directory: bool) -> io::Result<()> {
    verify(&inspect(path)?, directory, false)
}

pub(super) fn check_sidecar(path: &Path) -> io::Result<()> {
    verify(&inspect(path)?, false, true)
}

fn verify(file: &File, directory: bool, sidecar: bool) -> io::Result<()> {
    if !access(file, directory)?.is_owner_only(sidecar) {
        return Err(refused());
    }
    Ok(())
}

/// Open a token file which the user wrote. What is checked is the returned handle,
/// so another file cannot take its place before it is read.
pub(super) fn open_token(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    // Not a console, a pipe or another device, which also have names.
    // SAFETY: the handle is open.
    if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK
        || !access(&file, false)?.keeps_token_private()
    {
        return Err(refused());
    }
    Ok(file)
}

/// The owner and the access list of the open object. Fails unless it is of the
/// expected type and is not a reparse point.
fn access(file: &File, directory: bool) -> io::Result<Access> {
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open and `information` is writable.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
    {
        return Err(refused());
    }
    let user = User::current()?;
    let mut owner: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: the handle has READ_CONTROL and every output is a writable slot.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    // `owner` and `dacl` point into the descriptor, freed when this is dropped.
    let _free = Local(descriptor);
    if owner.is_null() {
        return Err(refused());
    }
    let (mut control, mut revision) = (0, 0);
    // SAFETY: the descriptor is valid and both outputs are writable.
    if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Access {
        // SAFETY: the owner SID is valid while the descriptor lives.
        owner: unsafe { principal(owner, &user) },
        protected: control & SE_DACL_PROTECTED != 0,
        entries: if dacl.is_null() {
            None
        } else {
            // SAFETY: `dacl` is a valid ACL while the descriptor lives.
            Some(unsafe { entries(dacl, &user) }?)
        },
    })
}

/// # Safety
/// `sid` must point to a valid SID.
unsafe fn principal(sid: PSID, user: &User) -> Principal {
    // SAFETY: both SIDs are valid, the first by the caller's promise.
    let is = |known| unsafe { IsWellKnownSid(sid, known) } != 0;
    // SAFETY: as above.
    if unsafe { EqualSid(sid, user.sid()) } != 0 {
        Principal::User
    } else if is(WinLocalSystemSid) {
        Principal::System
    } else if is(WinBuiltinAdministratorsSid) {
        Principal::Administrators
    } else {
        Principal::Other
    }
}

/// # Safety
/// `dacl` must point to a valid ACL.
unsafe fn entries(dacl: *const ACL, user: &User) -> io::Result<Vec<Entry>> {
    // SAFETY: valid by the caller's promise.
    let count = unsafe { (*dacl).AceCount };
    (0..u32::from(count))
        .map(|index| {
            let mut ace = null_mut();
            // SAFETY: the index is below the ACL's own count.
            if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: every ACE begins with a header.
            let kind = u32::from(unsafe { (*ace.cast::<ACE_HEADER>()).AceType });
            Ok(match kind {
                ACCESS_DENIED_ACE_TYPE => Entry::Deny,
                // SAFETY: an ACE of this type is an ACCESS_ALLOWED_ACE whose SID
                // starts at `SidStart`.
                ACCESS_ALLOWED_ACE_TYPE => Entry::Allow(unsafe {
                    let sid = &raw mut (*ace.cast::<ACCESS_ALLOWED_ACE>()).SidStart;
                    principal(sid.cast(), user)
                }),
                _ => Entry::Unknown,
            })
        })
        .collect()
}

#[cfg(test)]
pub(super) use test_support::{set_null_dacl, set_sddl};
#[cfg(test)]
mod test_support {
    use super::*;
    /// Apply a descriptor to build the cases that must be refused. `{user}` is
    /// replaced by the current user's SID.
    pub(in super::super) fn set_sddl(path: &Path, sddl: &str) -> io::Result<()> {
        let sid = User::current()?.sid_string()?;
        Descriptor::parse(&sddl.replace("{user}", &sid))?.set_on(path)
    }
    /// Everything for everyone.
    pub(in super::super) fn set_null_dacl(path: &Path) -> io::Result<()> {
        let path = wide(path)?;
        // SAFETY: the path is NUL-terminated and a null DACL is a valid argument.
        let status = unsafe {
            SetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null(),
                null(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(())
    }
}
