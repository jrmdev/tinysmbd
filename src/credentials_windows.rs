use super::{
    BTreeMap, Context, PathBuf, Result, Zeroizing, ensure, prompt_password, valid_name,
    valid_password,
};
use std::{ffi::c_void, io, ptr, slice};
use windows_sys::Win32::Security::Credentials::{
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredEnumerateW, CredFree,
    CredReadW, CredWriteW,
};

const PREFIX: &str = "TinySMBd/";
const ERROR_NOT_FOUND: i32 = 1168;
type Accounts = BTreeMap<String, Zeroizing<String>>;

struct CredBuffer(*const c_void);
impl Drop for CredBuffer {
    fn drop(&mut self) {
        // The pointer comes from CredReadW or CredEnumerateW.
        unsafe { CredFree(self.0) };
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn check_config(dir: Option<PathBuf>) -> Result<()> {
    ensure!(
        dir.is_none(),
        "Windows uses the current user's Credential Manager; omit --credentials and the credentials config field"
    );
    Ok(())
}

pub fn add_user(dir: Option<PathBuf>, name: &str) -> Result<()> {
    check_config(dir)?;
    let name = name.to_ascii_lowercase();
    ensure!(
        valid_name(&name) && name != "guest",
        "invalid or reserved username"
    );
    let mut target = wide(&format!("{PREFIX}{name}"));
    let mut existing = ptr::null_mut();
    // Windows owns the returned allocation on success.
    if unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut existing) } != 0 {
        let _existing = CredBuffer(existing.cast());
        anyhow::bail!("account already exists");
    }
    let error = io::Error::last_os_error();
    ensure!(
        error.raw_os_error() == Some(ERROR_NOT_FOUND),
        "read Credential Manager: {error}"
    );
    let password = prompt_password(&name)?;
    let mut bytes = Zeroizing::new(password.as_bytes().to_vec());
    let mut user = wide(&name);
    let credential = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: target.as_mut_ptr(),
        CredentialBlobSize: bytes.len() as u32,
        CredentialBlob: bytes.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        UserName: user.as_mut_ptr(),
        ..Default::default()
    };
    // The backing buffers remain live until the synchronous call returns.
    if unsafe { CredWriteW(&credential, 0) } == 0 {
        return Err(io::Error::last_os_error()).context("write Credential Manager");
    }
    println!("Created SMB account {name}");
    Ok(())
}

pub fn load(dir: Option<PathBuf>, auth: bool) -> Result<(Option<PathBuf>, Accounts)> {
    check_config(dir)?;
    let mut users = BTreeMap::new();
    if !auth {
        return Ok((None, users));
    }
    let filter = wide(&format!("{PREFIX}*"));
    let mut count = 0;
    let mut entries = ptr::null_mut();
    if unsafe { CredEnumerateW(filter.as_ptr(), 0, &mut count, &mut entries) } == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_NOT_FOUND) {
            anyhow::bail!("auth enabled but no accounts exist; use add-user");
        }
        return Err(error).context("enumerate Credential Manager");
    }
    let _allocation = CredBuffer(entries.cast());
    ensure!(
        !entries.is_null() && count > 0,
        "auth enabled but no accounts exist; use add-user"
    );
    // The API returns an array of count pointers and each credential owns its blob.
    for &entry in unsafe { slice::from_raw_parts(entries, count as usize) } {
        ensure!(!entry.is_null(), "invalid Credential Manager entry");
        let c = unsafe { &*entry };
        if c.Type != CRED_TYPE_GENERIC {
            continue;
        }
        let mut name = None;
        if !c.TargetName.is_null() {
            // The API returns a NUL-terminated UTF-16 target name.
            let len = (0..=PREFIX.len() + 64).find(|&i| unsafe { *c.TargetName.add(i) == 0 });
            if let Some(len) = len {
                let target =
                    String::from_utf16(unsafe { slice::from_raw_parts(c.TargetName, len) })?;
                name = target.strip_prefix(PREFIX).map(str::to_owned);
            }
        }
        let Some(name) = name else { continue };
        ensure!(
            valid_name(&name) && name == name.to_ascii_lowercase() && name != "guest",
            "invalid TinySMBd credential name"
        );
        ensure!(
            !c.CredentialBlob.is_null() && (1..=256).contains(&c.CredentialBlobSize),
            "invalid TinySMBd credential length"
        );
        let bytes =
            unsafe { slice::from_raw_parts(c.CredentialBlob, c.CredentialBlobSize as usize) };
        let secret = Zeroizing::new(std::str::from_utf8(bytes)?.to_owned());
        ensure!(valid_password(&secret), "invalid TinySMBd credential");
        users.insert(name, secret);
    }
    ensure!(
        !users.is_empty(),
        "auth enabled but no accounts exist; use add-user"
    );
    Ok((None, users))
}
