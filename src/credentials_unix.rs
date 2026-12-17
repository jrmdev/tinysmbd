use super::{
    BTreeMap, Context, Path, PathBuf, Result, Zeroizing, ensure, prompt_password, valid_name,
    valid_password,
};
use rustix::fs::{Dir, Mode, OFlags, openat};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
};
type Accounts = BTreeMap<String, Zeroizing<String>>;

fn default_credentials() -> Result<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".config")))
        .context("set HOME, XDG_CONFIG_HOME, or --credentials")?;
    Ok(base.join("tinysmbd"))
}

// Open the account directory without following its final symlink.
fn open_store(p: &Path, create: bool) -> Result<File> {
    if create && !p.exists() {
        use std::os::unix::fs::DirBuilderExt;
        let parent = p
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        fs::DirBuilder::new().mode(0o700).create(p)?;
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(p)
        .with_context(|| format!("open credential directory {}", p.display()))?;
    let m = f.metadata()?;
    ensure!(
        m.uid() == euid() && m.mode() & 0o077 == 0,
        "credential directory must be owned by the service user and private (0700)"
    );
    Ok(f)
}

pub fn euid() -> u32 {
    // geteuid has no pointer arguments or other caller preconditions.
    unsafe { libc::geteuid() }
}

pub fn add_user(dir: Option<PathBuf>, name: &str) -> Result<()> {
    let dir = match dir {
        Some(p) => p,
        None => default_credentials()?,
    };
    let name = name.to_ascii_lowercase();
    let password = prompt_password(&name)?;
    let store = open_store(&dir, true)?;
    let mut file: File = openat(
        &store,
        name.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW,
        Mode::RUSR | Mode::WUSR,
    )
    .context("create account (must not already exist)")?
    .into();
    file.write_all(password.as_bytes())?;
    file.sync_all()?;
    println!("Created SMB account {name}");
    Ok(())
}

fn store_path(store: &File) -> Result<PathBuf> {
    use std::os::fd::AsRawFd;
    #[cfg(target_os = "linux")]
    return Ok(PathBuf::from(format!("/proc/self/fd/{}", store.as_raw_fd())).canonicalize()?);
    #[cfg(target_os = "macos")]
    {
        use std::{ffi::CStr, os::unix::ffi::OsStrExt};
        let mut buf = [0 as libc::c_char; libc::PATH_MAX as usize];
        // The fd is live and F_GETPATH writes at most PATH_MAX bytes.
        if unsafe { libc::fcntl(store.as_raw_fd(), libc::F_GETPATH, buf.as_mut_ptr()) } == -1 {
            return Err(std::io::Error::last_os_error().into());
        }
        let bytes = unsafe { CStr::from_ptr(buf.as_ptr()) }.to_bytes();
        Ok(PathBuf::from(std::ffi::OsStr::from_bytes(bytes)).canonicalize()?)
    }
}

fn accounts(store: &File) -> Result<Accounts> {
    let mut users = BTreeMap::new();
    for entry in Dir::read_from(store)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .to_str()
            .context("invalid account filename")?;
        if name == "." || name == ".." {
            continue;
        }
        ensure!(
            valid_name(name) && name == name.to_ascii_lowercase() && name != "guest",
            "invalid account filename"
        );
        let f: File = openat(
            store,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )?
        .into();
        let m = f.metadata()?;
        ensure!(
            m.is_file() && m.uid() == euid() && m.nlink() == 1 && m.mode() & 0o077 == 0,
            "account {name} must be a private regular file owned by the service user"
        );
        let mut secret = Zeroizing::new(String::new());
        f.take(257).read_to_string(&mut secret)?;
        ensure!(
            valid_password(&secret),
            "invalid password length for account {name}"
        );
        users.insert(name.to_owned(), secret);
    }
    ensure!(
        !users.is_empty(),
        "auth enabled but no accounts exist; use add-user"
    );
    Ok(users)
}

pub fn load(dir: Option<PathBuf>, auth: bool) -> Result<(Option<PathBuf>, Accounts)> {
    let dir = match dir {
        Some(p) => p,
        None => default_credentials()?,
    };
    if !auth && !dir.exists() {
        return Ok((None, BTreeMap::new()));
    }
    let store = open_store(&dir, false)?;
    let root = store_path(&store)?;
    let users = if auth {
        accounts(&store)?
    } else {
        BTreeMap::new()
    };
    Ok((Some(root), users))
}

pub fn paths_overlap(a: &Path, b: &Path) -> Result<bool> {
    // Compare filesystem identities so case aliases on macOS do not bypass this check.
    fn identity(path: &Path) -> Result<(u64, u64)> {
        let m = fs::metadata(path)?;
        Ok((m.dev(), m.ino()))
    }
    for (parent, child) in [(a, b), (b, a)] {
        let id = identity(parent)?;
        for path in child.ancestors() {
            if identity(path)? == id {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
