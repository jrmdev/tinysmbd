use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use serde::Deserialize;
use smb_server::{Access, LocalFsBackend, Share, SmbServer};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[cfg(unix)]
#[path = "credentials_unix.rs"]
mod credentials;
#[cfg(windows)]
#[path = "credentials_windows.rs"]
mod credentials;

#[derive(Parser)]
#[command(
    version,
    about = "Small, native Rust SMB file server",
    after_help = "Create an SMB user: tinysmbd add-user myuser\n\
                  You'll be prompted twice for the password. Enable authentication with\n\
                  --auth or auth = true in your config. For a systemd installation, run\n\
                  add-user as the service user with the same --config or --credentials."
)]
struct Cli {
    #[arg(short, long)]
    config: Option<PathBuf>,
    #[arg(long)]
    listen: Option<SocketAddr>,
    /// Export a directory as NAME=/absolute/path. Repeat for more shares.
    #[arg(long)]
    share: Vec<String>,
    /// Require a configured username and SMB signing.
    #[arg(long)]
    auth: bool,
    /// Explicitly allow unsigned guest access beyond localhost.
    #[arg(long)]
    allow_remote_guest: bool,
    /// Unix only: account directory used for add-user and auth mode.
    #[arg(long)]
    credentials: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Create a local SMB account; reads the password from the terminal.
    AddUser { username: String },
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: Option<SocketAddr>,
    auth: Option<bool>,
    allow_remote_guest: Option<bool>,
    credentials: Option<PathBuf>,
    #[serde(default)]
    shares: BTreeMap<String, PathBuf>,
}

fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        && !(name == "." || name == "..")
}

fn checked_share(name: &str, path: &Path) -> Result<PathBuf> {
    ensure!(
        valid_name(name) && !name.eq_ignore_ascii_case("IPC"),
        "invalid or reserved share name: {name}"
    );
    ensure!(path.is_absolute(), "share {name} must use an absolute path");
    let p = path
        .canonicalize()
        .with_context(|| format!("open share root {name}"))?;
    ensure!(
        p.is_dir() && p.parent().is_some(),
        "share {name} must be a directory other than a filesystem root"
    );
    Ok(p)
}

fn valid_password(password: &str) -> bool {
    !password.is_empty() && password.len() <= 256
}

fn prompt_password(name: &str) -> Result<Zeroizing<String>> {
    ensure!(
        valid_name(name) && !name.eq_ignore_ascii_case("guest"),
        "invalid or reserved username"
    );
    let password = Zeroizing::new(rpassword::prompt_password("Password: ")?);
    let again = Zeroizing::new(rpassword::prompt_password("Confirm password: ")?);
    ensure!(
        password.as_str() == again.as_str(),
        "passwords do not match"
    );
    ensure!(
        valid_password(&password),
        "password must not be empty or exceed 256 bytes"
    );
    Ok(password)
}

async fn termination_signal() {
    #[cfg(unix)]
    {
        if let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            term.recv().await;
            return;
        }
    }
    std::future::pending::<()>().await;
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    #[cfg(unix)]
    ensure!(
        credentials::euid() != 0,
        "run as an unprivileged user; try port 4445, or use systemd on Linux for port 445"
    );
    let mut conf: Config = match &cli.config {
        Some(p) => toml::from_str(&fs::read_to_string(p).context("read configuration")?)
            .context("parse configuration")?,
        None => Config::default(),
    };
    let cred = cli.credentials.or(conf.credentials.take());
    if let Some(Command::AddUser { username }) = cli.command {
        return credentials::add_user(cred, &username);
    }
    let listen = cli
        .listen
        .or(conf.listen)
        .unwrap_or("127.0.0.1:445".parse()?);
    let auth = cli.auth || conf.auth.unwrap_or(false);
    ensure!(
        auth || listen.ip().is_loopback()
            || cli.allow_remote_guest
            || conf.allow_remote_guest.unwrap_or(false),
        "guest SMB outside localhost requires --allow-remote-guest"
    );
    for spec in cli.share {
        let Some((name, root)) = spec.split_once('=') else {
            bail!("--share expects NAME=/absolute/path");
        };
        conf.shares.insert(name.to_owned(), PathBuf::from(root));
    }
    ensure!(!conf.shares.is_empty(), "provide at least one share");
    let mut seen = HashSet::new();
    let (_store_root, users) = credentials::load(cred, auth)?;
    let mut builder = SmbServer::builder()
        .listen(listen)
        .require_signing(auth)
        .max_connections(64);
    for (name, secret) in &users {
        builder = builder.user(name, secret.as_str());
    }
    for (name, root) in conf.shares {
        ensure!(
            seen.insert(name.to_ascii_lowercase()),
            "duplicate share name: {name}"
        );
        let path = checked_share(&name, &root)?;
        #[cfg(unix)]
        if let Some(p) = &_store_root {
            ensure!(
                !credentials::paths_overlap(p, &path)?,
                "share {name} overlaps the credential directory"
            );
        }
        let mut share = Share::new(name, LocalFsBackend::new(path)?).leases(false);
        if auth {
            for user in users.keys() {
                share = share.user(user, Access::ReadWrite);
            }
        } else {
            share = share.public();
        }
        builder = builder.share(share);
    }
    drop(users);
    let server = builder.build()?;
    server
        .bind()
        .await
        .with_context(|| format!("bind SMB listener at {listen}"))?;
    eprintln!(
        "TinySMBd listening on {listen} ({})",
        if auth {
            "authenticated, signing required"
        } else {
            "guest"
        }
    );
    let stop = server.shutdown_handle();
    tokio::spawn(async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = termination_signal() => {},
        }
        stop.shutdown();
    });
    server.serve().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn short_passwords_are_accepted() {
        assert!(valid_password("x"));
        assert!(!valid_password(""));
        assert!(!valid_password(&"x".repeat(257)));
    }

    #[test]
    fn config_rejects_typos() {
        assert!(toml::from_str::<Config>("authentication = true").is_err());
    }
    #[test]
    fn names_and_root_policy() {
        for invalid in ["", ".", "..", "../home", "bad name", "a/b", "é"] {
            assert!(!valid_name(invalid));
        }
        assert!(valid_name("drop_box-1"));
        for (name, path) in [("home", "/"), ("home", "."), ("IPC", "/tmp")] {
            assert!(checked_share(name, Path::new(path)).is_err());
        }
    }
}
