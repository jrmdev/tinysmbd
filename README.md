# TinySMBd

TinySMBd is a small Rust SMB file server for trusted home labs. It runs without
Samba and supports SMB 2.0.2 through SMB 3.1.1, not SMB1. Guest access is limited
to loopback by default. For network shares, use signed authentication.

## Download and run

Download the ZIP for your platform from [GitHub Releases](https://github.com/jrmdev/tinysmbd/releases):
Linux x86-64 (glibc 2.39 or later), Windows x86-64, or macOS Apple silicon.
Extract the ZIP and run from a terminal as a regular user. On macOS use port
4445 for a local test; the binary is not notarized. On Windows use a free port:
Windows File Sharing may already own port 445.

Linux/macOS:

~~~sh
mkdir -p "$HOME/smb-drop"
./tinysmbd --listen 127.0.0.1:4445 --share "drop=$HOME/smb-drop"
~~~

Windows PowerShell:

~~~powershell
New-Item -ItemType Directory -Force "$HOME\smb-drop"
.\tinysmbd.exe --listen 127.0.0.1:4445 --share "drop=$HOME\smb-drop"
~~~

Repeat `--share NAME=/absolute/path` or edit the included
`tinysmbd.portable.toml` and pass `--config tinysmbd.portable.toml`.
Shares are read/write within the server user's operating-system permissions.

## Authenticated shares

Run tinysmbd add-user myuser (or .\tinysmbd.exe add-user myuser),
then start the server with --auth and the address you intend to serve.
Passwords are entered in the terminal, not supplied on the command line.
Use a strong, unique password. On Windows, credentials are stored in the
current user's Windows Credential Manager; run both commands as the same
Windows user and omit the credentials setting. On Linux and macOS, accounts
are stored as plaintext files (0600) in a private directory (0700), under
~/.config/tinysmbd by default. Keep the account directory outside all shares.
Use the same --config or --credentials for add-user and the server on Unix.

Authenticated mode requires SMB signing, not encryption. It uses standalone
NTLMv2 and does not support AD/Kerberos login. Never forward SMB to the internet
or enable remote guest access on an untrusted network.

For normal Windows mounts, listen on TCP 445 and use
net use O: \\SERVER\drop * /user:myuser /persistent:no, substituting your
server address. Windows 11 24H2 and Windows Server 2025 clients can also use
[alternate SMB ports](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ports).
Do not disable Windows SMB signing or guest protections.

## Linux systemd

The Linux ZIP includes tinysmbd.service and tinysmbd.example.toml.
The unit expects a dedicated tinysmbd account, a binary installed at
/usr/local/bin/tinysmbd, configuration at /etc/tinysmbd/tinysmbd.toml,
and private account files under /var/lib/tinysmbd/users. Create the account
and directories, adapt the example settings before enabling the service, and
keep shares under /srv/tinysmbd unless you deliberately adjust the unit sandbox.
Run add-user as the service user with the same config file. The supplied unit
grants only the capability needed to bind the standard SMB port.

## Build from source

Use Rust 1.96 and run `cargo build --locked --release`. Dependency notices are in `THIRD-PARTY-NOTICES.txt`.
