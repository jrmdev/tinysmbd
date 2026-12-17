import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import tomllib
from zipfile import ZIP_DEFLATED, ZipFile

target, platform = sys.argv[1:]
version = tomllib.loads(Path("Cargo.toml").read_text(encoding="utf-8"))["package"]["version"]
tag = os.environ.get("RELEASE_TAG")
assert not tag or tag == f"v{version}", (tag, version)
name = "tinysmbd.exe" if platform.startswith("windows-") else "tinysmbd"
binary = (Path("target") / target / "release" / name).resolve(strict=True)
assert subprocess.check_output([binary, "--version"], text=True).strip() == f"tinysmbd {version}"
subprocess.run([binary, "--help"], check=True, stdout=subprocess.DEVNULL)
with tempfile.TemporaryDirectory(prefix="tinysmbd-release-") as temp:
    share = Path(temp).resolve() / "example"
    share.mkdir()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    args = [binary, "--listen", f"127.0.0.1:{port}", "--share", f"example={share}"]
    if os.name != "nt":
        args.extend(["--credentials", str(share.parent / "unused-accounts")])
    with subprocess.Popen(args) as server:
        try:
            deadline = time.monotonic() + 10
            while True:
                assert server.poll() is None, "server exited before listening"
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                        break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.1)
        finally:
            if server.poll() is None:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()

if platform.startswith("linux-"):
    import re
    symbols = subprocess.check_output(["readelf", "--version-info", binary], text=True)
    versions = [tuple(map(int, s.split("."))) for s in re.findall(r"\bGLIBC_([0-9.]+)\b", symbols)]
    assert versions and max(versions) <= (2, 39) and "GLIBC_PRIVATE" not in symbols

dist = Path("release-files")
dist.mkdir(exist_ok=True)
files = [Path("README.md"), Path("tinysmbd.portable.toml")]
files.extend(sorted(Path(".").glob("THIRD-PARTY*")))
if platform.startswith("linux-"):
    files.extend(map(Path, ("tinysmbd.service", "tinysmbd.example.toml")))
archive = dist / f"tinysmbd-{version}-{platform}.zip"
with ZipFile(archive, "x", compression=ZIP_DEFLATED) as z:
    z.write(binary, name)
    for file in files:
        z.write(file, file.name)
with ZipFile(archive) as z:
    assert z.testzip() is None and z.namelist() == [name, *(file.name for file in files)]
print(archive)
