"""Build the two standalone Linux distribution archives from this checkout."""
from pathlib import Path
import subprocess
import os
import tarfile
import hashlib
import io

root = Path(__file__).resolve().parent
os.chdir(root)
out = root / "release"
out.mkdir(exist_ok=True)
def run(*args, **env):
    subprocess.run(args, check=True, env={**os.environ, **env})

npm = "npm.cmd" if os.name == "nt" else "npm"
run(npm, "run", "build")
run("go", "test", "./...")
run("go", "vet", "./...")
files = ["navie", "n-ui", "renew", "install.sh", "README.md", *sorted(p.name for p in root.glob("navie*.service")), "navie-renew.timer"]
hashes = []
for arch,machine in [("amd64",62),("arm64",183)]:
    exe = out / ("navie-linux-" + arch)
    run("go","build","-buildvcs=false","-trimpath","-ldflags=-s -w","-o",str(exe),".",GOOS="linux",GOARCH=arch,CGO_ENABLED="0")
    binary = exe.read_bytes()
    assert binary[:4] == b"\x7fELF" and int.from_bytes(binary[18:20],"little") == machine
    payload = {name:Path(name).read_bytes().replace(b"\r\n",b"\n") for name in files}
    payload[exe.name] = binary
    payload["SHA256SUMS"] = "".join(f"{hashlib.sha256(v).hexdigest()}  {k}\n" for k,v in payload.items()).encode()
    archive = out / (exe.name+".tar.gz")
    with tarfile.open(archive,"w:gz") as tar:
        for name,data in payload.items():
            entry=tarfile.TarInfo("navie/"+name)
            entry.mode = 0o755 if name in ("navie","n-ui","renew","install.sh",exe.name) else 0o644
            entry.size=len(data)
            tar.addfile(entry,io.BytesIO(data))
    with tarfile.open(archive) as tar:
        for name,data in payload.items():
            assert tar.extractfile("navie/"+name).read()==data
    hashes.append(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n")
    print("verified",arch,archive.stat().st_size)
(out/"SHA256SUMS").write_bytes("".join(hashes).encode())
