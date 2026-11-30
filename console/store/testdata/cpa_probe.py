"""Run two isolated SQLite c-shared plugins in an existing CPA v8.1.8 binary.

Usage (from console/): python3 store/testdata/cpa_probe.py CPA_BINARY OUTPUT_DIR
OUTPUT_DIR must be a dedicated S10 directory; all generated files stay there.
"""
import concurrent.futures
import pathlib
import socket
import subprocess
import sys
import time
import urllib.request

cpa = pathlib.Path(sys.argv[1]).resolve()
root = pathlib.Path(sys.argv[2]).resolve()
plugins = root / "plugins/linux/amd64"
plugins.mkdir(parents=True, exist_ok=True)
script = pathlib.Path("store/testdata/cshared/exports.map").resolve()
for name in ("s10-state-a", "s10-state-b"):
    output = plugins / (name + ".so")
    subprocess.run(["go", "build", "-buildmode=c-shared", "-ldflags",
                    f"-X main.probeName={name} -extldflags=-Wl,--version-script={script}",
                    "-o", str(output), "./store/testdata/cshared"], check=True)
    symbols = subprocess.check_output(["nm", "-D", "--defined-only", str(output)], text=True)
    assert not any("sqlite3_" in line for line in symbols.splitlines()), symbols
    assert "cliproxy_plugin_init" in symbols, symbols
    print(name + ": exported SQLite symbols = 0", flush=True)
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
config = root / "config.yaml"
config.write_text(f'''config-version: 8
server:
  host: "127.0.0.1"
  port: {port}
  server-id: "7e050885-2d7b-4b5f-a5d2-03a33c852410"
management:
  disable-control-panel: true
access:
  api-keys: ["s10-probe-only"]
plugins:
  enabled: true
  dir: "{root / 'plugins'}"
  configs:
    s10-state-a:
      enabled: true
    s10-state-b:
      enabled: true
oauth:
  auth-dir: "{root / 'auth'}"
''')
log = open(root / "cpa.log", "w")
process = subprocess.Popen([str(cpa), "-config", str(config)], cwd=root, stdout=log, stderr=subprocess.STDOUT)

def probe(name):
    url = f"http://127.0.0.1:{port}/v0/resource/plugins/{name}/status"
    with urllib.request.urlopen(url, timeout=10) as response:
        body = response.read()
    assert body == b"S10 SQLite Publish/Load PASS", body
    return name

try:
    deadline = time.monotonic() + 30
    while True:
        if process.poll() is not None:
            raise RuntimeError("CPA exited; inspect " + str(root / "cpa.log"))
        try:
            probe("s10-state-a")
            probe("s10-state-b")
            break
        except Exception:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.1)
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(probe, ["s10-state-a", "s10-state-b"] * 8))
    print(f"CPA: two plugins loaded, {len(results)} concurrent SQLite probes PASS", flush=True)
finally:
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
    log.close()
