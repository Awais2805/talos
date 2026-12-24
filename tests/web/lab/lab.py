"""A real-packet lab: three containers on a private Docker network, watched by
`talos sensor` on the network's bridge. See README.md.

    python tests/web/lab/lab.py --out DIR [--suricata] [--every SECONDS]
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
RULES = HERE / "lab.rules"
IMAGE = "zeek/zeek:8.2.1"          # already pulled, and has python3
LABEL = "talos-lab=1"
HTTP_PORT, ECHO_PORT, UDP_PORT = 80, 7000, 9000
SWEEP_PORTS = range(1, 61)

SERVER = f"""
import socket, socketserver, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Web(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "3")
        self.end_headers()
        self.wfile.write(b"ok\\n")

class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(4096):
            self.request.sendall(data)

def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("", {UDP_PORT}))
    while True:
        data, peer = s.recvfrom(4096)
        s.sendto(data, peer)

socketserver.ThreadingTCPServer.daemon_threads = True
for serve in (udp, socketserver.ThreadingTCPServer(("", {ECHO_PORT}), Echo).serve_forever,
              ThreadingHTTPServer(("", {HTTP_PORT}), Web).serve_forever):
    threading.Thread(target=serve).start()
"""

CLIENT = f"""
import socket, sys, urllib.request
server = sys.argv[1]
for path in ("/", "/index.html", "/search?q=TALOS-LAB-MARKER"):
    urllib.request.urlopen(f"http://{{server}}:{HTTP_PORT}{{path}}", timeout=5).read()
with socket.create_connection((server, {ECHO_PORT}), timeout=5) as s:
    s.sendall(b"hello lab\\n")
    s.recv(100)
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.settimeout(5)
u.sendto(b"hello lab", (server, {UDP_PORT}))
u.recv(100)
"""

SWEEP = f"""
import socket, sys
for port in range({SWEEP_PORTS.start}, {SWEEP_PORTS.stop}):
    s = socket.socket()
    s.settimeout(1)
    s.connect_ex((sys.argv[1], port))
    s.close()
"""


class LabError(Exception):
    pass


def docker(*args: str, check: bool = True) -> str:
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=60)
    if check and result.returncode != 0:
        raise LabError(f"docker {' '.join(args[:2])}: {result.stderr.strip()[:500]}")
    return result.stdout.strip()


def _used_networks() -> list:
    """Every subnet Docker or the host routing table already knows."""
    routes = subprocess.run(["ip", "-j", "-4", "route"], capture_output=True,
                            text=True, check=True).stdout
    used = [r["dst"] for r in json.loads(routes) if r["dst"] != "default"]
    for network in docker("network", "ls", "-q").split():
        used += docker("network", "inspect", "-f",
                       "{{range .IPAM.Config}}{{.Subnet}} {{end}}", network,
                       check=False).split()
    return [ipaddress.ip_network(n, strict=False) for n in used]


def free_subnet() -> str:
    used = _used_networks()
    for third in range(256):
        net = ipaddress.ip_network(f"10.213.{third}.0/24")
        if not any(u.version == 4 and net.overlaps(u) for u in used):
            return str(net)
    raise LabError("no free /24 under 10.213.0.0/16")


class Lab:
    def __init__(self):
        self.name = f"talos-lab-{uuid.uuid4().hex[:8]}"
        self.network = ""
        self.iface = ""
        self.subnet = ""
        self.ips: dict[str, str] = {}
        self.containers: dict[str, str] = {}
        self.sensor: subprocess.Popen | None = None
        self._sensor_log = None

    def __enter__(self) -> "Lab":
        try:
            self._create()
        except BaseException:
            self.close()
            raise
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _create(self) -> None:
        self._create_network()
        self.iface = f"br-{self.network[:12]}"
        for role, command in (("server", ["python3", "-u", "-c", SERVER]),
                              ("client", ["sleep", "3600"]),
                              ("scanner", ["sleep", "3600"])):
            # create, then start: the id is known before anything can fail to run.
            self.containers[role] = docker(
                "create", "--pull", "never", "--label", LABEL, "--network", self.network,
                "--name", f"{self.name}-{role}", "--init", "--memory", "128m",
                "--entrypoint", command[0], IMAGE, *command[1:])
            docker("start", self.containers[role])
            self.ips[role] = docker(
                "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                self.containers[role])
        self._wait_for_server()

    def _create_network(self) -> None:
        for attempt in range(5):
            self.subnet = free_subnet()
            try:
                self.network = docker("network", "create", "--internal", "--label", LABEL,
                                      "--subnet", self.subnet, self.name)
                return
            except LabError as exc:     # another lab can take the subnet first
                if attempt == 4 or "overlap" not in str(exc).lower():
                    raise

    def _wait_for_server(self) -> None:
        # From inside the server itself, so the probe puts nothing on the bridge.
        probe = (f"import socket; [socket.create_connection(('127.0.0.1', p), 1) "
                 f"for p in ({HTTP_PORT}, {ECHO_PORT})]")
        deadline = time.monotonic() + 20
        while True:
            try:
                docker("exec", self.containers["server"], "python3", "-c", probe)
                return
            except LabError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.2)

    def start_sensor(self, out: str | Path, suricata: bool = True,
                     timeout: float = 60) -> None:
        """Start `talos sensor` on the bridge; returns once it says it is running."""
        out = Path(out).resolve()
        cmd = [sys.executable, "-m", "talos.cli", "sensor", "--iface", self.iface,
               "--out", str(out), "--id", "lab", "--name", "Lab bridge"]
        if suricata:
            cmd += ["--suricata", "--rules", str(RULES)]
        began = time.time()
        self._sensor_log = tempfile.TemporaryFile("w+")
        self.sensor = subprocess.Popen(cmd, stdout=self._sensor_log,
                                       stderr=subprocess.STDOUT, start_new_session=True)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and self.sensor.poll() is None:
            try:
                doc = json.loads((out / "sensor.json").read_text())
                if doc["state"] == "running" and doc["heartbeat"] >= began:
                    return
            except (OSError, ValueError):
                pass
            time.sleep(0.2)
        self._sensor_log.seek(0)
        raise LabError(f"sensor did not start: {self._sensor_log.read()[-1500:]}")

    def stop_sensor(self) -> int | None:
        if self.sensor is None:
            return None
        self.sensor.terminate()
        try:
            return self.sensor.wait(timeout=60)
        finally:
            self.sensor = None
            self._sensor_log.close()

    def generate(self) -> None:
        """HTTP (one request carrying the marker), a TCP echo, UDP, then a port sweep."""
        server = self.ips["server"]
        docker("exec", self.containers["client"], "python3", "-c", CLIENT, server)
        docker("exec", self.containers["scanner"], "python3", "-c", SWEEP, server)

    def close(self) -> None:
        """Stop the sensor, then remove, by id, exactly what this lab created."""
        try:
            self.stop_sensor()
        finally:
            for role, cid in list(self.containers.items()):
                docker("rm", "-f", cid, check=False)
                del self.containers[role]
            if self.network:
                docker("network", "rm", self.network, check=False)
                self.network = ""


def _interrupt(*_):
    raise KeyboardInterrupt


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", required=True, help="log directory for the sensor")
    parser.add_argument("--suricata", action="store_true", help="also run Suricata (lab.rules)")
    parser.add_argument("--every", type=float,
                        help="repeat the traffic every N seconds until Ctrl-C")
    args = parser.parse_args(argv)
    signal.signal(signal.SIGTERM, _interrupt)
    try:
        with Lab() as lab:
            lab.start_sensor(args.out, suricata=args.suricata)
            print(f"interface {lab.iface}  subnet {lab.subnet}  logs {args.out}", flush=True)
            while True:
                lab.generate()
                print("traffic sent", flush=True)
                if not args.every:
                    break
                time.sleep(args.every)
    except KeyboardInterrupt:
        pass
    except LabError as exc:
        print(f"lab: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
