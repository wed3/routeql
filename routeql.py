import argparse
import fcntl
import os
import selectors
import sqlite3
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000


class Engine:
    def __init__(self, config=ROOT / "routes.sql"):
        if sqlite3.sqlite_version_info < (3, 35, 0):
            raise RuntimeError("SQLite 3.35 or newer is required")
        self.db = sqlite3.connect(":memory:")
        self.db.executescript((ROOT / "schema.sql").read_text())
        self.db.executescript(Path(config).read_text())
        self.db.execute("PRAGMA query_only=ON")
        self.query = (ROOT / "route.sql").read_text()

    def route(self, packet, ingress):
        row = self.db.execute(self.query, {
            "packet": packet,
            "ingress": ingress,
        }).fetchone()
        if row is None:
            return None
        egress, action, wire = row
        return egress, action, bytes.fromhex(wire)

    def close(self):
        self.db.close()


def open_tun(namespace, device):
    if not 1 <= len(device.encode()) <= 15:
        raise ValueError("invalid interface name")
    with open("/proc/self/ns/net", "rb") as original:
        with open(f"/var/run/netns/{namespace}", "rb") as target:
            os.setns(target.fileno(), os.CLONE_NEWNET)
            fd = None
            try:
                fd = os.open("/dev/net/tun", os.O_RDWR)
                fcntl.ioctl(fd, TUNSETIFF, struct.pack(
                    "16sH22x", device.encode(), IFF_TUN | IFF_NO_PI
                ))
            except BaseException:
                if fd is not None:
                    os.close(fd)
                raise
            finally:
                os.setns(original.fileno(), os.CLONE_NEWNET)
    return fd


def drop_privileges():
    if os.geteuid() != 0:
        return
    uid = int(os.environ["SUDO_UID"])
    gid = int(os.environ["SUDO_GID"])
    if uid == 0:
        raise RuntimeError("run through sudo from an unprivileged user")
    os.setgroups([])
    os.setgid(gid)
    os.setuid(uid)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, default=ROOT / "routes.sql")
    parser.add_argument("--port", action="append", metavar="NAME:NAMESPACE:DEVICE")
    args = parser.parse_args()
    if os.geteuid() != 0 or "SUDO_UID" not in os.environ:
        parser.error("run through sudo; the adapter drops privileges after opening TUNs")

    ports = args.port or [
        "left:routeql-left:routeql0",
        "right:routeql-right:routeql0",
    ]
    fds = {}
    engine = None
    try:
        for port in ports:
            name, namespace, device = port.split(":")
            if name in fds:
                raise ValueError("duplicate port name")
            fds[name] = open_tun(namespace, device)
        drop_privileges()
        engine = Engine(args.config)
        with selectors.DefaultSelector() as selector:
            for name, fd in fds.items():
                selector.register(fd, selectors.EVENT_READ, name)
            print("routeql listening on " + ", ".join(fds), flush=True)
            while True:
                for key, _ in selector.select():
                    packet = os.read(key.fd, 65535)
                    result = engine.route(packet, key.data)
                    if result is None:
                        continue
                    egress, _, wire = result
                    if os.write(fds[egress], wire) != len(wire):
                        raise OSError("short TUN packet write")
    except KeyboardInterrupt:
        pass
    finally:
        if engine is not None:
            engine.close()
        for fd in fds.values():
            os.close(fd)


if __name__ == "__main__":
    main()
