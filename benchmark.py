import argparse
import platform
import sqlite3
import time

from packet import packet, udp
from routeql import Engine


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("-n", type=int, default=10000)
    parser.add_argument("--payload", type=int, default=56)
    args = parser.parse_args()
    if args.n<1 or not 0<=args.payload<=1472:
        parser.error("invalid count or payload")
    p = packet(udp(b"x"*args.payload))
    engine = Engine()
    try:
        for _ in range(100):
            engine.route(p,"left")
        start = time.perf_counter()
        for _ in range(args.n):
            if engine.route(p,"left") is None:
                raise RuntimeError("packet dropped")
        elapsed = time.perf_counter()-start
    finally:
        engine.close()
    print(f"SQLite {sqlite3.sqlite_version} / {platform.machine()}")
    print(f"IPv4 packet size: {len(p)} bytes")
    print(f"{args.n:,} packets in {elapsed:.3f}s")
    print(f"{args.n/elapsed:,.0f} packets/sec; {elapsed/args.n*1e6:,.1f} us/packet")
    print("In-process, single-threaded, no TUN overhead")


if __name__ == "__main__":
    main()
