import ipaddress
import struct


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(int.from_bytes(data[i:i+2], "big")
                for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def packet(payload=b"", *, source="192.0.2.1",
           destination="198.51.100.1", ttl=64, protocol=17,
           fragment=0, version=4, options=b"", identification=4660):
    if len(options) % 4 or len(options) > 40:
        raise ValueError("options must be aligned")
    header = struct.pack(
        "!BBHHHBBH4s4s",
        (version << 4) | (5 + len(options)//4), 0,
        20+len(options)+len(payload), identification, fragment,
        ttl, protocol, 0, ipaddress.IPv4Address(source).packed,
        ipaddress.IPv4Address(destination).packed,
    ) + options
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return header + payload


def udp(payload=b""):
    return struct.pack("!HHHH", 12345, 54321, 8+len(payload), 0) + payload
