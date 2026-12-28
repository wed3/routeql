# routeql

An IPv4 router in one SQLite SELECT statement.

## run

Requires Linux x86-64, Python 3.12+, SQLite 3.35+, iproute2, sudo and access to `/dev/net/tun`.

```sh
make live
```

In another terminal:

```sh
sudo ip netns exec routeql-left ping -c 5 198.51.100.1
sudo ip netns exec routeql-right ping -c 5 192.0.2.1
sudo ip netns exec routeql-left ping -c 1 -t 1 198.51.100.1
sudo ip netns exec routeql-left ping -c 1 203.0.113.1
```

The first two commands return replies with TTL 63. The third returns ICMP Time Exceeded and the fourth Destination Net Unreachable.

The script creates two isolated network namespaces with dedicated TUN interfaces. The Python adapter opens both interfaces and drops root privileges before executing the SQL engine.

## architecture

```text
routeql-left                            routeql-right
192.0.2.1/30                            198.51.100.1/30
      |                                        |
     TUN <------ Python <-> SQLite ---------> TUN
```

[`route.sql`](route.sql) accepts a raw IPv4 packet and its ingress port. It returns an egress port, an action and a serialized IPv4 packet.

The query:

1. Parses and validates the IPv4 header and checksum.
2. Selects the longest matching prefix in the routing table.
3. Breaks equal-prefix ties by metric and port name.
4. Decrements TTL and recalculates the IPv4 checksum.
5. Preserves the original addressing, protocol and payload.
6. Generates ICMP Time Exceeded and Network Unreachable messages.
7. Calculates the return route for ICMP errors.

Invalid or unsupported packets return no rows.

## configuration

`schema.sql` defines the interfaces and routing tables. `routes.sql` configures the routes.

IPv4 addresses and network prefixes are represented as unsigned 32bit integers.

```sql
INSERT INTO routes VALUES (0xCB007100, 24, 10, 'right');
```

This adds a route to 203.0.113.0/24 with metric 10 through the right interface.

## benchmarks

AMD Ryzen 9 5950X, Arch Linux, SQLite 3.55.0.

| Metric | Result |
|---|---:|
| In-process throughput | 17,524 packets/sec |
| Processing latency | 57.1 µs |
| Left to right average RTT | 0.434 ms |
| Right to left average RTT | 0.389 ms |
| Live packet loss (10 packets) | 0% |

The benchmark uses 84-byte IPv4 packets on a single thread.

Reproduce with `make bench`.

## limitations

IPv4 only. Supports static routing and forwarding existing fragments.

## license

Zero-Clause BSD (0BSD).
