# ipcalc

An IPv4 subnet calculator, as a tiny Python CLI (standard library only).

Give it an address with a CIDR prefix (or a dotted netmask) and it reports
the network and broadcast addresses, the usable host range, address counts,
and the address class and scope (private, loopback, CGNAT, …). It can also
test whether another address falls inside the subnet and split the subnet
into smaller ones.

## Usage

```sh
python3 ipcalc.py 192.168.1.10/24
```

```text
Address          192.168.1.10/24
Netmask          255.255.255.0
Wildcard         0.0.0.255
Network          192.168.1.0/24
Broadcast        192.168.1.255
Host range       192.168.1.1 - 192.168.1.254
Total addresses  256
Usable hosts     254
Class            C
Scope            private (RFC 1918)
```

Other forms:

```sh
python3 ipcalc.py 172.16.5.4 255.255.0.0      # dotted netmask instead of /prefix
python3 ipcalc.py 192.168.1.10/24 --contains 192.168.1.5
python3 ipcalc.py 10.0.0.0/24 --split 26      # list the /26 subnets
python3 ipcalc.py 10.0.0.0/30 --json          # machine-readable output
```

Notes:

- A bare address with no prefix or netmask is treated as a `/32` host route.
- `/31` links follow RFC 3021: both addresses count as usable hosts.
- Non-contiguous netmasks (e.g. `255.255.0.255`) are rejected.

## Tests

```sh
python3 -m unittest test_ipcalc -v
```

## License

MIT — see [LICENSE](LICENSE).
