#!/usr/bin/env python3
"""ipcalc - a tiny IPv4 subnet calculator (standard library only).

Given an IPv4 address with a CIDR prefix (or a dotted netmask), report the
network and broadcast addresses, the usable host range, the address counts,
and the address class / scope. It can also test whether another address
falls inside the subnet and split the subnet into smaller ones.
"""

import argparse
import json
import sys


def parse_ipv4(text):
    """Parse a dotted-quad IPv4 address into a 32-bit integer."""
    parts = text.strip().split(".")
    if len(parts) != 4:
        raise ValueError(f"not an IPv4 address: {text!r}")
    value = 0
    for part in parts:
        if not part.isdigit() or (len(part) > 1 and part.startswith("0")):
            raise ValueError(f"not an IPv4 address: {text!r}")
        octet = int(part)
        if octet > 255:
            raise ValueError(f"octet out of range in {text!r}")
        value = (value << 8) | octet
    return value


def format_ipv4(value):
    return ".".join(str((value >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def prefix_to_mask(prefix):
    if not 0 <= prefix <= 32:
        raise ValueError(f"prefix length out of range: {prefix}")
    if prefix == 0:
        return 0
    return (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF


def mask_to_prefix(mask):
    """Convert a netmask integer to a prefix length, rejecting gaps."""
    prefix = bin(mask).count("1")
    if prefix_to_mask(prefix) != mask:
        raise ValueError(f"netmask is not contiguous: {format_ipv4(mask)}")
    return prefix


def parse_network(text, netmask=None):
    """Parse 'A.B.C.D/P' or 'A.B.C.D' (+ optional dotted netmask)."""
    if "/" in text:
        if netmask is not None:
            raise ValueError("give either a /prefix or a netmask, not both")
        addr_text, _, prefix_text = text.partition("/")
        if not prefix_text.isdigit():
            raise ValueError(f"bad prefix length in {text!r}")
        prefix = int(prefix_text)
        prefix_to_mask(prefix)  # validates range
    else:
        addr_text = text
        if netmask is None:
            prefix = 32
        else:
            prefix = mask_to_prefix(parse_ipv4(netmask))
    return parse_ipv4(addr_text), prefix


def address_class(addr):
    first = (addr >> 24) & 0xFF
    if first < 128:
        return "A"
    if first < 192:
        return "B"
    if first < 224:
        return "C"
    if first < 240:
        return "D (multicast)"
    return "E (reserved)"


def address_scope(addr):
    """Rough scope label for well-known ranges."""
    checks = [
        (0x00000000, 8, "software / this host"),
        (0x0A000000, 8, "private (RFC 1918)"),
        (0x64400000, 10, "shared / CGNAT (RFC 6598)"),
        (0x7F000000, 8, "loopback"),
        (0xA9FE0000, 16, "link-local"),
        (0xAC100000, 12, "private (RFC 1918)"),
        (0xC0000200, 24, "documentation (TEST-NET-1)"),
        (0xC0A80000, 16, "private (RFC 1918)"),
        (0xC6336400, 24, "documentation (TEST-NET-2)"),
        (0xCB007100, 24, "documentation (TEST-NET-3)"),
        (0xE0000000, 4, "multicast"),
        (0xF0000000, 4, "reserved"),
    ]
    for base, prefix, label in checks:
        mask = prefix_to_mask(prefix)
        if addr & mask == base:
            return label
    if addr == 0xFFFFFFFF:
        return "limited broadcast"
    return "public"


def describe(addr, prefix):
    """Return a dict describing the subnet containing addr/prefix."""
    mask = prefix_to_mask(prefix)
    network = addr & mask
    broadcast = network | (~mask & 0xFFFFFFFF)
    total = 1 << (32 - prefix)
    if prefix <= 30:
        first_host, last_host, usable = network + 1, broadcast - 1, total - 2
    elif prefix == 31:
        # RFC 3021 point-to-point link: both addresses are usable.
        first_host, last_host, usable = network, broadcast, 2
    else:
        first_host = last_host = network
        usable = 1
    return {
        "address": format_ipv4(addr),
        "prefix": prefix,
        "cidr": f"{format_ipv4(network)}/{prefix}",
        "netmask": format_ipv4(mask),
        "wildcard": format_ipv4(~mask & 0xFFFFFFFF),
        "network": format_ipv4(network),
        "broadcast": format_ipv4(broadcast),
        "first_host": format_ipv4(first_host),
        "last_host": format_ipv4(last_host),
        "total_addresses": total,
        "usable_hosts": usable,
        "class": address_class(addr),
        "scope": address_scope(addr),
        "is_network_address": addr == network,
        "is_broadcast_address": addr == broadcast and prefix <= 30,
    }


def contains(addr, prefix, other):
    mask = prefix_to_mask(prefix)
    return (addr & mask) == (other & mask)


def split(addr, prefix, new_prefix):
    """Split addr/prefix into subnets of length new_prefix."""
    if new_prefix < prefix:
        raise ValueError("new prefix must not be shorter than the original")
    if new_prefix > 32:
        raise ValueError(f"prefix length out of range: {new_prefix}")
    count = 1 << (new_prefix - prefix)
    if count > 65536:
        raise ValueError(f"splitting into {count} subnets is too many to list")
    mask = prefix_to_mask(prefix)
    network = addr & mask
    step = 1 << (32 - new_prefix)
    return [f"{format_ipv4(network + i * step)}/{new_prefix}" for i in range(count)]


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="ipcalc", description="IPv4 subnet calculator."
    )
    parser.add_argument("address", help="IPv4 address, optionally with /prefix")
    parser.add_argument("netmask", nargs="?", help="dotted netmask (instead of /prefix)")
    parser.add_argument(
        "--contains", metavar="IP", help="test whether IP is inside the subnet"
    )
    parser.add_argument(
        "--split",
        type=int,
        metavar="PREFIX",
        help="list the subnets when split to this prefix length",
    )
    parser.add_argument("--json", action="store_true", help="emit JSON")
    args = parser.parse_args(argv)

    try:
        addr, prefix = parse_network(args.address, args.netmask)
        info = describe(addr, prefix)
        contained = None
        if args.contains is not None:
            other = parse_ipv4(args.contains)
            contained = contains(addr, prefix, other)
        subnets = split(addr, prefix, args.split) if args.split is not None else None
    except ValueError as exc:
        print(f"ipcalc: error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        out = dict(info)
        if contained is not None:
            out["contains"] = {args.contains: contained}
        if subnets is not None:
            out["subnets"] = subnets
        print(json.dumps(out, indent=2))
        return 0

    rows = [
        ("Address", f"{info['address']}/{prefix}"),
        ("Netmask", info["netmask"]),
        ("Wildcard", info["wildcard"]),
        ("Network", info["cidr"]),
        ("Broadcast", info["broadcast"]),
        ("Host range", f"{info['first_host']} - {info['last_host']}"),
        ("Total addresses", f"{info['total_addresses']:,}"),
        ("Usable hosts", f"{info['usable_hosts']:,}"),
        ("Class", info["class"]),
        ("Scope", info["scope"]),
    ]
    if info["is_network_address"] and prefix < 32:
        rows.append(("Note", "the given address is the network address"))
    if info["is_broadcast_address"]:
        rows.append(("Note", "the given address is the broadcast address"))
    width = max(len(label) for label, _ in rows)
    for label, value in rows:
        print(f"{label:<{width}}  {value}")
    if contained is not None:
        verdict = "inside" if contained else "outside"
        print(f"{args.contains} is {verdict} {info['cidr']}")
    if subnets is not None:
        print(f"Subnets at /{args.split} ({len(subnets)}):")
        for subnet in subnets:
            print(f"  {subnet}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
