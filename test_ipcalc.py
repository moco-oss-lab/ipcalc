import json
import subprocess
import sys
import unittest
from pathlib import Path

import ipcalc

HERE = Path(__file__).parent


class ParseTest(unittest.TestCase):
    def test_parse_and_format_round_trip(self):
        for text in ("0.0.0.0", "192.168.1.10", "255.255.255.255", "8.8.8.8"):
            self.assertEqual(ipcalc.format_ipv4(ipcalc.parse_ipv4(text)), text)

    def test_parse_rejects_bad_input(self):
        for text in ("192.168.1", "192.168.1.256", "192.168.01.1", "a.b.c.d", ""):
            with self.assertRaises(ValueError):
                ipcalc.parse_ipv4(text)

    def test_mask_prefix_round_trip(self):
        for prefix in range(33):
            self.assertEqual(ipcalc.mask_to_prefix(ipcalc.prefix_to_mask(prefix)), prefix)

    def test_non_contiguous_mask_rejected(self):
        with self.assertRaises(ValueError):
            ipcalc.mask_to_prefix(ipcalc.parse_ipv4("255.255.0.255"))

    def test_parse_network_forms(self):
        addr, prefix = ipcalc.parse_network("10.0.0.5/8")
        self.assertEqual((ipcalc.format_ipv4(addr), prefix), ("10.0.0.5", 8))
        addr, prefix = ipcalc.parse_network("10.0.0.5", "255.0.0.0")
        self.assertEqual(prefix, 8)
        _, prefix = ipcalc.parse_network("10.0.0.5")
        self.assertEqual(prefix, 32)

    def test_parse_network_rejects_conflicts(self):
        with self.assertRaises(ValueError):
            ipcalc.parse_network("10.0.0.5/8", "255.0.0.0")
        with self.assertRaises(ValueError):
            ipcalc.parse_network("10.0.0.5/33")


class DescribeTest(unittest.TestCase):
    def test_typical_slash24(self):
        info = ipcalc.describe(ipcalc.parse_ipv4("192.168.1.10"), 24)
        self.assertEqual(info["network"], "192.168.1.0")
        self.assertEqual(info["broadcast"], "192.168.1.255")
        self.assertEqual(info["first_host"], "192.168.1.1")
        self.assertEqual(info["last_host"], "192.168.1.254")
        self.assertEqual(info["netmask"], "255.255.255.0")
        self.assertEqual(info["wildcard"], "0.0.0.255")
        self.assertEqual(info["total_addresses"], 256)
        self.assertEqual(info["usable_hosts"], 254)
        self.assertEqual(info["scope"], "private (RFC 1918)")

    def test_slash30(self):
        info = ipcalc.describe(ipcalc.parse_ipv4("10.0.0.6"), 30)
        self.assertEqual(info["cidr"], "10.0.0.4/30")
        self.assertEqual(info["broadcast"], "10.0.0.7")
        self.assertEqual(info["usable_hosts"], 2)

    def test_slash31_point_to_point(self):
        info = ipcalc.describe(ipcalc.parse_ipv4("10.0.0.0"), 31)
        self.assertEqual(info["usable_hosts"], 2)
        self.assertEqual(info["first_host"], "10.0.0.0")
        self.assertEqual(info["last_host"], "10.0.0.1")

    def test_slash32_single_host(self):
        info = ipcalc.describe(ipcalc.parse_ipv4("8.8.8.8"), 32)
        self.assertEqual(info["total_addresses"], 1)
        self.assertEqual(info["usable_hosts"], 1)
        self.assertEqual(info["scope"], "public")

    def test_slash0(self):
        info = ipcalc.describe(ipcalc.parse_ipv4("203.0.113.9"), 0)
        self.assertEqual(info["network"], "0.0.0.0")
        self.assertEqual(info["broadcast"], "255.255.255.255")
        self.assertEqual(info["total_addresses"], 2**32)

    def test_network_and_broadcast_flags(self):
        net = ipcalc.describe(ipcalc.parse_ipv4("192.168.0.0"), 24)
        self.assertTrue(net["is_network_address"])
        bcast = ipcalc.describe(ipcalc.parse_ipv4("192.168.0.255"), 24)
        self.assertTrue(bcast["is_broadcast_address"])

    def test_class_and_scope(self):
        self.assertEqual(ipcalc.address_class(ipcalc.parse_ipv4("10.1.2.3")), "A")
        self.assertEqual(ipcalc.address_class(ipcalc.parse_ipv4("172.16.0.1")), "B")
        self.assertEqual(ipcalc.address_class(ipcalc.parse_ipv4("192.168.0.1")), "C")
        self.assertEqual(ipcalc.address_scope(ipcalc.parse_ipv4("127.0.0.1")), "loopback")
        self.assertEqual(
            ipcalc.address_scope(ipcalc.parse_ipv4("100.64.1.1")),
            "shared / CGNAT (RFC 6598)",
        )
        self.assertEqual(
            ipcalc.address_scope(ipcalc.parse_ipv4("169.254.1.1")), "link-local"
        )


class ContainsSplitTest(unittest.TestCase):
    def test_contains(self):
        addr = ipcalc.parse_ipv4("192.168.1.10")
        self.assertTrue(ipcalc.contains(addr, 24, ipcalc.parse_ipv4("192.168.1.200")))
        self.assertFalse(ipcalc.contains(addr, 24, ipcalc.parse_ipv4("192.168.2.1")))

    def test_split(self):
        subnets = ipcalc.split(ipcalc.parse_ipv4("192.168.1.10"), 24, 26)
        self.assertEqual(
            subnets,
            ["192.168.1.0/26", "192.168.1.64/26", "192.168.1.128/26", "192.168.1.192/26"],
        )

    def test_split_same_prefix(self):
        self.assertEqual(
            ipcalc.split(ipcalc.parse_ipv4("10.0.0.0"), 8, 8), ["10.0.0.0/8"]
        )

    def test_split_rejects_shorter_and_huge(self):
        with self.assertRaises(ValueError):
            ipcalc.split(ipcalc.parse_ipv4("10.0.0.0"), 24, 16)
        with self.assertRaises(ValueError):
            ipcalc.split(ipcalc.parse_ipv4("10.0.0.0"), 8, 32)


class CliTest(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(HERE / "ipcalc.py"), *args],
            capture_output=True,
            text=True,
        )

    def test_cli_text(self):
        result = self.run_cli("192.168.1.10/24", "--contains", "192.168.1.5")
        self.assertEqual(result.returncode, 0)
        self.assertIn("192.168.1.0/24", result.stdout)
        self.assertIn("192.168.1.5 is inside", result.stdout)

    def test_cli_json_and_split(self):
        result = self.run_cli("10.0.0.0/30", "--split", "32", "--json")
        self.assertEqual(result.returncode, 0)
        data = json.loads(result.stdout)
        self.assertEqual(data["usable_hosts"], 2)
        self.assertEqual(len(data["subnets"]), 4)

    def test_cli_netmask_form(self):
        result = self.run_cli("172.16.5.4", "255.255.0.0")
        self.assertEqual(result.returncode, 0)
        self.assertIn("172.16.0.0/16", result.stdout)

    def test_cli_bad_input_exit_code(self):
        result = self.run_cli("999.1.1.1/24")
        self.assertEqual(result.returncode, 2)
        self.assertIn("error", result.stderr)


if __name__ == "__main__":
    unittest.main()
