"""Unit tests for the IPv4 subnet calculator, splitter, and VLSM planner."""

from __future__ import annotations

import ipaddress

import pytest

from network_toolkit.subnet import (
    build_cidr_reference,
    calculate_subnet,
    calculate_vlsm,
    check_ip_in_subnet,
    int_to_ipv4,
    ipv4_to_int,
    mask_str_to_prefix,
    split_subnet,
)


def test_standard_class_c_subnet() -> None:
    res = calculate_subnet("192.168.1.10/24")
    assert res.cidr == "192.168.1.0/24"
    assert res.network_address == "192.168.1.0"
    assert res.broadcast_address == "192.168.1.255"
    assert res.first_usable == "192.168.1.1"
    assert res.last_usable == "192.168.1.254"
    assert res.subnet_mask == "255.255.255.0"
    assert res.wildcard_mask == "0.0.0.255"
    assert res.total_addresses == 256
    assert res.usable_hosts == 254
    assert res.ip_class == "Class C"
    assert "RFC 1918" in res.scope
    assert res.special_note is None


def test_dotted_mask_and_space_separated_inputs() -> None:
    a = calculate_subnet("172.16.45.200", "255.255.255.192")
    b = calculate_subnet("172.16.45.200 255.255.255.192")
    c = calculate_subnet("172.16.45.200/255.255.255.192")
    assert a.cidr == b.cidr == c.cidr == "172.16.45.192/26"
    assert a.broadcast_address == "172.16.45.255"
    assert a.usable_hosts == 62
    assert a.wildcard_mask == "0.0.0.63"


@pytest.mark.parametrize("prefix", range(0, 33))
def test_matches_stdlib_ipaddress_across_all_prefixes(prefix: int) -> None:
    sample_ip = "198.51.100.137"
    ours = calculate_subnet(f"{sample_ip}/{prefix}")
    stdlib_net = ipaddress.IPv4Network(f"{sample_ip}/{prefix}", strict=False)

    assert ours.cidr == str(stdlib_net)
    assert ours.network_address == str(stdlib_net.network_address)
    assert ours.broadcast_address == str(stdlib_net.broadcast_address)
    assert ours.subnet_mask == str(stdlib_net.netmask)
    assert ours.wildcard_mask == str(stdlib_net.hostmask)
    assert ours.total_addresses == stdlib_net.num_addresses


def test_rfc3021_point_to_point_slash_31() -> None:
    res = calculate_subnet("198.51.100.1/31")
    assert res.network_address == "198.51.100.0"
    assert res.broadcast_address == "198.51.100.1"
    assert res.first_usable == "198.51.100.0"
    assert res.last_usable == "198.51.100.1"
    assert res.usable_hosts == 2
    assert res.special_note and "RFC 3021" in res.special_note


def test_host_route_slash_32() -> None:
    res = calculate_subnet("8.8.8.8/32")
    assert res.network_address == "8.8.8.8"
    assert res.broadcast_address == "8.8.8.8"
    assert res.first_usable == "8.8.8.8"
    assert res.last_usable == "8.8.8.8"
    assert res.usable_hosts == 1
    assert res.scope == "Public (Globally Routable)"
    assert res.special_note and "/32" in res.special_note


def test_invalid_ipv4_and_mask_inputs() -> None:
    with pytest.raises(ValueError):
        ipv4_to_int("192.168.1.256")
    with pytest.raises(ValueError):
        ipv4_to_int("192.168.01.1")
    with pytest.raises(ValueError):
        ipv4_to_int("10.0.0")
    with pytest.raises(ValueError):
        mask_str_to_prefix("255.0.255.0")  # non-contiguous mask
    with pytest.raises(ValueError):
        calculate_subnet("192.168.1.1/33")
    with pytest.raises(ValueError):
        calculate_subnet("192.168.1.1")  # missing mask/prefix
    with pytest.raises(ValueError):
        calculate_subnet("192.168.1.1/24", "255.255.0.0")  # conflicting prefix


def test_roundtrip_int_ipv4() -> None:
    for ip in ("0.0.0.0", "10.0.0.1", "127.0.0.1", "192.168.100.42", "255.255.255.255"):
        assert int_to_ipv4(ipv4_to_int(ip)) == ip


def test_check_ip_in_subnet_roles() -> None:
    assert check_ip_in_subnet("10.0.0.0/24", "10.0.0.0")["role"].startswith("Network")
    assert check_ip_in_subnet("10.0.0.0/24", "10.0.0.255")["role"].startswith("Broadcast")
    usable = check_ip_in_subnet("10.0.0.0/24", "10.0.0.42")
    assert usable["belongs"] is True
    assert usable["role"] == "Usable host address"
    outside = check_ip_in_subnet("10.0.0.0/24", "10.0.1.1")
    assert outside["belongs"] is False


def test_split_subnet_equal_parts() -> None:
    res = split_subnet("192.168.1.0/24", new_prefix=26)
    assert res["total_subnets"] == 4
    assert res["usable_hosts_per_subnet"] == 62
    assert [s["cidr"] for s in res["subnets"]] == [
        "192.168.1.0/26",
        "192.168.1.64/26",
        "192.168.1.128/26",
        "192.168.1.192/26",
    ]

    by_count = split_subnet("192.168.1.0/24", subnet_count=5)
    assert by_count["new_prefix"] == 27
    assert by_count["total_subnets"] == 8

    with pytest.raises(ValueError):
        split_subnet("192.168.1.0/24", new_prefix=20)


def test_vlsm_allocation_non_overlapping_and_free_blocks() -> None:
    plan = calculate_vlsm(
        "192.168.10.0/24",
        [
            {"name": "WAN Link", "hosts": 2},
            {"name": "Engineering", "hosts": 60},
            {"name": "Sales", "hosts": 28},
            {"name": "Guest", "hosts": 14},
        ],
    )
    # Must sort largest-first: Engineering (/26), Sales (/27), Guest (/28), WAN Link (/30)
    cidrs = [a["allocated_cidr"] for a in plan["allocations"]]
    assert cidrs == [
        "192.168.10.0/26",
        "192.168.10.64/27",
        "192.168.10.96/28",
        "192.168.10.112/30",
    ]
    assert plan["allocated_addresses"] == 64 + 32 + 16 + 4
    assert plan["remaining_addresses"] == 256 - 116
    assert sum(b["total_addresses"] for b in plan["free_blocks"]) == plan["remaining_addresses"]

    # Verify zero overlap using ipaddress
    nets = [ipaddress.IPv4Network(c) for c in cidrs]
    for i in range(len(nets)):
        for j in range(i + 1, len(nets)):
            assert not nets[i].overlaps(nets[j])


def test_vlsm_rfc3021_and_overflow() -> None:
    plan = calculate_vlsm(
        "10.1.1.0/30",
        [{"name": "Link A", "hosts": 2}, {"name": "Link B", "hosts": 2}],
        allow_rfc3021=True,
    )
    assert [a["allocated_cidr"] for a in plan["allocations"]] == ["10.1.1.0/31", "10.1.1.2/31"]
    assert plan["remaining_addresses"] == 0

    with pytest.raises(ValueError, match="exhausted"):
        calculate_vlsm("192.168.1.0/28", [{"name": "Too Big", "hosts": 30}])


def test_cidr_reference_has_all_33_prefixes() -> None:
    rows = build_cidr_reference()
    assert len(rows) == 33
    assert rows[0]["prefix"] == "/32"
    assert rows[-1]["prefix"] == "/0"
