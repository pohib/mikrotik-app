import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QPushButton, QScrollBar

import app as manager


@pytest.fixture(scope="session")
def qt_app():
    instance = QApplication.instance()
    return instance or QApplication([])


def test_normalize_target_domain_and_ipv4():
    assert manager.normalize_target("Example.COM") == ("example.com", "Домен")
    assert manager.normalize_target("192.0.2.10") == ("192.0.2.10/32", "IPv4-адрес")
    assert manager.normalize_target("192.0.2.0/24") == ("192.0.2.0/24", "IPv4-сеть")


@pytest.mark.parametrize("value", ["", "999.1.1.1", "example", "bad_domain.com", "2001:db8::1"])
def test_normalize_target_rejects_invalid_values(value):
    with pytest.raises(ValueError):
        manager.normalize_target(value)


def test_parse_terse_preserves_flags_and_fields():
    parsed = manager.parse_terse('0 R name="ether1" type="ether" mtu=1500')
    assert len(parsed) == 1
    assert parsed[0]["flags"] == {"R"}
    assert parsed[0]["f"]["name"] == "ether1"
    assert parsed[0]["f"]["mtu"] == "1500"


class FakeWireGuardAddressRouter:
    def __init__(self, addresses):
        self.addresses = list(addresses)
        self.commands = []

    def exec(self, command, timeout=None):
        self.commands.append(command)
        import re

        address_match = re.search(r'address="([^"]+)"', command)
        address = address_match.group(1) if address_match else None
        if "print terse" in command:
            return "\\n".join(
                f'{index} address="{item}" interface="furynet-wg" '
                + ('comment="VPN-MANAGER:WireGuard address"' if item == "192.0.2.10/32" else 'comment="FuryNet"')
                for index, item in enumerate(self.addresses)
            )
        if "print count-only" in command:
            return str(sum(item == address for item in self.addresses))
        if " remove " in command:
            self.addresses = [item for item in self.addresses if item != address]
            return ""
        if " add " in command:
            self.addresses.append(address)
            return ""
        raise AssertionError(f"Unexpected RouterOS command: {command}")


def test_wireguard_profile_replace_removes_stale_ipv4_addresses_even_without_saved_previous():
    router = FakeWireGuardAddressRouter(["10.8.0.34/32", "192.0.2.10/32"])

    manager.reconcile_wireguard_address(
        router, "furynet-wg", "10.8.0.144/32",
        previous_address="", mode="replace",
    )

    assert router.addresses == ["10.8.0.144/32"]


def test_wireguard_profile_add_mode_preserves_all_existing_addresses():
    router = FakeWireGuardAddressRouter(["10.8.0.34/32", "192.0.2.10/32"])

    manager.reconcile_wireguard_address(
        router, "furynet-wg", "10.8.0.144/32",
        previous_address="10.8.0.34/32", mode="add",
    )

    assert router.addresses == [
        "10.8.0.34/32", "192.0.2.10/32", "10.8.0.144/32"
    ]


def test_wireguard_profile_does_not_duplicate_existing_new_address():
    router = FakeWireGuardAddressRouter(["10.8.0.144/32", "192.0.2.10/32"])

    manager.reconcile_wireguard_address(
        router, "furynet-wg", "10.8.0.144/32",
        previous_address="10.8.0.34/32", mode="add",
    )

    assert router.addresses == ["10.8.0.144/32", "192.0.2.10/32"]


def test_interface_inventory_lists_real_names_without_assigning_roles():
    rows = manager.parse_terse(
        '0 R name=ether1 type=ether mtu=1500\n'
        '1 R name=ether2 type=ether mtu=1500\n'
        '2 X name=wg-disabled type=wireguard mtu=1420'
    )
    inventory = manager.format_interface_inventory(rows)
    assert inventory == [
        "ether1 — ether, активен",
        "ether2 — ether, активен",
        "wg-disabled — wireguard, отключён",
    ]


def test_main_default_route_validation_uses_active_resolved_interface():
    rows = manager.parse_terse(
        '0 As dst-address=0.0.0.0/0 routing-table=main gateway=192.168.1.1 '
        'immediate-gw=192.168.1.1%ether1\n'
        '1 Is dst-address=0.0.0.0/0 routing-table=main gateway=192.0.2.1 '
        'immediate-gw=192.0.2.1%ether2\n'
        '2 Xs dst-address=0.0.0.0/0 routing-table=main gateway=192.0.2.2 '
        'immediate-gw=192.0.2.2%ether3'
    )
    assert manager.main_default_uses_interface(rows, "ether1")
    assert not manager.main_default_uses_interface(rows, "ether2")
    assert not manager.main_default_uses_interface(rows, "ether3")
    assert not manager.main_default_uses_interface(rows, "WAN")


def test_main_default_route_rejects_ambiguous_ecmp_uplinks():
    rows = manager.parse_terse(
        '0 As dst-address=0.0.0.0/0 routing-table=main '
        'gateway=192.0.2.1,192.0.2.2 '
        'immediate-gw=192.0.2.1%ether1,192.0.2.2%ether2'
    )
    assert manager.route_interface_names(rows[0]["f"]) == {"ether1", "ether2"}
    assert not manager.main_default_uses_interface(rows, "ether1")
    assert not manager.main_default_uses_interface(rows, "ether2")
    discovered = manager.discover_routing_interfaces(
        rows, manager.parse_terse('0 R name=wg-office type=wireguard')
    )
    assert discovered["wan_interface"] == ""


def test_main_default_route_supports_pppoe_and_bare_interface_gateways():
    pppoe = manager.parse_terse(
        '0 As dst-address=0.0.0.0/0 routing-table=main '
        'gateway=pppoe-provider immediate-gw=pppoe-provider'
    )
    assert manager.main_default_uses_interface(pppoe, "pppoe-provider")
    assert manager.route_interface_name(pppoe[0]["f"]) == "pppoe-provider"


def test_routing_interface_discovery_uses_selected_interface_or_unique_candidate():
    routes = manager.parse_terse(
        '0 As dst-address=0.0.0.0/0 routing-table=main gateway=192.0.2.1 '
        'immediate-gw=192.0.2.1%ether5'
    )
    wireguard = manager.parse_terse('0 R name=wg-office mtu=1420')
    discovered = manager.discover_routing_interfaces(routes, wireguard)
    assert discovered["wan_interface"] == "ether5"
    assert discovered["wg_interface"] == "wg-office"

    multiple_wg = manager.parse_terse(
        '0 R name=wg-office mtu=1420\n1 R name=wg-backup mtu=1420'
    )
    selected = manager.discover_routing_interfaces(routes, multiple_wg, "ether5", "wg-backup")
    assert selected["wg_interface"] == "wg-backup"
    ambiguous = manager.discover_routing_interfaces(routes, multiple_wg)
    assert ambiguous["wg_interface"] == ""


def test_routing_interface_discovery_ignores_inactive_and_disabled_interfaces():
    routes = manager.parse_terse(
        '0 As dst-address=0.0.0.0/0 immediate-gw=192.0.2.1%ether5\n'
        '1 Is dst-address=0.0.0.0/0 immediate-gw=192.0.2.1%ether6\n'
        '2 Xs dst-address=0.0.0.0/0 immediate-gw=192.0.2.1%ether7'
    )
    wireguard = manager.parse_terse(
        '0 R name=wg-office mtu=1420\n'
        '1 X name=wg-disabled mtu=1420'
    )

    discovered = manager.discover_routing_interfaces(routes, wireguard)
    assert discovered["wan_interface"] == "ether5"
    assert discovered["wan_candidates"] == ["ether5"]
    assert discovered["wg_interface"] == "wg-office"
    assert discovered["wg_candidates"] == ["wg-office"]


def test_routing_interface_discovery_does_not_guess_when_only_wan_routes_are_inactive():
    routes = manager.parse_terse(
        '0 Is dst-address=0.0.0.0/0 immediate-gw=192.0.2.1%ether6\n'
        '1 Xs dst-address=0.0.0.0/0 immediate-gw=192.0.2.1%ether7'
    )
    discovered = manager.discover_routing_interfaces(
        routes, manager.parse_terse('0 X name=wg-disabled mtu=1420')
    )
    assert discovered["wan_interface"] == ""
    assert discovered["wan_candidates"] == []
    assert discovered["wg_interface"] == ""
    assert discovered["wg_candidates"] == []


def test_main_default_route_validation_uses_active_resolved_interface():
    rows = manager.parse_terse(
        '0 As dst-address=0.0.0.0/0 routing-table=main gateway=192.168.1.1 '
        'immediate-gw=192.168.1.1%ether1\n'
        '1 Is dst-address=0.0.0.0/0 routing-table=main gateway=192.0.2.1 '
        'immediate-gw=192.0.2.1%ether2\n'
        '2 Xs dst-address=0.0.0.0/0 routing-table=main gateway=192.0.2.2 '
        'immediate-gw=192.0.2.2%ether3'
    )
    assert manager.main_default_uses_interface(rows, "ether1")
    assert not manager.main_default_uses_interface(rows, "ether2")
    assert not manager.main_default_uses_interface(rows, "ether3")
    assert not manager.main_default_uses_interface(rows, "WAN")


def test_main_default_route_supports_pppoe_and_bare_interface_gateways():
    pppoe = manager.parse_terse(
        '0 As dst-address=0.0.0.0/0 routing-table=main '
        'gateway=pppoe-provider immediate-gw=pppoe-provider'
    )
    assert manager.main_default_uses_interface(pppoe, "pppoe-provider")
    assert manager.route_interface_name(pppoe[0]["f"]) == "pppoe-provider"


def test_parse_terse_semicolon_comment_does_not_pollute_status_flags():
    rows = manager.parse_terse(
        '0 As ;;; Proxy interface dst-address=0.0.0.0/0 '
        'routing-table=main gateway=192.0.2.1 immediate-gw=192.0.2.1%ether1'
    )
    assert len(rows) == 1
    assert rows[0]["flags"] == {"A", "s"}
    assert rows[0]["f"]["comment"] == "Proxy interface"


def test_legacy_furynet_default_route_with_routeros_semicolon_comment_is_managed():
    # RouterOS can render the comment as ";;; text" instead of comment=...
    rows = manager.parse_terse(
        '1 As ;;; FuryNet default route dst-address=0.0.0.0/0 '
        'routing-table=vpn gateway=furynet-wg immediate-gw=furynet-wg distance=1'
    )
    assert len(rows) == 1
    assert rows[0]["f"]["comment"] == "FuryNet default route"
    assert rows[0]["f"]["dst-address"] == "0.0.0.0/0"
    assert rows[0]["flags"] == {"A", "s"}
    assert "I" not in rows[0]["flags"]
    assert "X" not in rows[0]["flags"]
    assert manager.is_legacy_managed_vpn_default(rows, "furynet-wg")


def test_legacy_furynet_default_route_is_not_classified_as_foreign_during_migration():
    rows = manager.parse_terse(
        '1 As comment=FuryNet default route dst-address=0.0.0.0/0 '
        'routing-table=vpn gateway=furynet-wg immediate-gw=furynet-wg distance=1'
    )
    defaults = [row for row in rows if row["f"].get("dst-address") == "0.0.0.0/0"]
    legacy = manager.is_legacy_managed_vpn_default(rows, "furynet-wg")
    assert legacy
    assert manager.has_unrecognized_vpn_default_routes(defaults, [], legacy) is False
    assert manager.has_unrecognized_vpn_default_routes(defaults, [], False) is True


def test_legacy_furynet_default_route_is_recognized_as_managed():
    # RouterOS may emit multiword comments without quotes in terse output.
    rows = manager.parse_terse(
        '0 As comment=FuryNet default route dst-address=0.0.0.0/0 '
        'routing-table=vpn gateway=furynet-wg distance=1'
    )
    assert rows[0]["f"]["comment"] == "FuryNet default route"
    assert manager.is_legacy_managed_vpn_default(rows, "furynet-wg")


def test_legacy_route_detection_reports_interface_mismatch_without_claiming_foreign_route():
    rows = manager.parse_terse(
        '0 As comment=FuryNet default route dst-address=0.0.0.0/0 '
        'routing-table=vpn gateway=furynet-wg distance=1'
    )

    candidate = manager.find_legacy_managed_vpn_default(rows)
    assert candidate is not None
    assert candidate["gateway"] == "furynet-wg"


def test_legacy_default_is_found_when_managed_failover_routes_already_exist():
    rows = manager.parse_terse(
        '0 As comment=FuryNet default route dst-address=0.0.0.0/0 routing-table=vpn gateway=furynet-wg immediate-gw=furynet-wg distance=1\n'
        '1 Is comment=VPN-MANAGER-WAN-FALLBACK-1 dst-address=0.0.0.0/0 routing-table=vpn gateway=1.1.1.1 distance=2 target-scope=11\n'
        '2 Is comment=VPN-MANAGER-WAN-FALLBACK-2 dst-address=0.0.0.0/0 routing-table=vpn gateway=8.8.8.8 distance=2 target-scope=11\n'
        '3 As comment=VPN-MANAGER-WG-PROBE-1 dst-address=1.1.1.1/32 routing-table=vpn gateway=furynet-wg scope=10\n'
        '4 As comment=VPN-MANAGER-WG-PROBE-2 dst-address=8.8.8.8/32 routing-table=vpn gateway=furynet-wg scope=10'
    )
    assert manager.find_legacy_managed_vpn_default(rows)["gateway"] == "furynet-wg"
    defaults = [row for row in rows if row["f"].get("dst-address") == "0.0.0.0/0"]
    managed = [row for row in rows if row["f"].get("comment", "").startswith("VPN-MANAGER-")]
    assert not manager.has_unrecognized_vpn_default_routes(defaults, managed, True)


def test_recursive_primary_default_is_not_mistaken_for_legacy_interface_route():
    rows = manager.parse_terse(
        '0 Is comment=VPN-MANAGER-DEFAULT dst-address=0.0.0.0/0 routing-table=vpn gateway=1.1.1.1%furynet-wg immediate-gw= check-gateway=ping'
    )
    assert manager.find_legacy_managed_vpn_default(rows) is None


def test_recursive_primary_ip_gateway_is_not_mistaken_for_legacy_interface_route():
    rows = manager.parse_terse(
        '0 As comment=VPN-MANAGER-DEFAULT dst-address=0.0.0.0/0 routing-table=vpn gateway=1.1.1.1 immediate-gw=furynet-wg check-gateway=ping'
    )
    assert manager.find_legacy_managed_vpn_default(rows) is None


def test_foreign_default_is_detected_even_when_manager_routes_are_present():
    rows = manager.parse_terse(
        '0 As comment=VPN-MANAGER-WAN-FALLBACK-1 dst-address=0.0.0.0/0 routing-table=vpn gateway=1.1.1.1 distance=2\n'
        '1 As comment=custom-route dst-address=0.0.0.0/0 routing-table=vpn gateway=192.0.2.1'
    )
    defaults = [row for row in rows if row["f"].get("dst-address") == "0.0.0.0/0"]
    managed = [row for row in rows if row["f"].get("comment", "").startswith("VPN-MANAGER-")]
    assert manager.has_unrecognized_vpn_default_routes(defaults, managed, False)


def test_vpn_route_commands_use_direct_wireguard_and_wan_gateways_without_recursion():
    commands = manager.vpn_route_cmds({
        "route_table": "vpn",
        "wg_interface": "furynet-wg",
    }, "192.168.1.1%WAN")
    assert len(commands) == 2
    assert 'gateway="furynet-wg"' in commands[0]
    assert 'comment="VPN-MANAGER-WG-DEFAULT"' in commands[0]
    assert 'gateway="192.168.1.1%WAN"' in commands[1]
    assert 'comment="VPN-MANAGER-WAN-FALLBACK"' in commands[1]
    assert "@vpn" not in "".join(commands)
    assert "@main" not in "".join(commands)
    assert "1.1.1.1" not in "".join(commands)
    assert "8.8.8.8" not in "".join(commands)
    assert "PROBE" not in "".join(commands)



def test_split_tunnel_commands_use_custom_wizard_names_end_to_end():
    profile = {
        "route_table": "selected_traffic",
        "address_list": "proxy_destinations",
        "lan_interface": "bridge-home",
        "lan_subnet": "10.44.0.0/24",
        "wg_interface": "wg-egress",
        "wan_interface": "ether1",
    }

    mangle = manager.mangle_cmd(profile)
    nat = manager.nat_cmd(profile)
    wan_nat = manager.wan_nat_cmd(profile)
    routes = manager.vpn_route_cmds(profile, "192.0.2.1%ether1")
    domain = manager.target_cmd(profile, "example.org", "Домен")
    cidr = manager.target_cmd(profile, "203.0.113.0/24", "IPv4-сеть")

    assert "new-routing-mark=selected_traffic" in mangle
    assert "dst-address-list=proxy_destinations" in mangle
    assert "in-interface=bridge-home" in mangle
    assert "src-address=10.44.0.0/24" in mangle
    assert 'routing-table="selected_traffic"' in routes[0]
    assert 'gateway="wg-egress"' in routes[0]
    assert 'routing-table="selected_traffic"' in routes[1]
    assert 'gateway="192.0.2.1%ether1"' in routes[1]
    assert "out-interface=wg-egress" in nat
    assert "out-interface=ether1" in wan_nat
    assert "address-list=proxy_destinations" in domain
    assert "list=proxy_destinations" in cidr
    assert "vpn_domains" not in mangle + domain + cidr
    assert "routing-table=vpn" not in " ".join(routes)

def test_direct_wan_gateway_is_pinned_to_the_resolved_wan_interface():
    rows = manager.parse_terse(
        "0 As dst-address=0.0.0.0/0 routing-table=main gateway=192.168.1.1 "
        "immediate-gw=192.168.1.1%WAN"
    )
    assert manager.direct_wan_gateway_from_main(rows, "WAN") == "192.168.1.1%WAN"


def test_direct_wan_gateway_rejects_ambiguous_ecmp_default():
    rows = manager.parse_terse(
        "0 As dst-address=0.0.0.0/0 routing-table=main gateway=192.168.1.1,192.0.2.1 "
        "immediate-gw=192.168.1.1%WAN,192.0.2.1%WAN2"
    )
    with pytest.raises(RuntimeError, match="ровно один активный"):
        manager.direct_wan_gateway_from_main(rows, "WAN")


def test_legacy_recursive_route_comments_are_recognized_for_migration():
    rows = manager.parse_terse(
        '0 Is comment=VPN-MANAGER-DEFAULT dst-address=0.0.0.0/0 routing-table=vpn gateway=1.1.1.1@vpn check-gateway=ping\n'
        '1 Is comment=VPN-MANAGER-DEFAULT-2 dst-address=0.0.0.0/0 routing-table=vpn gateway=8.8.8.8@vpn check-gateway=ping\n'
        '2 As comment=VPN-MANAGER-WAN-FALLBACK-1 dst-address=0.0.0.0/0 routing-table=vpn gateway=1.1.1.1@main check-gateway=ping\n'
        '3 As comment=VPN-MANAGER-WAN-FALLBACK-2 dst-address=0.0.0.0/0 routing-table=vpn gateway=8.8.8.8@main check-gateway=ping\n'
        '4 As comment=VPN-MANAGER-WG-PROBE-1 dst-address=1.1.1.1/32 routing-table=vpn gateway=furynet-wg scope=10'
    )
    defaults = [row for row in rows if row["f"].get("dst-address") == "0.0.0.0/0"]
    assert not manager.has_unrecognized_vpn_default_routes(defaults)
    assert any(row["f"].get("comment") in manager.VPN_PROBE_COMMENTS for row in rows)


def test_route_reconciler_migrates_recursive_defaults_to_direct_routes_and_removes_probes():
    initial = (
        '0 Is comment=VPN-MANAGER-DEFAULT dst-address=0.0.0.0/0 routing-table=selected_traffic gateway=1.1.1.1@vpn check-gateway=ping distance=1\n'
        '1 Is comment=VPN-MANAGER-DEFAULT-2 dst-address=0.0.0.0/0 routing-table=selected_traffic gateway=8.8.8.8@vpn check-gateway=ping distance=1\n'
        '2 As comment=VPN-MANAGER-WAN-FALLBACK-1 dst-address=0.0.0.0/0 routing-table=selected_traffic gateway=1.1.1.1@main check-gateway=ping distance=2\n'
        '3 As comment=VPN-MANAGER-WAN-FALLBACK-2 dst-address=0.0.0.0/0 routing-table=selected_traffic gateway=8.8.8.8@main check-gateway=ping distance=2\n'
        '4 As comment=VPN-MANAGER-WG-PROBE-1 dst-address=1.1.1.1/32 routing-table=selected_traffic gateway=wg-egress scope=10\n'
        '5 As comment=VPN-MANAGER-WG-PROBE-2 dst-address=8.8.8.8/32 routing-table=selected_traffic gateway=wg-egress scope=10'
    )
    verified = (
        '0 As comment=VPN-MANAGER-WG-DEFAULT dst-address=0.0.0.0/0 routing-table=selected_traffic gateway=wg-egress immediate-gw=wg-egress distance=1\n'
        '1 As comment=VPN-MANAGER-WAN-FALLBACK dst-address=0.0.0.0/0 routing-table=selected_traffic gateway=192.0.2.1%ether1 immediate-gw=192.0.2.1%ether1 check-gateway=ping distance=2'
    )

    class FakeRouter:
        def __init__(self):
            self.responses = iter((
                "1",
                '0 As dst-address=0.0.0.0/0 routing-table=main gateway=192.0.2.1 immediate-gw=192.0.2.1%ether1',
                initial,
                verified,
            ))

        def exec(self, command):
            return next(self.responses)

    class FakeManager:
        def __init__(self):
            self.commands = []

        def cmd(self, router, command):
            self.commands.append(command)

    fake_manager = FakeManager()
    result = manager.App.ensure_vpn_routes(
        fake_manager,
        FakeRouter(),
        {"route_table": "selected_traffic", "wg_interface": "wg-egress", "wan_interface": "ether1"},
    )

    assert result == {"primary": True, "backup": True, "wan_gateway": "192.0.2.1%ether1"}
    joined = "\n".join(fake_manager.commands)
    assert "gateway=1.1.1.1@vpn" not in joined
    assert "gateway=8.8.8.8@vpn" not in joined
    assert "gateway=1.1.1.1@main" not in joined
    assert "gateway=8.8.8.8@main" not in joined
    assert "VPN-MANAGER-WG-PROBE" in joined
    assert 'comment="VPN-MANAGER-WG-DEFAULT"' in joined
    assert 'comment="VPN-MANAGER-WAN-FALLBACK"' in joined


def test_apply_target_skips_existing_domain_even_without_manager_comment():
    class FakeRouter:
        def __init__(self):
            self.commands = []

        def exec(self, command):
            self.commands.append(command)
            return "1"

    class FakeManager:
        settings = {"address_list": "vpn_domains"}

        def __init__(self):
            self.commands = []

        def cmd(self, router, command):
            self.commands.append(command)

    router = FakeRouter()
    fake_manager = FakeManager()
    result = manager.App.apply_target(fake_manager, router, "example.com", "Домен")

    assert result == "already_present"
    assert len(router.commands) == 1
    assert 'where name="example.com"' in router.commands[0]
    assert fake_manager.commands == []


def test_apply_target_adds_domain_when_it_is_missing():
    class FakeRouter:
        def exec(self, command):
            return "0"

    class FakeManager:
        settings = {"address_list": "vpn_domains"}

        def __init__(self):
            self.commands = []

        def cmd(self, router, command):
            self.commands.append(command)

    fake_manager = FakeManager()
    result = manager.App.apply_target(fake_manager, FakeRouter(), "example.com", "Домен")

    assert result == "added"
    assert len(fake_manager.commands) == 1
    assert 'name=example.com' in fake_manager.commands[0]


def test_apply_target_skips_existing_ip_or_cidr_in_configured_address_list():
    class FakeRouter:
        def __init__(self):
            self.commands = []

        def exec(self, command):
            self.commands.append(command)
            return "1"

    class FakeManager:
        settings = {"address_list": "vpn_domains"}

        def __init__(self):
            self.commands = []

        def cmd(self, router, command):
            self.commands.append(command)

    for target in ("203.0.113.7", "203.0.113.0/24"):
        router = FakeRouter()
        fake_manager = FakeManager()
        result = manager.App.apply_target(fake_manager, router, target, "IP")

        assert result == "already_present"
        assert len(router.commands) == 1
        assert 'list="vpn_domains"' in router.commands[0]
        assert f'address="{target}"' in router.commands[0]
        assert fake_manager.commands == []


def test_apply_target_adds_ip_or_cidr_when_missing_from_configured_list():
    class FakeRouter:
        def exec(self, command):
            return "0"

    class FakeManager:
        settings = {"address_list": "vpn_domains"}

        def __init__(self):
            self.commands = []

        def cmd(self, router, command):
            self.commands.append(command)

    for target in ("203.0.113.7", "203.0.113.0/24"):
        fake_manager = FakeManager()
        result = manager.App.apply_target(fake_manager, FakeRouter(), target, "IP")

        assert result == "added"
        assert len(fake_manager.commands) == 1
        assert f'address={target}' in fake_manager.commands[0]


def test_apply_target_fails_closed_when_router_duplicate_check_is_unreadable():
    class FakeRouter:
        def exec(self, command):
            return "router command failed"

    class FakeManager:
        settings = {"address_list": "vpn_domains"}

        def cmd(self, router, command):
            raise AssertionError("Must not add when duplicate check failed")

    with pytest.raises(RuntimeError, match="Не удалось проверить"):
        manager.App.apply_target(FakeManager(), FakeRouter(), "example.com", "Домен")

def test_whatsapp_preset_contains_service_domains_and_all_published_ipv4_entries():
    preset = manager.PRESETS["WhatsApp"]
    domains = [target for target in preset if manager.normalize_target(target)[1] == "Домен"]
    addresses = [target for target in preset if manager.normalize_target(target)[1] != "Домен"]

    assert len(domains) == 90
    assert len(addresses) == 229
    assert {
        "whatsapp.com", "whatsapp.net", "whatsapp.biz", "wa.me", "wl.co",
        "api.whatsapp.com", "web.whatsapp.com", "mmg.whatsapp.com",
        "graph.facebook.com", "lookaside.fbsbx.com",
    }.issubset(set(domains))
    assert "facebook.com" not in domains
    assert "fbcdn.net" not in domains
    assert "instagram.com" not in domains
    assert all(manager.normalize_target(value)[1] in {"IPv4-адрес", "IPv4-сеть"} for value in addresses)
    assert all(int(value.rsplit("/", 1)[1]) >= 31 for value in addresses)
    assert "157.240.0.60/31" in addresses
    assert "163.70.159.60/31" in addresses
    assert "3.33.221.48/32" in addresses

def test_prepare_router_uses_custom_wizard_profile_for_all_policy_rules():
    profile = {
        "route_table": "selected_traffic",
        "address_list": "proxy_destinations",
        "lan_interface": "bridge-home",
        "lan_subnet": "10.44.0.0/24",
        "lan_dns": "10.44.0.1",
        "wg_interface": "wg-egress",
        "wan_interface": "ether1",
    }

    class FakeRouter:
        def exec(self, command, timeout=None):
            if command == "/ip dns print":
                return "allow-remote-requests: yes"
            if "dhcp-server print count-only" in command:
                return "0"
            if "firewall filter print detail" in command:
                return ""
            if "firewall mangle print detail" in command:
                return ""
            if "firewall nat print terse" in command:
                return ""
            if "firewall nat print detail" in command:
                return ""
            raise AssertionError(f"Unexpected RouterOS read command: {command}")

    class FakeQueue:
        def put(self, item):
            pass

    class FakeManager:
        settings = profile

        def __init__(self):
            self.commands = []
            self.route_profiles = []
            self.q = FakeQueue()

        def cmd(self, router, command):
            self.commands.append(command)

        def ensure_vpn_routes(self, router, selected_profile):
            self.route_profiles.append(dict(selected_profile))
            return {"primary": True, "backup": True, "wan_gateway": "192.0.2.1%ether1"}

    fake_manager = FakeManager()
    manager.App.prepare_router(fake_manager, FakeRouter())

    assert fake_manager.route_profiles == [profile]
    joined = "\n".join(fake_manager.commands)
    assert "new-routing-mark=selected_traffic" in joined
    assert "dst-address-list=proxy_destinations" in joined
    assert "in-interface=bridge-home" in joined
    assert "src-address=10.44.0.0/24" in joined
    assert "out-interface=wg-egress" in joined
    assert "out-interface=ether1" in joined
    assert "routing-table=vpn" not in joined
    assert "vpn_domains" not in joined


def test_routeros_counter_parses_packet_and_byte_fields():
    output = ";;; VPN-MANAGER-DOMAIN-ROUTE packets=42 bytes=8192"
    assert manager.routeros_counter(output, "packets") == 42
    assert manager.routeros_counter(output, "bytes") == 8192
    assert manager.routeros_counter(output, "tx") is None


def test_routeros_peer_counters_parse_rx_and_tx():
    assert manager.routeros_peer_counters("rx=1234 tx=5678") == (1234, 5678)


def test_routeros_address_list_contains_exact_ip_and_subnet():
    output = (
        '0 D address=142.251.154.4 list="vpn_domains" comment="created for youtube.com."\n'
        '1 address=203.0.113.0/24 list="vpn_domains"'
    )
    assert manager.routeros_address_list_contains(output, "142.251.154.4")
    assert manager.routeros_address_list_contains(output, "203.0.113.9")
    assert not manager.routeros_address_list_contains(output, "198.51.100.10")


def test_routeros_active_route_requires_active_wireguard_gateway():
    active = (
        '0 As dst-address=0.0.0.0/0 routing-table=vpn gateway=furynet-wg '
        'immediate-gw=furynet-wg'
    )
    inactive = (
        '0 Is dst-address=0.0.0.0/0 routing-table=vpn gateway=furynet-wg '
        'immediate-gw=furynet-wg'
    )
    wan = (
        '0 As dst-address=0.0.0.0/0 routing-table=vpn gateway=192.168.1.1%WAN '
        'immediate-gw=192.168.1.1%WAN'
    )
    assert manager.routeros_active_route_uses_interface(active, "furynet-wg")
    assert not manager.routeros_active_route_uses_interface(inactive, "furynet-wg")
    assert not manager.routeros_active_route_uses_interface(wan, "furynet-wg")
    assert manager.routeros_active_route_uses_interface(wan, "WAN")


def test_routeros_wan_nat_accepts_masquerade_and_static_src_nat_on_wan_ip():
    masquerade = (
        '0 chain=srcnat action=masquerade src-address=192.168.0.0/24 '
        'out-interface=WAN'
    )
    static_nat = (
        '0 chain=srcnat action=src-nat to-addresses=192.168.1.2 '
        'src-address=192.168.0.0/24 out-interface=WAN'
    )
    wan_addresses = ["192.168.1.2/24"]
    assert manager.routeros_wan_nat_mode(
        masquerade, wan_addresses, "192.168.0.0/24", "WAN"
    ) == "masquerade"
    assert manager.routeros_wan_nat_mode(
        static_nat, wan_addresses, "192.168.0.0/24", "WAN"
    ) == "src-nat"
    assert manager.routeros_wan_nat_mode(
        static_nat, ["192.168.1.3/24"], "192.168.0.0/24", "WAN"
    ) is None


def test_routeros_general_wan_input_drop_protects_dns_without_explicit_allow():
    firewall = (
        '0 chain=input action=accept connection-state=established,related '
        'in-interface-list=WAN\n'
        '1 chain=input action=drop in-interface-list=WAN'
    )
    explicit_dns_allow = (
        firewall + '\n2 chain=input action=accept protocol=udp dst-port=53 '
        'in-interface-list=WAN'
    )
    assert manager.routeros_wan_input_drop(firewall, "WAN")
    assert not manager.routeros_wan_dns_accept(firewall, "WAN", "udp")
    assert manager.routeros_wan_dns_accept(explicit_dns_allow, "WAN", "udp")


def test_routeros_counter_parses_tabular_print_stats_output():
    output = (
        "Columns: CHAIN, ACTION, BYTES, PACKETS\n"
        "# CHAIN ACTION BYTES PACKETS\n"
        ";;; VPN-MANAGER-TEMP-SERVICE-TEST\n"
        "1 output mark-routing 240 4"
    )
    assert manager.routeros_counter(output, "packets") == 4
    assert manager.routeros_counter(output, "bytes") == 240


def test_routeros_counter_parses_scaled_peer_counters():
    assert manager.routeros_counter('rx=2.2KiB tx=25.4KiB', 'tx') == 26009


def test_routeros_lan_client_candidates_merge_dhcp_and_arp_and_filter_subnet():
    dhcp = (
        '0 D address=192.168.0.20 mac-address=AA:BB:CC:DD:EE:01 status=bound\n'
        '1 X address=192.168.0.30 mac-address=AA:BB:CC:DD:EE:02 status=waiting\n'
        '2 D address=192.168.1.40 mac-address=AA:BB:CC:DD:EE:03 status=bound'
    )
    arp = (
        '0 D address=192.168.0.20 mac-address=AA:BB:CC:DD:EE:01 interface=bridge status=reachable\n'
        '1 D address=192.168.0.21 mac-address=AA:BB:CC:DD:EE:04 interface=bridge status=reachable\n'
        '2 D address=192.168.0.22 mac-address=AA:BB:CC:DD:EE:05 interface=bridge status=incomplete'
    )
    found = manager.routeros_lan_client_candidates(dhcp, arp, '192.168.0.0/24')
    assert [item['address'] for item in found] == ['192.168.0.20', '192.168.0.21']
    assert found[0]['sources'] == ['ARP', 'DHCP']


def test_routeros_ping_received_parses_success_and_total_loss():
    assert manager.routeros_ping_received('sent=3 received=2 packet-loss=33%') == 2
    assert manager.routeros_ping_received('sent=3 received=0 packet-loss=100%') == 0
    assert manager.routeros_ping_received('packet-loss=50%') == 1


def test_routeros_connection_reply_seen_from_conntrack_flags():
    assert manager.routeros_connection_reply_seen(
        "0 S C protocol=tcp src-address=192.0.2.2 dst-address=142.251.155.4 dst-port=443"
    ) is True
    assert manager.routeros_connection_reply_seen(
        "0 C protocol=tcp src-address=192.0.2.2 dst-address=142.251.155.4 dst-port=443"
    ) is False
    assert manager.routeros_connection_reply_seen("no entries") is None
