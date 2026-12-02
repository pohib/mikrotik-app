
def find_legacy_managed_vpn_default(rows):
    """Return the app's previous single-route VPN default, without assuming its interface name."""
    defaults = [row for row in rows if row["f"].get("dst-address") == "0.0.0.0/0"]
    if len(defaults) != 1:
        return None
    route = defaults[0]["f"]
    if route.get("comment") not in {"VPN-MANAGER-DEFAULT", "FuryNet default route"}:
        return None
    gateway = route.get("gateway", "")
    if not gateway or "@" in gateway:
        return None
    return route


def is_legacy_managed_vpn_default(rows, wg_interface):
    """Recognize the legacy managed route only when it uses the selected WireGuard interface."""
    route = find_legacy_managed_vpn_default(rows)
    return bool(route and route.get("gateway") == wg_interface)


def select_unique_interface(candidates, preferred=""):
    """Select an interface deterministically; never guess when discovery is ambiguous."""
    names = sorted({str(name).strip() for name in candidates if str(name).strip()}, key=str.casefold)
    if preferred and preferred in names:
        return preferred
    return names[0] if len(names) == 1 else ""


def discover_routing_interfaces(route_rows, wireguard_rows, preferred_wan="", preferred_wg=""):
    """Resolve WAN from active main defaults and WG from actual RouterOS interfaces."""
    wan_candidates = []
    for row in route_rows:
        fields = row.get("f", {})
        flags = row.get("flags", set())
        # Only an active main-table default route can identify the current WAN.
        # Disabled and inactive routes are retained by RouterOS print output but
        # must never win automatic interface discovery.
        if "A" not in flags or "I" in flags or "X" in flags:
            continue
        gateway = fields.get("immediate-gw", "")
        if "%" in gateway:
            candidate = gateway.rsplit("%", 1)[-1]
        elif gateway and re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", gateway):
            candidate = gateway
        else:
            continue
        if re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", candidate):
            wan_candidates.append(candidate)
    # A configured WireGuard interface is a valid candidate even when its peer
    # is offline; disabled interfaces (X) are not.
    wg_candidates = [
        row.get("f", {}).get("name", "")
        for row in wireguard_rows
        if "X" not in row.get("flags", set())
    ]
    return {
        "wan_interface": select_unique_interface(wan_candidates, preferred_wan),
        "wg_interface": select_unique_interface(wg_candidates, preferred_wg),
        "wan_candidates": sorted(set(wan_candidates), key=str.casefold),
        "wg_candidates": sorted({x for x in wg_candidates if x}, key=str.casefold),
    }


def parse_terse(text):
    """Разбор вывода RouterOS `print terse`: список {'flags': set, 'f': dict}."""
    items = []
    for line in text.splitlines():
        line = line.strip()
        if not line or not line[0].isdigit():