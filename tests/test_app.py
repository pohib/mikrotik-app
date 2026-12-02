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
    assert not manager.is_legacy_managed_vpn_default(rows, "another-wg")


def test_foreign_or_ambiguous_vpn_default_routes_are_not_recognized_as_legacy():
    foreign = manager.parse_terse(
        '0 As comment="manual route" dst-address=0.0.0.0/0 '
        'routing-table=vpn gateway=furynet-wg distance=1'
    )
    wrong_gateway = manager.parse_terse(
        '0 As comment="FuryNet default route" dst-address=0.0.0.0/0 '
        'routing-table=vpn gateway=ether1 distance=1'
    )
    multiple = manager.parse_terse(
        '0 As comment="FuryNet default route" dst-address=0.0.0.0/0 gateway=furynet-wg\n'
        '1 As comment="manual route" dst-address=0.0.0.0/0 gateway=ether1'
    )
    assert not manager.is_legacy_managed_vpn_default(foreign, "furynet-wg")
    assert not manager.is_legacy_managed_vpn_default(wrong_gateway, "furynet-wg")
    assert not manager.is_legacy_managed_vpn_default(multiple, "furynet-wg")


def test_ip_scan_parser_extracts_ip_mac_latency_and_name():
    rows = manager.App.parse_ip_scan(None, "192.0.2.15 AA:BB:CC:DD:EE:FF 1.4ms laptop\ninvalid row")
    assert rows == [{
        "ip": "192.0.2.15",
        "mac": "AA:BB:CC:DD:EE:FF",
        "response": "1.4ms",
        "scan_name": "laptop",
    }]


def test_backdrop_switches_real_canvas_theme(qt_app):
    backdrop = manager.Backdrop()
    backdrop.set_theme("light")
    assert backdrop.theme == "light"
    backdrop.set_theme("dark")
    assert backdrop.theme == "dark"
    backdrop.set_theme("not-a-theme")
    assert backdrop.theme == "default"


def test_scrollbars_use_custom_antialiased_painter(qt_app):
    qt_app.setStyle(manager.RoundedScrollBarStyle())
    scrollbar = QScrollBar(Qt.Orientation.Vertical)
    scrollbar.setRange(0, 100)
    scrollbar.setPageStep(20)
    scrollbar.resize(18, 140)
    scrollbar.show()
    qt_app.processEvents()
    image = manager.QPixmap(scrollbar.size())
    image.fill(manager.Qt.GlobalColor.transparent)
    painter = manager.QPainter(image)
    try:
        scrollbar.render(painter, manager.QPoint())
    finally:
        painter.end()

    option = manager.QStyleOptionSlider()
    scrollbar.initStyleOption(option)
    slider_rect = qt_app.style().subControlRect(
        manager.QStyle.ComplexControl.CC_ScrollBar,
        option,
        manager.QStyle.SubControl.SC_ScrollBarSlider,
        scrollbar,
    )
    rendered = image.toImage()
    # The handle center is painted, while its rounded top-left corner remains the track color.
    assert not slider_rect.isEmpty()
    assert rendered.pixelColor(9, slider_rect.top() + 1) != rendered.pixelColor(4, slider_rect.top() + 1)
    assert rendered.pixelColor(9, 70) != rendered.pixelColor(0, 0)
    scrollbar.close()


def test_scrollbars_follow_selected_application_theme(qt_app):
    qt_app.setStyle(manager.RoundedScrollBarStyle())
    window = manager.App()
    try:
        for theme in ("default", "dark", "light"):
            window.settings["ui_theme"] = theme
            window.apply_visual_preferences()
            assert qt_app.property("scrollbar_theme") == theme
            assert isinstance(qt_app.style(), manager.RoundedScrollBarStyle)
            assert "QScrollBar:" not in window.styleSheet()
    finally:
        window._allow_close = True
        window.close()


def test_terminal_output_colors_do_not_leak_into_next_command(qt_app):
    window = manager.App()
    try:
        window.terminal_output.clear()
        window.append_terminal_text("[12:00:00] $ /system resource print", "#c9d7e8")
        window.append_terminal_text("uptime: 1d", "#4ade80")

        success_cursor = window.terminal_output.document().find("uptime: 1d")
        assert success_cursor.charFormat().foreground().color().name() == "#4ade80"
        assert window.terminal_output.textCursor().charFormat().foreground().color().name() == "#c9d7e8"

        window.append_terminal_text("[12:00:01] $ /wrong-command", "#c9d7e8")
        command_cursor = window.terminal_output.document().find("/wrong-command")
        assert command_cursor.charFormat().foreground().color().name() == "#c9d7e8"

        window.append_terminal_text("ОШИБКА: expected end of command", "#fb7185")
        error_cursor = window.terminal_output.document().find("ОШИБКА:")
        assert error_cursor.charFormat().foreground().color().name() == "#fb7185"
        assert window.terminal_output.textCursor().charFormat().foreground().color().name() == "#c9d7e8"
    finally:
        window._allow_close = True
        window.close()


def test_application_theme_and_general_settings_smoke(qt_app):
    window = manager.App()
    try:
        window.settings["ui_theme"] = "light"
        window.apply_visual_preferences()
        assert window.centralWidget().theme == "light"
        assert "#202938" in window.styleSheet()
        assert window.findChild(QPushButton, "clear_lan_history_btn") is not None
        window.settings["ui_theme"] = "dark"
        window.apply_visual_preferences()
        assert window.centralWidget().theme == "dark"
    finally:
        window._allow_close = True
        window.close()



def test_lan_map_nodes_are_selectable_and_show_details(qt_app):
    window = manager.App()
    records = [
        {
            "mac": "AA:BB:CC:DD:EE:01", "ip": "192.0.2.10", "hostname": "workstation",
            "interface": "bridge-LAN", "vendor": "Intel", "sources": ["IP Scan", "ARP"],
            "state": "online", "last_seen": "2026-11-16 12:00:00", "kind": "endpoint",
        },
        {
            "mac": "AA:BB:CC:DD:EE:02", "ip": "192.0.2.20", "hostname": "nas",
            "interface": "bridge-LAN", "vendor": "QNAP", "sources": ["DHCP"],
            "state": "new", "last_seen": "2026-11-16 12:00:00", "kind": "endpoint",
        },
    ]
    current = {row["mac"]: row for row in records}
    try:
        window.render_lan_map(records, current, 1, 0)
        node = next(
            item for item in window.lan_map_scene.items()
            if isinstance(item.data(0), dict) and item.data(0).get("ip") == "192.0.2.10"
        )
        assert node.flags() & manager.QGraphicsItem.GraphicsItemFlag.ItemIsSelectable
        node.setSelected(True)
        assert "192.0.2.10" in window.lan_map_details.text()
        assert "AA:BB:CC:DD:EE:01" in window.lan_map_details.text()

        window.lan_map_search.setText("192.0.2.20")
        visible = [
            item.data(0).get("ip") for item in window.lan_map_scene.items()
            if isinstance(item.data(0), dict) and item.data(0).get("ip")
        ]
        assert visible == ["192.0.2.20"]
        assert len(window._lan_map_records) == 2
    finally:
        window._allow_close = True
        window.close()



def test_default_topology_canvas_uses_dark_background(qt_app):
    window = manager.App()
    try:
        window.settings["ui_theme"] = "default"
        window.render_lan_map([], {}, 0, 0)
        assert window.lan_map_scene.backgroundBrush().color().name() == "#0b1220"
        assert window.lan_map_view.backgroundBrush().color().name() == "#0b1220"
        assert window.lan_map_view.viewport().palette().color(
            manager.QPalette.ColorRole.Base
        ).name() == "#0b1220"
    finally:
        window._allow_close = True
        window.close()


def test_detached_topology_window_shares_scene_and_selection(qt_app):
    window = manager.App()
    try:
        record = {
            "mac": "AA:BB:CC:DD:EE:10", "ip": "192.0.2.30", "hostname": "detached-test",
            "interface": "bridge-LAN", "vendor": "Test vendor", "sources": ["IP Scan"],
            "state": "online", "kind": "endpoint",
        }
        window.settings["ui_theme"] = "default"
        window.render_lan_map([record], {record["mac"]: record}, 0, 0)
        window.open_lan_map_window()
        assert window._lan_map_detached_view.scene() is window.lan_map_scene
        assert window._lan_map_detached_view.backgroundBrush().color().name() == "#0b1220"
        assert window._lan_map_detached_view.viewport().palette().color(
            manager.QPalette.ColorRole.Base
        ).name() == "#0b1220"
        node = next(
            item for item in window.lan_map_scene.items()
            if isinstance(item.data(0), dict) and item.data(0).get("ip") == "192.0.2.30"
        )
        node.setSelected(True)
        assert "192.0.2.30" in window._lan_map_detached_details.text()
        window._lan_map_window.close()
        assert window._lan_map_window is None
    finally:
        if window._lan_map_window is not None:
            window._lan_map_window.close()
        window._allow_close = True
        window.close()


def test_message_box_chrome_rebuilds_grid_without_stale_items(qt_app):
    box = manager.QtMessageBox(
        manager.QtMessageBox.Icon.Question,
        "Test",
        "Close application?",
        manager.QtMessageBox.StandardButton.Yes | manager.QtMessageBox.StandardButton.No,
    )
    layout = box.layout()
    manager.add_dialog_chrome(box, layout, "Test")
    assert box.layout().count() >= 2
    assert box.findChild(manager.QLabel, "DialogHeading") is not None
    box.close()


def test_settings_button_is_pinned_below_sidebar_navigation(qt_app):
    window = manager.App()
    try:
        assert window.nav.item(7).isHidden()
        assert window.settings_nav_button.parentWidget() is window.nav.parentWidget()
        window.settings_nav_button.click()
        assert window.stack.currentIndex() == 7
        assert window.settings_nav_button.isChecked()
        window.nav.setCurrentRow(2)
        assert window.stack.currentIndex() == 2
        assert not window.settings_nav_button.isChecked()
    finally:
        window._allow_close = True
        window.close()


def test_custom_title_buttons_have_compact_dimensions(qt_app):
    window = manager.App()
    try:
        buttons = window.title_bar.findChildren(QPushButton)
        assert len(buttons) == 3
        assert all(button.width() == 32 and button.height() == 24 for button in buttons)
    finally:
        window._allow_close = True
        window.close()


def test_network_map_view_uses_incremental_updates_and_cached_background(qt_app):
    view = manager.NetworkMapView()
    try:
        assert view.viewportUpdateMode() == manager.QGraphicsView.ViewportUpdateMode.BoundingRectViewportUpdate
        assert view.cacheMode() & manager.QGraphicsView.CacheModeFlag.CacheBackground
    finally:
        view.close()


def test_network_map_fit_uses_explicit_scene_rect(qt_app):
    scene = manager.QGraphicsScene()
    scene.setSceneRect(0, 0, 1200, 800)
    scene.addRect(0, 0, 10, 10)
    view = manager.NetworkMapView()
    try:
        view.setScene(scene)
        view.fit_map()
        assert view.transform().m11() > 0
    finally:
        view.close()



def test_discord_and_cloudflare_vpn_presets_cover_service_endpoints():
    discord = manager.PRESETS["Discord"]
    cloudflare = manager.PRESETS["Cloudflare"]

    assert {
        "discord.com", "discord.gg", "discordapp.com", "discordapp.net",
        "discord.media", "discordcdn.com", "discordstatus.com",
    }.issubset(set(discord))
    assert {
        "cloudflare.com", "cloudflare-dns.com", "security.cloudflare-dns.com",
        "family.cloudflare-dns.com", "one.one.one.one", "workers.dev",
        "pages.dev", "trycloudflare.com",
    }.issubset(set(cloudflare))


@pytest.mark.parametrize(
    "address",
    ["1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3"],
)
def test_cloudflare_dns_resolver_ips_are_valid_vpn_targets(address):
    assert manager.normalize_target(address) == (f"{address}/32", "IPv4-адрес")


def test_cloudflare_preset_does_not_route_shared_cloudflare_cdn_ranges():
    cloudflare = manager.PRESETS["Cloudflare"]
    assert not any("/" in target for target in cloudflare)

def test_apply_targets_requires_explicit_selection_and_does_not_apply_catalog(qt_app, monkeypatch):
    window = manager.App()
    notices = []
    monkeypatch.setattr(manager.QMessageBox, "information", lambda *args: notices.append(args))
    try:
        window.targets = [("whatsapp.com", "Домен"), ("cloudflare.com", "Домен")]
        window.target_table.clear()
        group = manager.QTreeWidgetItem(["Группа"])
        group.setData(0, Qt.ItemDataRole.UserRole, ("group", "Тест"))
        window.target_table.addTopLevelItem(group)
        first = manager.QTreeWidgetItem(["whatsapp.com"])
        first.setData(0, Qt.ItemDataRole.UserRole, "whatsapp.com")
        first.setData(0, Qt.ItemDataRole.UserRole + 1, "Домен")
        group.addChild(first)

        # No checked/selected rows must not enqueue the full local target catalogue.
        window.stage_apply_targets()
        assert window.pending_actions == []
        assert notices

        # A checked row applies only that row, not every item in self.targets.
        first.setCheckState(0, Qt.CheckState.Checked)
        window.stage_apply_targets()
        assert len(window.pending_actions) == 1
        action = window.pending_actions[0]
        assert action["kind"] == "apply_targets"
        assert action["targets"] == [("whatsapp.com", "Домен")]
        assert "1" in action["title"]
    finally:
        window._allow_close = True
        window.close()


def test_terminal_clear_button_clears_only_visible_output(qt_app):
    window = manager.App()
    try:
        window.append_terminal_text("previous command output", "#4ade80")
        window.terminal_history = ["/system resource print"]
        window.log_lines.append("persistent operation log entry")

        clear_button = window.findChild(QPushButton, "ClearTerminalButton")
        assert clear_button is not None
        assert clear_button.text() == "Очистить терминал"
        clear_button.click()

        assert window.terminal_output.toPlainText() == ""
        assert window.terminal_history == ["/system resource print"]
        assert "persistent operation log entry" in window.log_lines
    finally:
        window._allow_close = True
        window.close()

