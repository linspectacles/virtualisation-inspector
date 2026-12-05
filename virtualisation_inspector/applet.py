#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# LinSpectacles - Virtualisation Inspector
# Copyright (C) 2026 brunonlinespace
# GPL-3.0-or-later

APPLET_ID = "linspectacles-virtualisation-inspector"
APPLET_NAME = "Virtualisation Inspector"
APPLET_VERSION = "0.0.5"
APPLET_AUTHOR = "brunonlinespace"
APPLET_EDITOR = "brunonlinespace"

from pathlib import Path
import threading

from PyQt6.QtCore import Qt, QSettings, QThread, QUrl, pyqtSignal
from PyQt6.QtGui import QColor, QKeySequence, QPixmap, QShortcut, QTextCharFormat, QTextCursor
from PyQt6.QtWidgets import (
    QAbstractItemView, QCheckBox, QComboBox, QDialog, QDialogButtonBox,
    QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMessageBox, QPushButton,
    QTableWidget, QTableWidgetItem, QTabWidget, QTextEdit, QVBoxLayout, QWidget,
)
from . import collector
from ._support import (
    BaseInspectorTab, ColumnVisibilityController, MetadataHighlighter,
    NumericTableWidgetItem, apply_metadata_font, export_records_dialog, metadata_font_qss,
)

VIEWS = ("Host Capabilities", "Connections", "Virtual Machines", "Guest Environment")
COLUMNS = {
    "Host Capabilities": [("name", "Capability", 210, "left"), ("state", "State", 145, "left"),
                          ("source", "Source", 220, "left"), ("detail", "Detail", 350, "left")],
    "Connections": [("connection", "Connection", 210, "left"), ("backend", "Backend", 170, "left"),
                    ("scope", "Scope", 130, "left"), ("access", "Access", 180, "left"),
                    ("domains", "Domains", 100, "right")],
    "Virtual Machines": [("name", "Name", 200, "left"), ("state", "State", 130, "left"),
                         ("vcpus", "vCPUs", 90, "right"), ("memory", "Memory", 130, "right"),
                         ("connection", "Connection", 190, "left"), ("uuid", "UUID", 270, "left")],
    "Guest Environment": [("name", "Signal", 200, "left"), ("state", "Result", 145, "left"),
                          ("source", "Source", 245, "left"), ("detail", "Detail", 340, "left")],
}
TOTAL_LABELS = {"Host Capabilities": "Total Capabilities", "Connections": "Total Connections",
                "Virtual Machines": "Total Virtual Machines", "Guest Environment": "Total Guest Signals"}
DEVICE_COLUMNS = {
    "Disks": [("target", "Target", 120), ("kind", "Device Type", 120), ("bus", "Bus", 80),
              ("source", "Source", 300), ("format", "Format", 90), ("read_only", "Configured Read-only", 155)],
    "Network Interfaces": [("interface", "Interface", 90), ("kind", "Type", 95), ("mac", "MAC", 160),
                           ("source", "Source Network/Bridge", 220), ("model", "Model", 105), ("target", "Target", 100)],
    "Other Devices": [("kind", "Kind", 110), ("model", "Model/Type", 160),
                      ("source", "Address/Source", 250), ("detail", "Detail", 260)],
    "Snapshots": [("name", "Name", 180), ("state", "State/Type", 160),
                  ("parent", "Parent", 160), ("created", "Created", 220)],
}

# QThread objects must outlive their native threads, even if their UI widget
# is closed. No daemon or periodic worker is created.
_LIVE_SCANS = set()


class LibvirtScanThread(QThread):
    result_ready = pyqtSignal(object)

    def __init__(self):
        super().__init__()
        self.cancel = threading.Event()
        _LIVE_SCANS.add(self)
        self.finished.connect(lambda: _LIVE_SCANS.discard(self))

    def run(self):
        try:
            result = collector.scan_connections(self.cancel)
        except Exception as exc:
            result = {"error": str(exc), "cancelled": self.cancel.is_set()}
        if not self.cancel.is_set():
            self.result_ready.emit(result)


class GuestScanThread(QThread):
    """Run explicit guest detection off Qt's UI thread; no resident monitor."""
    result_ready = pyqtSignal(object)

    def __init__(self):
        super().__init__()
        self.cancel = threading.Event()
        _LIVE_SCANS.add(self)
        self.finished.connect(lambda: _LIVE_SCANS.discard(self))

    def run(self):
        try:
            result = {"rows": collector.guest_environment()}
        except Exception as exc:
            result = {"error": str(exc)}
        if not self.cancel.is_set():
            self.result_ready.emit(result)


class VMDevicesDialog(QDialog):
    """Offline child-table viewer: opening this dialog does not query libvirt."""

    def __init__(self, record, metadata_font=None, parent=None):
        super().__init__(parent)
        self.setWindowTitle(f"Devices — {record.get('name', 'Virtual Machine')}")
        self.resize(920, 620)
        layout = QVBoxLayout(self)
        title = QLabel(f"Reported virtual devices and snapshots — {record.get('name', '')}")
        f = title.font()
        f.setBold(True)
        f.setPointSize(max(f.pointSize(), 11))
        title.setFont(f)
        layout.addWidget(title)
        note = QLabel("Read-only cached configuration. No disks, guests or live device interfaces are opened. "
                      f"Source: {record.get('connection', 'Not reported')} · "
                      f"Configuration: {record.get('config_kind', 'Not reported')}")
        note.setWordWrap(True)
        if metadata_font is not None:
            note.setFont(metadata_font)
        layout.addWidget(note)
        tabs = QTabWidget()
        devices = record.get("_devices") or {}
        for tab_name, columns in DEVICE_COLUMNS.items():
            page = QWidget()
            page_layout = QVBoxLayout(page)
            search = QLineEdit()
            search.setPlaceholderText(f"Filter {tab_name.lower()}...")
            search.setMaximumWidth(280)
            if metadata_font is not None:
                search.setFont(metadata_font)
            page_layout.addWidget(search)
            source_rows = devices.get(tab_name)
            available = source_rows is not None
            source_rows = source_rows if available else []
            table = QTableWidget(0, len(columns))
            table.setHorizontalHeaderLabels([col[1] for col in columns])
            table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
            table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
            table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
            table.setAlternatingRowColors(True)
            if metadata_font is not None:
                table.setFont(metadata_font)
            table.verticalHeader().setVisible(False)
            for index, (_key, _label, width) in enumerate(columns):
                table.setColumnWidth(index, width)
                table.horizontalHeader().setSectionResizeMode(index, QHeaderView.ResizeMode.Interactive)
            table.horizontalHeader().setSectionResizeMode(len(columns) - 1, QHeaderView.ResizeMode.Stretch)
            page_layout.addWidget(table, 1)
            status = QLabel("")
            if metadata_font is not None:
                status.setFont(metadata_font)
            page_layout.addWidget(status)

            def update(query, *, src=source_rows, tbl=table, cols=columns, status_label=status, kind=tab_name, acquired=available):
                needle = str(query).strip().lower()
                rows = [r for r in src if not needle or any(needle in str(v).lower() for v in r.values())]
                tbl.setRowCount(len(rows))
                for ri, row in enumerate(rows):
                    for ci, (field, _display, _width) in enumerate(cols):
                        tbl.setItem(ri, ci, QTableWidgetItem(str(row.get(field, ""))))
                count_info = (record.get("_device_counts") or {}).get(kind)
                if kind == "Snapshots":
                    count_info = record.get("_snapshot_listed_count")
                count_note = (f"{len(src)} entries shown of {count_info} listed; "
                              f"{record.get('_snapshot_detailed_count', 0)} successfully detailed"
                              if kind == "Snapshots" and count_info is not None else
                              f"{len(src)} shown of {count_info} reported" if count_info is not None and count_info > len(src) else
                              f"{len(src)} reported item(s)")
                msg = ((f"(Showing {len(rows)} of {len(src)} items) — {count_note}" if needle else count_note)
                       if acquired else "Unavailable — source inventory was not acquired.")
                if kind == "Snapshots":
                    msg += "  " + record.get("_snapshot_status", "Not scanned")
                else:
                    limit_notes = record.get("_device_limit_notes") or []
                    if limit_notes:
                        msg += "  Partial: " + "; ".join(limit_notes)
                    if not acquired:
                        msg += "  " + record.get("_xml_status", "XML unavailable")
                status_label.setText(msg)
            search.textChanged.connect(update)
            update("")
            tabs.addTab(page, tab_name)
        layout.addWidget(tabs, 1)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        buttons.accepted.connect(self.accept)
        layout.addWidget(buttons)


class VirtualisationOptionsDialog(QDialog):
    """Standard LinSpectacles Options surface for this applet."""

    def __init__(self, owner):
        super().__init__(owner)
        self.owner = owner
        self.setWindowTitle("Options — Virtualisation Inspector")
        self.resize(980, 720)
        root = QVBoxLayout(self)
        tabs = QTabWidget()
        root.addWidget(tabs, 1)

        appearance = QWidget()
        al = QVBoxLayout(appearance)
        al.setContentsMargins(12, 12, 12, 12)
        al.setSpacing(10)
        heading = QLabel("Metadata display")
        font = heading.font()
        font.setBold(True)
        heading.setFont(font)
        al.addWidget(heading)
        note = QLabel("Choose how the inventory and Metadata Details panes are arranged. "
                      "This Virtualisation Inspector setting is remembered.")
        note.setWordWrap(True)
        al.addWidget(note)
        orient = QHBoxLayout()
        orient.addWidget(QLabel("Record details layout:"))
        self.layout_combo = QComboBox()
        self.layout_combo.addItems(["Horizontal", "Vertical"])
        self.layout_combo.setCurrentText("Vertical" if owner.details_orientation == "vertical" else "Horizontal")
        self.layout_combo.currentTextChanged.connect(lambda value: owner.set_details_orientation(value.lower()))
        orient.addWidget(self.layout_combo)
        orient.addStretch(1)
        al.addLayout(orient)
        panel = QCheckBox("Show Metadata Details panel (F3)")
        panel.setChecked(owner.metadata_panel_visible)
        panel.toggled.connect(owner.set_metadata_panel_visible)
        al.addWidget(panel)
        shortcuts = QLabel("F3 hides/restores Metadata Details. Shift+F5 refreshes Host Capabilities or scans the selected inventory. "
                           "Ctrl+L toggles Horizontal/Vertical layout. Ctrl+/ opens Options. "
                           "F4 opens Devices for a selected VM. Ctrl+1–4 selects the respective inventory view.")
        shortcuts.setWordWrap(True)
        al.addWidget(shortcuts)
        al.addStretch(1)
        tabs.addTab(appearance, "Appearance")

        sources = QWidget()
        sl = QVBoxLayout(sources)
        sl.setContentsMargins(12, 12, 12, 12)
        sl.setSpacing(10)
        sources_heading = QLabel("Data Sources")
        font = sources_heading.font()
        font.setBold(True)
        font.setPointSize(max(font.pointSize(), 11))
        sources_heading.setFont(font)
        sl.addWidget(sources_heading)
        source_note = QLabel("Read-only local Linux and libvirt interfaces used by this inspector.")
        source_note.setWordWrap(True)
        sl.addWidget(source_note)
        source_text = QTextEdit()
        source_text.setReadOnly(True)
        source_text.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth)
        source_text.setFont(owner._metadata_font)
        source_text.document().setDefaultFont(owner._metadata_font)
        source_text.setCurrentFont(owner._metadata_font)
        source_text.setStyleSheet("QTextEdit { " + metadata_font_qss(owner._metadata_font) +
                                  " background-color: #151719; color: #dcdcdc; border: 1px solid #333333; }")
        key_format = QTextCharFormat()
        key_format.setForeground(QColor("#9cdcfe"))
        key_format.setFontWeight(600)
        val_format = QTextCharFormat()
        val_format.setForeground(QColor("#dcdcdc"))
        cursor = source_text.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        for line in owner.sources_text().splitlines():
            cursor.insertText(line + "\n", key_format if line and not line[:1].isspace() else val_format)
        source_text.setTextCursor(cursor)
        source_text.moveCursor(QTextCursor.MoveOperation.Start)
        sl.addWidget(source_text, 1)
        tabs.addTab(sources, "Sources")

        export = QWidget()
        el = QVBoxLayout(export)
        el.setContentsMargins(12, 12, 12, 12)
        el.setSpacing(10)
        eh = QLabel("Export details")
        f = eh.font()
        f.setBold(True)
        eh.setFont(f)
        el.addWidget(eh)
        en = QLabel("Select optional inventory fields to export. Acquisition quality and source provenance are always included. No refresh is performed.")
        en.setWordWrap(True)
        el.addWidget(en)
        self.checks = []
        for column_id, label, _width, _align in owner.columns:
            cb = QCheckBox(label)
            cb.setChecked(True)
            self.checks.append((cb, column_id, label))
            el.addWidget(cb)
        self.metadata_check = QCheckBox("Metadata Details")
        self.metadata_check.setChecked(False)
        el.addWidget(self.metadata_check)
        el.addStretch(1)
        row = QHBoxLayout()
        row.addStretch(1)
        btn = QPushButton("Export...")
        btn.clicked.connect(self._export_selected)
        row.addWidget(btn)
        el.addLayout(row)
        tabs.addTab(export, "Export")

        about = QWidget()
        ab = QVBoxLayout(about)
        ab.setContentsMargins(24, 20, 24, 18)
        ab.setSpacing(8)
        icon_label = QLabel()
        icon_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon_label.setFixedSize(112, 112)
        icon_file = Path(__file__).resolve().parent / "icon.png"
        if icon_file.exists():
            pm = QPixmap(str(icon_file))
            if not pm.isNull():
                icon_label.setPixmap(pm.scaled(112, 112, Qt.AspectRatioMode.KeepAspectRatio,
                                               Qt.TransformationMode.SmoothTransformation))
        ab.addWidget(icon_label, alignment=Qt.AlignmentFlag.AlignHCenter)
        for value in ("<h2 style='margin:0'>Virtualisation Inspector</h2>",
                      f"Version {APPLET_VERSION}", "<b>Expose. Explore. Explain.</b>"):
            lbl = QLabel(value)
            lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            ab.addWidget(lbl)
        desc = QLabel("A read-only LinSpectacles applet for Linux virtualisation host capabilities, "
                      "local libvirt connections, managed virtual machines and the current guest environment.")
        desc.setAlignment(Qt.AlignmentFlag.AlignCenter)
        desc.setWordWrap(True)
        ab.addWidget(desc)
        detail = QLabel("<b>Build:</b> Standalone LinSpectacles applet<br>"
                        "<b>Organisation ID:</b> <a href='https://github.com/linspectacles/'>linspectacles</a><br>"
                        f"<b>Applet ID:</b> {APPLET_ID}")
        detail.setWordWrap(True)
        detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextBrowserInteraction |
                                       Qt.TextInteractionFlag.TextSelectableByMouse)
        detail.setOpenExternalLinks(True)
        detail.setAlignment(Qt.AlignmentFlag.AlignCenter)
        ab.addWidget(detail)
        copyright_note = QLabel("Copyright © 2026 <a href='https://github.com/brunonlinespace'>brunonlinespace</a>")
        copyright_note.setOpenExternalLinks(True)
        copyright_note.setAlignment(Qt.AlignmentFlag.AlignCenter)
        ab.addWidget(copyright_note)
        license_note = QLabel("Licensed under GNU GPLv3 or later.")
        license_note.setAlignment(Qt.AlignmentFlag.AlignCenter)
        ab.addWidget(license_note)
        package_root = Path(__file__).resolve().parent.parent
        links = QLabel(f"<a href='{QUrl.fromLocalFile(str(package_root / 'README.md')).toString()}'>README</a> "
                       "&nbsp;·&nbsp; "
                       f"<a href='{QUrl.fromLocalFile(str(package_root / 'LICENSE')).toString()}'>License</a> "
                       "&nbsp;·&nbsp; "
                       "<a href='https://github.com/linspectacles/virtualisation-inspector'>Repository</a>")
        links.setOpenExternalLinks(True)
        links.setAlignment(Qt.AlignmentFlag.AlignCenter)
        ab.addWidget(links)
        ab.addStretch(1)
        tabs.addTab(about, "About")

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        root.addWidget(buttons)

    def _export_selected(self):
        cols = [(field, label, 160, "left") for check, field, label in self.checks if check.isChecked()]
        if self.metadata_check.isChecked():
            cols.append(("metadata_details", "Metadata Details", 520, "left"))
        if not cols:
            QMessageBox.information(self, "Export", "Select at least one detail to export.")
            return
        self.owner.export_selected(cols, self.metadata_check.isChecked(), self)


class VirtualisationTab(BaseInspectorTab):
    NUMERIC_COLUMNS = {"vcpus", "domains"}

    def __init__(self, parent=None):
        self._prefs = QSettings("brunonlinespace", "Virtualisation Inspector")
        self._datasets = {view: [] for view in VIEWS}
        self._states = {view: "Not scanned" for view in VIEWS}
        self._times = {view: "" for view in VIEWS}
        self._sort_orders = {view: (COLUMNS[view][0][0], False) for view in VIEWS}
        self._scan_worker = None
        self._closed = False
        self._host_column_visibility_callback = None
        super().__init__(TOTAL_LABELS[VIEWS[0]], COLUMNS[VIEWS[0]], VIEWS, parent)
        self.export_title = APPLET_NAME
        # View selector belongs on the main top-right row, before specialist
        # action buttons. Keep the inherited
        # controls and their state; only reposition them out of Search.
        self.view_label = self.category_label
        self.view_combo = self.category_dropdown
        filter_layout = self.layout().itemAt(1).layout()
        filter_layout.removeWidget(self.view_label)
        filter_layout.removeWidget(self.view_combo)
        self.view_label.setText("View:")
        refresh_index = self.dash_layout.indexOf(self.refresh_btn)
        self.dash_layout.insertWidget(refresh_index, self.view_label)
        self.dash_layout.insertWidget(refresh_index + 1, self.view_combo)
        self.search_entry.setPlaceholderText("Search the current view...")
        try:
            self.category_dropdown.currentTextChanged.disconnect(self.filter_modules)
        except TypeError:
            pass
        self.category_dropdown.currentTextChanged.connect(self._switch_view)

        self.devices_btn = QPushButton("Devices...")
        self.devices_btn.setToolTip("Inspect cached virtual disks, NICs, devices and snapshot metadata for the selected VM.")
        self.devices_btn.setEnabled(False)
        self.devices_btn.clicked.connect(self.show_devices)
        self.dash_layout.insertWidget(self.dash_layout.indexOf(self.refresh_btn), self.devices_btn)
        self.devices_btn.hide()

        self.export_btn.setText("Options...")
        try:
            self.export_btn.clicked.disconnect()
        except TypeError:
            pass
        self.export_btn.clicked.connect(self.show_options)
        self.export_btn.setEnabled(True)

        self.details_orientation = "horizontal"
        self.metadata_panel_visible = True
        self._load_presentation()
        self._shortcuts = []
        self._install_shortcuts()
        self._configure_columns(VIEWS[0])
        self._initial_host_snapshot()
        self._update_acquisition_button()

    def _load_presentation(self):
        orientation = str(self._prefs.value("details_orientation", "horizontal") or "horizontal").lower()
        self.set_details_orientation(orientation, persist=False)
        vis = self._prefs.value("metadata_panel_visible", True)
        if isinstance(vis, str):
            vis = vis.lower().strip() not in {"false", "0", "off", "no"}
        self.set_metadata_panel_visible(bool(vis), persist=False)

    def set_details_orientation(self, orientation, *, persist=True):
        orientation = str(orientation or "horizontal").lower()
        if orientation not in {"vertical", "horizontal"}:
            orientation = "horizontal"
        self.details_orientation = orientation
        panel = self.splitter.widget(1)
        detail_layout = panel.layout() if panel else None
        if orientation == "vertical":
            self.splitter.setOrientation(Qt.Orientation.Vertical)
            if detail_layout:
                detail_layout.setContentsMargins(0, 8, 0, 0)
            self.splitter.setSizes([430, 330])
        else:
            self.splitter.setOrientation(Qt.Orientation.Horizontal)
            if detail_layout:
                detail_layout.setContentsMargins(8, 0, 0, 0)
            self.splitter.setSizes([480, 700])
        if persist:
            self._prefs.setValue("details_orientation", orientation)
            self._prefs.sync()

    def toggle_details_orientation(self):
        self.set_details_orientation("vertical" if self.details_orientation == "horizontal" else "horizontal")

    def set_metadata_panel_visible(self, visible, *, persist=True):
        self.metadata_panel_visible = bool(visible)
        panel = self.splitter.widget(1)
        if panel:
            panel.setVisible(self.metadata_panel_visible)
        if self.metadata_panel_visible:
            self.set_details_orientation(self.details_orientation, persist=False)
        if persist:
            self._prefs.setValue("metadata_panel_visible", self.metadata_panel_visible)
            self._prefs.sync()

    def toggle_metadata_panel(self):
        self.set_metadata_panel_visible(not self.metadata_panel_visible)

    def _add_shortcut(self, sequence, callback):
        shortcut = QShortcut(QKeySequence(sequence), self)
        shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
        shortcut.activated.connect(callback)
        self._shortcuts.append(shortcut)

    def _install_shortcuts(self):
        self._add_shortcut("F3", self.toggle_metadata_panel)
        self._add_shortcut("Ctrl+L", self.toggle_details_orientation)
        self._add_shortcut("Shift+F5", self.refresh_view)
        self._add_shortcut("Ctrl+/", self.show_options)
        self._add_shortcut("F4", self.show_devices)
        for index in range(4):
            self._add_shortcut(f"Ctrl+{index + 1}", lambda i=index: self.category_dropdown.setCurrentIndex(i))

    def current_view(self):
        return self.category_dropdown.currentText() or VIEWS[0]

    def _hidden_setting(self, view):
        value = self._prefs.value(f"hidden_columns/{view}", [])
        if isinstance(value, str):
            return [value] if value else []
        return list(value or [])

    def _save_hidden(self, ids):
        view = self.current_view()
        self._prefs.setValue(f"hidden_columns/{view}", list(ids))
        self._prefs.sync()
        if callable(self._host_column_visibility_callback):
            self._host_column_visibility_callback(list(ids))

    def apply_host_settings(self, settings=None, column_visibility_callback=None):
        # Retain the shared host font and theme hooks while using
        # independently persistent view-specific visibility settings.
        options = dict(settings or {})
        self._host_column_visibility_callback = column_visibility_callback
        options["hidden_columns"] = self._hidden_setting(self.current_view())
        super().apply_host_settings(options, column_visibility_callback=self._save_hidden)

    def _configure_columns(self, view):
        self.columns = list(COLUMNS[view])
        self.total_label_text = TOTAL_LABELS[view]
        self.table.blockSignals(True)
        try:
            self.table.clearSelection()
            self.table.setCurrentCell(-1, -1)
            self.table.clearContents()
            self.table.setRowCount(0)
            self.table.setColumnCount(len(self.columns))
            self.table.setHorizontalHeaderLabels([column[1] for column in self.columns])
            for i, (_cid, _label, width, _align) in enumerate(self.columns):
                self.table.setColumnWidth(i, width)
            old = getattr(self, "column_visibility", None)
            if old is not None:
                try:
                    self.table.horizontalHeader().customContextMenuRequested.disconnect(old._show_menu)
                except TypeError:
                    pass
            self.column_visibility = ColumnVisibilityController(self.table, self.columns, self.set_status)
            self.column_visibility.set_changed_callback(self._save_hidden)
            self.column_visibility.apply_hidden(self._hidden_setting(view))
        finally:
            self.table.blockSignals(False)

    def _switch_view(self, view):
        if view not in COLUMNS:
            return
        self._configure_columns(view)
        self.filter_modules()
        self._set_view_status(view)
        self._update_acquisition_button()

    def _update_acquisition_button(self):
        """Use Refresh List for auto-acquired data; Scan/Scan Again otherwise."""
        view = self.current_view()
        if view == "Host Capabilities":
            label = "Refresh List"
        else:
            label = "Scan" if self._states[view] == "Not scanned" else "Scan Again"
        self.refresh_btn.setText(label)
        self.refresh_btn.setEnabled(self._scan_worker is None)

    def _initial_host_snapshot(self):
        try:
            rows = collector.host_capabilities()
        except Exception as exc:
            self._states[VIEWS[0]] = f"Error: {exc}"
            self.set_status(f"Host capability acquisition failed: {exc}")
        else:
            self._datasets[VIEWS[0]] = rows
            self._states[VIEWS[0]] = "Acquired"
            self._times[VIEWS[0]] = rows[0]["acquired"] if rows else collector.timestamp()
        self.filter_modules()
        self._set_view_status(VIEWS[0])

    def _set_view_status(self, view):
        state = self._states[view]
        rows = self._datasets[view]
        if state == "Not scanned":
            msg = f"{view}: Not scanned. Use Scan (Shift+F5) to inspect this view."
        elif state.startswith("Error"):
            msg = f"{view}: {state}"
        elif view == "Virtual Machines":
            c = self._datasets["Connections"]
            accessible = sum(1 for r in c if "read-only" in str(r.get("access", "")))
            denied = sum(1 for r in c if r.get("access") == "Restricted")
            if accessible == 0:
                msg = (f"Virtual Machines: inventory unavailable; no accessible local connections. "
                       f"{denied} restricted connection(s). Inspected {self._times[view]}.")
            else:
                msg = (f"Virtual Machines: {len(rows)} observed VM(s) from {accessible} accessible local connection(s); "
                       f"{denied} restricted connection(s). Acquired {self._times[view]}.")
                if state == "Partial":
                    msg += " Inventory partial; inspect Connections and VM Acquisition notes."
        elif view == "Connections":
            msg = f"Connections: {len(rows)} local candidate(s) inspected; see Access for each. Acquired {self._times[view]}."
        else:
            msg = f"{view}: {len(rows)} reported item(s). Acquired {self._times[view]}."
        self.set_status(msg)

    def _identity(self, view, record):
        if view == "Virtual Machines":
            return (record.get("connection"), record.get("uuid"))
        if view == "Connections":
            return record.get("connection")
        return record.get("name")

    def filter_modules(self, *_):
        """Rebuild visible rows, preserving selection only if still visible."""
        view = self.current_view()
        if view not in COLUMNS:
            return
        rows = self._datasets[view]
        query = self.search_entry.text().strip().lower()
        selected = self.current_record()
        previous_key = self._identity(view, selected) if selected else None
        matches = [r for r in rows if not query or any(query in str(v).lower() for k, v in r.items() if not k.startswith("_"))]
        col, reversed_order = self._sort_orders[view]

        def sort_key(row):
            if col == "memory":
                return (row.get("memory_bytes") or 0, "")
            if col in {"vcpus", "domains"}:
                try:
                    return (int(row.get(col)), "")
                except (TypeError, ValueError):
                    return (-1, "")
            return (str(row.get(col, "")).lower(), "")
        matches.sort(key=sort_key, reverse=reversed_order)
        self.table.blockSignals(True)
        try:
            self.table.clearSelection()
            self.table.setCurrentCell(-1, -1)
            self.table.setRowCount(len(matches))
            for ri, record in enumerate(matches):
                for ci, (field, _label, _width, alignment) in enumerate(self.columns):
                    value = record.get(field, "")
                    if field in self.NUMERIC_COLUMNS and isinstance(value, int):
                        item = NumericTableWidgetItem(f"{value:,}", value)
                    else:
                        item = QTableWidgetItem(str(value))
                    if ci == 0:
                        item.setData(Qt.ItemDataRole.UserRole, record)
                    item.setTextAlignment((Qt.AlignmentFlag.AlignRight if alignment == "right" else Qt.AlignmentFlag.AlignLeft)
                                          | Qt.AlignmentFlag.AlignVCenter)
                    self.table.setItem(ri, ci, item)
            if matches:
                choose = 0
                if previous_key is not None:
                    for i, row in enumerate(matches):
                        if self._identity(view, row) == previous_key:
                            choose = i
                            break
                self.table.setCurrentCell(choose, 0)
                self.table.selectRow(choose)
        finally:
            self.table.blockSignals(False)
        if matches:
            self.on_module_select()
        else:
            self.clear_info()
            if self._states[view] == "Not scanned":
                self.append_info("--- Acquisition ---\n")
                self.append_key_value("State", "Not scanned")
                self.append_info("Use Scan to acquire this view.\n")
            elif self._states[view].startswith("Error"):
                self.append_info("--- Acquisition ---\n")
                self.append_key_value("State", self._states[view])
            elif view == "Virtual Machines" and self._states[view] == "Unavailable":
                self.append_info("--- Acquisition ---\n")
                self.append_key_value("State", "Unavailable")
                self.append_info("No libvirt connection could be inventoried; inspect Connections for exact access failures.\n")
            else:
                self.append_info("No records match the current filter.\n" if query else "No records reported for this view.\n")
        self.modules_data = list(rows)
        state = self._states[view]
        count = ("Not scanned" if state == "Not scanned" else
                 "Unavailable" if state == "Unavailable" else
                 "Error" if state.startswith("Error") else
                 f"{len(rows)} (Partial)" if state == "Partial" else str(len(rows)))
        self.stats_label.setText(f"{TOTAL_LABELS[view]}: {count}")
        self.filter_status_lbl.setText(f"(Showing {len(matches)} of {len(rows)} items)" if query else "")
        self.devices_btn.setVisible(view == "Virtual Machines")
        self.devices_btn.setEnabled(view == "Virtual Machines" and self.current_record() is not None)

    def sort_by_section(self, section):
        if not 0 <= section < len(self.columns):
            return
        view = self.current_view()
        field = self.columns[section][0]
        old_field, old_reverse = self._sort_orders[view]
        self._sort_orders[view] = (field, not old_reverse if field == old_field else False)
        self.filter_modules()

    def load_modules(self):
        self.refresh_view()

    def refresh_view(self):
        if self._scan_worker is not None:
            self.set_status("The requested libvirt read-only scan is already running.")
            return
        view = self.current_view()
        if view == "Host Capabilities":
            try:
                rows = collector.host_capabilities()
                self._datasets[view] = rows
                self._states[view] = "Acquired"
                self._times[view] = rows[0]["acquired"] if rows else collector.timestamp()
            except Exception as exc:
                self._datasets[view] = []
                self._states[view] = f"Error: {exc}"
            self.filter_modules()
            self._set_view_status(view)
            self._update_acquisition_button()
        elif view == "Guest Environment":
            self._scan_worker = GuestScanThread()
            worker = self._scan_worker
            worker.result_ready.connect(self._guest_scan_completed)
            worker.finished.connect(self._scan_finished)
            self._update_acquisition_button()
            self.set_status("Explicit guest-environment scan in progress…")
            worker.start()
        else:
            self._scan_worker = LibvirtScanThread()
            worker = self._scan_worker
            worker.result_ready.connect(self._scan_completed)
            worker.finished.connect(self._scan_finished)
            self._update_acquisition_button()
            self.set_status("Explicit read-only scan of qemu:///session and qemu:///system in progress…")
            worker.start()

    def _guest_scan_completed(self, result):
        if self._closed:
            return
        view = "Guest Environment"
        if "error" in result:
            self._datasets[view] = []
            self._states[view] = f"Error: {result['error']}"
        else:
            rows = result["rows"]
            self._datasets[view] = rows
            self._states[view] = "Acquired"
            self._times[view] = rows[0]["acquired"] if rows else collector.timestamp()
        if self.current_view() == view:
            self.filter_modules()
            self._set_view_status(view)
        self._update_acquisition_button()

    def _scan_completed(self, result):
        if self._closed:
            return
        if "error" in result:
            for view in ("Connections", "Virtual Machines"):
                self._datasets[view] = []
                self._states[view] = f"Error: {result['error']}"
        elif not result.get("cancelled"):
            for view in ("Connections", "Virtual Machines"):
                self._datasets[view] = result[view]
                self._states[view] = (result.get("vm_inventory_state", "Acquired") if view == "Virtual Machines" else "Acquired")
                self._times[view] = result["acquired"]
        self.filter_modules()
        self._set_view_status(self.current_view())
        self._update_acquisition_button()

    def _scan_finished(self):
        self._scan_worker = None
        if not self._closed:
            self._update_acquisition_button()
            self._set_view_status(self.current_view())

    def on_module_select(self):
        record = self.current_record()
        if not record:
            self.devices_btn.setEnabled(False)
            return
        view = self.current_view()
        self.devices_btn.setEnabled(view == "Virtual Machines")
        self._render_record_details(view, record)
        self.info_text.moveCursor(QTextCursor.MoveOperation.Start)
        self.info_text.verticalScrollBar().setValue(0)
        self.set_status(f"Inspecting [{record.get('name') or record.get('connection', '')}] in {view} (cached acquisition).")

    def _render_record_details(self, view, record):
        self.clear_info()

        def section(title, pairs):
            shown = [(key, value) for key, value in pairs if value is not None and str(value) != ""]
            if shown:
                self.append_info(f"--- {title} ---\n")
                for key, value in shown:
                    self.append_key_value(key, value)
                self.append_info("\n")

        if view == "Host Capabilities":
            section("Capability", (("Name", record.get("name")),))
            section("Observed State", (("State", record.get("state")), ("Detail", record.get("detail"))))
            section("Source / Acquisition", (("Source", record.get("source")), ("Acquired", record.get("acquired")),
                                              ("Access", "Ordinary user / read-only")))
        elif view == "Guest Environment":
            section("Guest Environment", (("Signal", record.get("name")), ("Result", record.get("state"))))
            section("Detection Evidence", (("Source", record.get("source")), ("Detail", record.get("detail"))))
            section("Limitations / Acquisition", (("Interpretation", "Signals are not proof of the physical or guest platform."),
                                                 ("Acquired", record.get("acquired"))))
        elif view == "Connections":
            section("Connection", (("URI", record.get("connection")), ("Backend", record.get("backend")),
                                   ("Scope", record.get("scope")), ("Access", record.get("access"))))
            section("Inventory", (("Reported Domains", record.get("domains")),
                                  ("Inventory Completeness", record.get("_completeness"))))
            section("Acquisition", (("Method", "virsh --readonly, local URI"), ("Acquired", record.get("acquired")),
                                    ("Notes", record.get("_notes"))))
        elif view == "Virtual Machines":
            devices = record.get("_devices") or {}
            section("Virtual Machine", (("Name", record.get("name")), ("dominfo Name", record.get("dominfo_name")),
                                        ("XML Name", record.get("xml_name")), ("UUID", record.get("uuid")),
                                        ("Hypervisor / Backend", "libvirt / QEMU"), ("Connection URI", record.get("connection")),
                                        ("Domain Type", record.get("domain_type")), ("Persistent", record.get("persistent")),
                                        ("Autostart", record.get("autostart"))))
            section("Runtime State", (("Reported State", record.get("state")), ("Domain ID", record.get("domain_id")),
                                      ("Reported CPUs (dominfo)", record.get("dominfo_vcpus")),
                                      ("Observed At", record.get("acquired"))))
            section("Virtual CPUs", (("vCPU maximum (XML; source configuration)", record.get("configured_vcpus")),
                                     ("Current vCPU field (XML; source configuration, not live telemetry)", record.get("current_vcpus_xml")),
                                     ("CPU Mode", record.get("cpu_mode")), ("CPU Model", record.get("cpu_model")),
                                     ("Guest CPU Topology", record.get("cpu_topology")),
                                     ("CPU Pinning", record.get("cpu_pinning")),
                                     ("Additional vCPU pin definitions", max(0, record.get("cpu_pinning_count", 0) - 32))
                                     if record.get("cpu_pinning_count", 0) > 32 else ("", None)))
            section("Memory", (("Memory allocation (XML; source configuration)", collector._pretty_bytes(record.get("configured_memory_bytes"))
                                if record.get("configured_memory_bytes") is not None else None),
                               ("Maximum Memory (XML)", collector._pretty_bytes(record.get("maximum_memory_bytes"))
                                if record.get("maximum_memory_bytes") is not None else None),
                               ("Reported Memory (dominfo, not RSS)", record.get("info_used_memory")),
                               ("Balloon Device", record.get("balloon_device"))))
            disks = devices.get("Disks")
            nics = devices.get("Network Interfaces")
            other = devices.get("Other Devices")
            snaps = devices.get("Snapshots")
            source_counts = record.get("_device_counts") or {}
            def counted(kind, values):
                if values is None:
                    return "Unavailable"
                reported = source_counts.get(kind)
                return (f"{len(values)} inspected of {reported} reported (Partial)"
                        if reported is not None and reported > len(values) else len(values))
            disk_count = counted("Disks", disks)
            nic_count = counted("Network Interfaces", nics)
            other_count = counted("Other Devices", other)
            snap_count = record.get("_snapshot_listed_count") if snaps is not None else "Unavailable"
            disks = disks or []
            nics = nics or []
            other = other or []
            section("Storage", (("Reported Disk Devices", disk_count),
                                ("Target Devices", ", ".join(d.get("target", "") for d in disks if d.get("target")) or "Not reported"),
                                ("Configured Source Paths", ", ".join(d.get("source", "") for d in disks if d.get("source")))))
            section("Network", (("Reported Interfaces", nic_count),
                                ("Interface Types / Sources", ", ".join(n.get("kind", "") + " / " + n.get("source", "") for n in nics)),
                                ("MAC Addresses", ", ".join(n.get("mac", "") for n in nics if n.get("mac")))))
            section("Other Virtual Devices", (("Reported Other Devices", other_count),
                                             ("Graphics / Controllers / Passthrough", ", ".join(sorted({x.get("kind", "") for x in other}))),
                                             ("Listed Snapshots", snap_count),
                                             ("Detailed Snapshot Records", record.get("_snapshot_detailed_count") if snaps is not None else "Unavailable"),
                                             ("Snapshot Query", record.get("_snapshot_status"))))
            section("Acquisition", (("Source", "libvirt domain status and reported domain XML"),
                                    ("Connection URI", record.get("connection")),
                                    ("Configuration Kind", record.get("config_kind")),
                                    ("XML Acquisition", record.get("_xml_status")),
                                    ("Domain Acquisition", "Complete" if record.get("_essential_complete") else "Partial"),
                                    ("Device Limits", "; ".join(record.get("_device_limit_notes") or [])),
                                    ("Acquired", record.get("acquired")),
                                    ("Availability Notes", record.get("_notes"))))

    def metadata_details_for_export(self, record):
        original = self.info_text
        temp = QTextEdit()
        self.info_text = temp
        try:
            self._render_record_details(self.current_view(), record)
            return temp.toPlainText()
        finally:
            self.info_text = original
            temp.deleteLater()

    def export_selected(self, selected_columns, include_metadata, dialog):
        view = self.current_view()
        if self._states[view] in ("Not scanned", "Unavailable") or self._states[view].startswith("Error"):
            QMessageBox.information(dialog, "Export", f"{view} has not been successfully acquired.")
            return
        rows = list(self._datasets[view])
        if not rows:
            QMessageBox.information(dialog, "Export", "No acquired inventory records are available to export.")
            return
        export_rows = []
        for record in rows:
            export_row = {field: record.get(field, "") for field, _name, _width, _align in selected_columns if field != "metadata_details"}
            if include_metadata:
                export_row["metadata_details"] = self.metadata_details_for_export(record)
            export_row.update(collector.export_provenance(view, record, self._states[view]))
            export_rows.append(export_row)
        cols = list(selected_columns)
        provenance_labels = {"source_view": "Source View", "acquired": "Acquired",
                             "acquisition_state": "Acquisition State", "acquisition_notes": "Acquisition Notes",
                             "connection_uri": "Connection URI", "domain_uuid": "Domain UUID",
                             "domain_acquisition": "Domain Acquisition", "configuration_source": "Configuration Source",
                             "xml_acquisition": "XML Acquisition", "snapshot_acquisition": "Snapshot Acquisition",
                             "device_limits": "Device Limits", "connection_completeness": "Connection Completeness",
                             "observation_source": "Observation Source"}
        for key in collector.export_provenance(view, rows[0], self._states[view]):
            if key not in {field for field, *_ in cols}:
                cols.append((key, provenance_labels[key], 220, "left"))
        path = export_records_dialog(dialog, APPLET_NAME, export_rows, columns=cols,
                                     sections={"View": view, "Snapshot acquired": self._times[view]})
        if path is not None:
            self.set_status(f"Exported {view} data to {path}")

    @staticmethod
    def sources_text():
        return (
            "Host Capabilities\n"
            "  /proc/cpuinfo — x86 CPU VMX/SVM flags where applicable; not proof of usable acceleration.\n"
            "  /dev/kvm — character-device presence and effective-user R/W mode check; no KVM ioctl is attempted.\n"
            "  /proc/modules — loaded KVM modules, not built-in kernel capabilities.\n"
            "  /sys/module/kvm_{intel,amd}/parameters/nested — reported nesting configuration when exposed.\n"
            "  platform.machine() — architecture context; non-x86 VMX/SVM checks are not applicable.\n"
            "  PATH / virsh — presence of a client executable, not evidence of running libvirt.\n\n"
            "Connections\n"
            "  Explicit Scan / Scan Again only; qemu:///session and qemu:///system are independent local endpoints.\n"
            "  virsh --readonly --connect <URI> list --all --uuid — libvirt-reported managed domain UUIDs.\n"
            "  Read-only access still depends on socket, libvirt and system policy. Connections may activate sockets/services.\n\n"
            "Virtual Machines\n"
            "  virsh --readonly dominfo — domain runtime state and selected status fields.\n"
            "  virsh --readonly dumpxml --inactive (fallback to reported XML) — next-boot configuration is labelled, not confused with runtime values.\n"
            "  virsh --readonly snapshot-list and snapshot-dumpxml — metadata only, when backend supports it.\n"
            "  No guest files, disk-image contents, live screens or unfiltered raw domain XML are exposed.\n\n"
            "Guest Environment\n"
            "  systemd-detect-virt --vm — VM detection for the current installation only.\n"
            "  /sys/class/dmi/id/... — supporting manufacturer/product/firmware identity observations.\n"
            "  /proc/cpuinfo — hypervisor CPU flag as supporting evidence only.\n\n"
            "Important Distinctions\n"
            "  A CPU flag is not proof of KVM usability. A libvirt client is not a hypervisor inventory.\n"
            "  A restricted endpoint is not an empty endpoint. Configured memory is not guest RSS.\n"
            "  A virtual disk path is a configured path; it is not evidence that the host file exists.\n"
            "  All VM enumeration is explicitly requested, bounded and read-only; no service or guest state is modified."
        )

    def show_options(self):
        VirtualisationOptionsDialog(self).exec()

    def show_devices(self):
        if self.current_view() != "Virtual Machines":
            return
        record = self.current_record()
        if record:
            VMDevicesDialog(record, self._metadata_font, self).exec()

    def closeEvent(self, event):
        self._closed = True
        if self._scan_worker is not None:
            self._scan_worker.cancel.set()
        super().closeEvent(event)


def create_applet(parent=None):
    return VirtualisationTab(parent=parent)


def run_standalone():
    import sys
    from PyQt6.QtGui import QIcon
    from PyQt6.QtWidgets import QApplication, QMainWindow
    from ._support import STANDALONE_STYLESHEET
    app = QApplication(sys.argv)
    app.setApplicationName(APPLET_NAME)
    app.setOrganizationName(APPLET_AUTHOR)
    icon = Path(__file__).resolve().parent / "icon.png"
    if icon.exists():
        app.setWindowIcon(QIcon(str(icon)))
    app.setStyleSheet(STANDALONE_STYLESHEET)
    win = QMainWindow()
    if icon.exists():
        win.setWindowIcon(QIcon(str(icon)))
    win.setWindowTitle(f"{APPLET_NAME} {APPLET_VERSION} — LinSpectacles Applet")
    win.resize(1200, 780)
    win.setCentralWidget(create_applet())
    win.show()
    return app.exec()
