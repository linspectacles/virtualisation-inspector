#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# LinSpectacles - Virtualisation Inspector
# Copyright (C) 2026 brunonlinespace
# GPL-3.0-or-later
"""Read-only, finite Linux virtualisation snapshots; no Qt dependencies.

The two libvirt/QEMU local connections are only contacted from an explicitly
requested scan. Every virsh invocation has --readonly, a fixed local URI,
stdin=DEVNULL and a bounded timeout. No VM disk or console is opened.
"""

from datetime import datetime
import os
import platform
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import time
import uuid as uuidlib
import xml.etree.ElementTree as ET

CONNECTIONS = (("qemu:///session", "User session"), ("qemu:///system", "System-wide"))
MAX_DOMAINS = 100
MAX_SNAPSHOTS = 50
MAX_OUTPUT = 2 * 1024 * 1024
MAX_SCAN_SECONDS = 60


def timestamp():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def read_text(path):
    try:
        return "Observed", Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except PermissionError:
        return "Restricted", ""
    except (FileNotFoundError, NotADirectoryError):
        return "Unavailable", ""
    except OSError as exc:
        return "Error", str(exc)


def _record(name, state, source, detail, acquired):
    return {"name": name, "state": state, "source": source, "detail": detail,
            "acquired": acquired}


def host_capabilities():
    """Cheap, local, ordinary-user capability signals (not capability guarantees)."""
    acquired = timestamp()
    rows = []
    cpu_state, cpu_text = read_text("/proc/cpuinfo")
    architecture = platform.machine().lower()
    rows.append(_record("Host architecture", "Reported", "platform.machine()",
                        architecture or "Not reported", acquired))
    if cpu_state == "Observed" and architecture in ("x86_64", "amd64", "i386", "i486", "i586", "i686"):
        flags = set()
        for line in cpu_text.splitlines():
            if line.startswith(("flags", "Features")) and ":" in line:
                flags.update(line.split(":", 1)[1].lower().split())
        for flag, title in (("vmx", "Intel VMX CPU flag"), ("svm", "AMD SVM CPU flag")):
            rows.append(_record(title, "Reported" if flag in flags else "Not reported",
                                "/proc/cpuinfo", f"CPU {flag} flag; presence alone does not prove KVM usability", acquired))
    elif cpu_state == "Observed":
        rows.append(_record("CPU virtualisation extensions", "Not assessed", "/proc/cpuinfo",
                            f"x86 VMX/SVM flags do not apply to {architecture or 'this architecture'}; "
                            "generic KVM evidence is reported separately; architecture-specific probing is not implemented", acquired))
    else:
        rows.append(_record("CPU virtualisation extensions", cpu_state, "/proc/cpuinfo",
                            "CPU flag information cannot be established", acquired))

    node = Path("/dev/kvm")
    try:
        info = node.stat()
        if stat.S_ISCHR(info.st_mode):
            access = "read/write access reported" if os.access(node, os.R_OK | os.W_OK) else "read/write access not reported"
            rows.append(_record("KVM device node", "Present", "/dev/kvm",
                                f"Character device; current user's {access}; no KVM ioctl attempted", acquired))
        else:
            rows.append(_record("KVM device node", "Unexpected type", "/dev/kvm", "Not a character device", acquired))
    except PermissionError:
        rows.append(_record("KVM device node", "Restricted", "/dev/kvm", "Cannot stat device", acquired))
    except FileNotFoundError:
        rows.append(_record("KVM device node", "Not present", "/dev/kvm", "Device node is absent", acquired))
    except OSError as exc:
        rows.append(_record("KVM device node", "Error", "/dev/kvm", str(exc), acquired))

    modules_state, modules_text = read_text("/proc/modules")
    if modules_state == "Observed":
        loaded = {line.split()[0] for line in modules_text.splitlines() if line.split()}
        module_names = (("kvm", "kvm_intel", "kvm_amd") if architecture in
                        ("x86_64", "amd64", "i386", "i486", "i586", "i686") else ("kvm",))
        for name in module_names:
            rows.append(_record(f"Loaded module: {name}", "Loaded" if name in loaded else "Not listed",
                                "/proc/modules", "Only dynamically listed modules; built-in support may not appear", acquired))
    else:
        rows.append(_record("KVM modules", modules_state, "/proc/modules", "Module inventory not readable", acquired))

    nested_modules = (("kvm_intel", "kvm_amd") if architecture in
                      ("x86_64", "amd64", "i386", "i486", "i586", "i686") else ())
    if not nested_modules:
        rows.append(_record("Nested virtualisation", "Not assessed", "Architecture-specific KVM interface",
                            "The x86 kvm_intel/kvm_amd nested parameters do not apply; no alternate nested-guest probe is performed", acquired))
    for name in nested_modules:
        path = f"/sys/module/{name}/parameters/nested"
        state, value = read_text(path)
        if state == "Observed":
            norm = value.strip().lower()
            if norm in {"y", "1", "yes"}:
                result = "Enabled (reported)"
            elif norm in {"n", "0", "no"}:
                result = "Disabled (reported)"
            else:
                result = "Reported"
            detail = f"Kernel parameter value: {value!r}; not a functional nested-guest test"
        else:
            result = state
            detail = "Parameter is not accessible or exposed" if state != "Error" else value
        rows.append(_record(f"Nested virtualisation: {name}", result, path, detail, acquired))

    cmd = shutil.which("virsh")
    rows.append(_record("libvirt virsh client", "Installed" if cmd else "Unavailable",
                        "PATH / virsh", f"Client executable: {cmd}; not proof of a running daemon" if cmd else "virsh is not installed on PATH", acquired))
    return rows


def _run_command(args, timeout=5, *, no_vm_negative=False):
    """Read-only command with bounded RAM use, timeout and explicit output states.

    Streams are written to temporary files, not accumulated into Python RAM.
    A response over MAX_OUTPUT bytes fails closed; it is never parsed as success.
    The documented systemd-detect-virt rc=1/stdout='none' is a negative
    detection *only* when no_vm_negative=True and stderr is empty.
    """
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    if timeout <= 0:
        return False, "", "Scan time budget reached"
    try:
        with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
            p = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=stdout_file,
                               stderr=stderr_file, check=False, timeout=timeout, env=env)
            stdout_size = stdout_file.tell()
            stderr_size = stderr_file.tell()
            if stdout_size > MAX_OUTPUT or stderr_size > MAX_OUTPUT:
                return False, "", ("Command output exceeded the 2 MiB per-stream safety limit; "
                                   "result discarded rather than silently truncated")
            stdout_file.seek(0)
            stderr_file.seek(0)
            out = stdout_file.read().decode("utf-8", errors="replace")
            stderr = stderr_file.read().decode("utf-8", errors="replace").strip()
    except FileNotFoundError:
        return False, "", "Command not installed"
    except subprocess.TimeoutExpired:
        return False, "", f"Timed out after {timeout:.2f} seconds"
    except OSError as exc:
        return False, "", f"Command failed: {exc}"
    if no_vm_negative and p.returncode == 1 and out.strip().lower() == "none" and not stderr:
        return False, out or "none", ""
    if p.returncode == 0:
        return True, out, (stderr[:600] + "… [diagnostic abbreviated]" if len(stderr) > 600 else stderr)
    reason = stderr or out.strip() or "No diagnostic output"
    if len(reason) > 600:
        reason = reason[:600] + "… [diagnostic truncated]"
    return False, out, f"Exit {p.returncode}: {reason}"

def _virsh(uri, *args, timeout=5):
    if uri not in dict(CONNECTIONS):
        raise ValueError("Unexpected/non-local libvirt connection")
    return _run_command(["virsh", "--readonly", "--connect", uri, *args], timeout)


def _virsh_bounded(uri, *args, deadline, timeout=5):
    """Apply both the per-command cap and the remaining global deadline."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return False, "", "Scan time budget reached"
    return _virsh(uri, *args, timeout=min(timeout, remaining))


def _error_state(message):
    msg = str(message).lower()
    if any(x in msg for x in ("permission denied", "access denied", "authentication failed", "not authorized", "not authorised", "authorization failed", "polkit", "authentication required")):
        return "Restricted"
    if any(x in msg for x in ("no such file", "failed to connect", "connection refused", "not installed", "unsupported configuration", "could not find", "no connection driver", "service not found")):
        return "Unavailable"
    return "Error"


def _num(value):
    try:
        return int(str(value).replace(",", "").strip())
    except (ValueError, TypeError):
        return None


def _as_bytes(value, unit="KiB"):
    number = _num(value)
    if number is None:
        return None
    unit = str(unit or "KiB").lower()
    multipliers = {"b": 1, "bytes": 1, "k": 1024, "kb": 1024, "kib": 1024,
                   "m": 1024**2, "mb": 1024**2, "mib": 1024**2,
                   "g": 1024**3, "gb": 1024**3, "gib": 1024**3,
                   "t": 1024**4, "tib": 1024**4}
    factor = multipliers.get(unit)
    return number * factor if factor is not None else None


def _pretty_bytes(number):
    if number is None:
        return "Not reported"
    for unit, factor in (("TiB", 1024**4), ("GiB", 1024**3), ("MiB", 1024**2), ("KiB", 1024)):
        if number >= factor:
            return f"{number/factor:.2f} {unit}"
    return f"{number} B"


def _node_bytes(node):
    if node is None:
        return None
    return _as_bytes(node.text, node.get("unit") or "KiB")


def _info(text):
    found = {}
    for line in text.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            found[key.strip().lower()] = value.strip()
    return found


def _attr(node, *keys):
    if node is None:
        return ""
    for key in keys:
        value = node.get(key)
        if value:
            return value
    return ""


def _parse_domain_xml(xml_text):
    """Normalise selected XML facts only; do not retain the raw XML or secrets."""
    root = ET.fromstring(xml_text)
    if root.tag != "domain":
        raise ValueError("Unexpected libvirt XML document")
    out = {"domain_type": root.get("type", ""), "name": root.findtext("name") or "",
           "uuid": root.findtext("uuid") or "", "_devices": {"Disks": [], "Network Interfaces": [], "Other Devices": [], "Snapshots": []}}
    vc = root.find("vcpu")
    out["configured_vcpus"] = _num(vc.text) if vc is not None else None
    out["current_vcpus_xml"] = _num(vc.get("current")) if vc is not None else None
    out["configured_memory_bytes"] = _node_bytes(root.find("currentMemory"))
    out["maximum_memory_bytes"] = _node_bytes(root.find("memory"))
    cpu = root.find("cpu")
    out["cpu_mode"] = _attr(cpu, "mode")
    out["cpu_model"] = ((cpu.findtext("model") or "").strip() if cpu is not None else "")
    topo = cpu.find("topology") if cpu is not None else None
    out["cpu_topology"] = ", ".join(f"{x}={topo.get(x)}" for x in ("sockets", "dies", "clusters", "cores", "threads") if topo is not None and topo.get(x))
    pins = root.findall("cputune/vcpupin")
    out["cpu_pinning"] = ", ".join(f"vCPU {_attr(p, 'vcpu')}: {_attr(p, 'cpuset')}" for p in pins[:32])
    out["cpu_pinning_count"] = len(pins)
    devices = root.find("devices")
    out["balloon_device"] = ""
    out["_device_counts"] = {"Disks": 0, "Network Interfaces": 0, "Other Devices": 0}
    out["_device_limit_notes"] = []
    if devices is None:
        return out
    disks = devices.findall("disk")
    out["_device_counts"]["Disks"] = len(disks)
    if len(disks) > 200:
        out["_device_limit_notes"].append(f"Disks: first 200 of {len(disks)} (limit)")
    for disk in disks[:200]:
        target = disk.find("target")
        source = disk.find("source")
        driver = disk.find("driver")
        row = {"target": _attr(target, "dev"), "kind": _attr(disk, "device"),
               "bus": _attr(target, "bus"), "source": _attr(source, "file", "dev", "name", "volume", "dir"),
               "format": _attr(driver, "type"), "read_only": "Yes" if disk.find("readonly") is not None else "No"}
        out["_devices"]["Disks"].append(row)
    nics = devices.findall("interface")
    out["_device_counts"]["Network Interfaces"] = len(nics)
    if len(nics) > 200:
        out["_device_limit_notes"].append(f"Network Interfaces: first 200 of {len(nics)} (limit)")
    for idx, nic in enumerate(nics[:200], 1):
        source = nic.find("source")
        model = nic.find("model")
        mac = nic.find("mac")
        target = nic.find("target")
        out["_devices"]["Network Interfaces"].append({
            "interface": str(idx), "kind": _attr(nic, "type"), "mac": _attr(mac, "address"),
            "source": _attr(source, "network", "bridge", "dev", "address"),
            "model": _attr(model, "type"), "target": _attr(target, "dev")})
    for tag in ("hostdev", "controller", "video", "graphics", "console", "serial", "memballoon", "filesystem", "tpm", "rng"):
        tagged = devices.findall(tag)
        out["_device_counts"]["Other Devices"] += len(tagged)
        if len(tagged) > 50:
            out["_device_limit_notes"].append(f"Other Devices ({tag}): first 50 of {len(tagged)} (limit)")
        for node in tagged[:50]:
            target = node.find("target")
            source = node.find("source")
            model = node.find("model")
            source_name = _attr(source, "dev", "file", "name", "path") or _attr(target, "dev", "type")
            if tag == "hostdev" and _attr(node, "type") == "pci" and source is not None:
                address = source.find("address")
                if address is not None:
                    try:
                        def address_int(value):
                            return int(value, 16 if str(value).lower().startswith("0x") else 10)
                        domain = address_int(address.get("domain"))
                        bus = address_int(address.get("bus"))
                        slot = address_int(address.get("slot"))
                        function = address_int(address.get("function"))
                        if 0 <= domain <= 0xffff and 0 <= bus <= 0xff and 0 <= slot <= 0x1f and 0 <= function <= 7:
                            source_name = f"{domain:04x}:{bus:02x}:{slot:02x}.{function:x}"
                    except (TypeError, ValueError):
                        pass
            if tag == "hostdev" and _attr(node, "type") == "usb" and source is not None:
                vendor = _attr(source.find("vendor"), "id")
                product = _attr(source.find("product"), "id")
                address = source.find("address")
                bus = _attr(address, "bus")
                device = _attr(address, "device")
                ids = f"USB vendor={vendor}, product={product}" if vendor or product else "USB"
                location = ", ".join(f"{key}={val}" for key, val in (("bus", bus), ("device", device)) if val)
                source_name = "; ".join(x for x in (ids, location) if x)
            item = {"kind": tag, "model": _attr(node, "model", "type") or _attr(model, "type"),
                    "source": source_name, "detail": _attr(node, "managed", "type", "index")}
            out["_devices"]["Other Devices"].append(item)
    balloon = devices.find("memballoon")
    if balloon is not None:
        out["balloon_device"] = _attr(balloon, "model") or "Defined"
    return out


def _parse_snapshot_xml(xml_text):
    root = ET.fromstring(xml_text)
    if root.tag != "domainsnapshot":
        raise ValueError("Unexpected libvirt snapshot XML document")
    created = root.findtext("creationTime") or ""
    if created.isdecimal():
        try:
            created = datetime.fromtimestamp(int(created)).astimezone().isoformat(timespec="seconds")
        except (OverflowError, OSError, ValueError):
            pass
    return {"name": root.findtext("name") or "", "state": root.findtext("state") or "Not reported",
            "parent": root.findtext("parent/name") or "", "created": created}


def _domain_snapshot(uri, domain_uuid, cancel, deadline):
    """Return (rows | None, status, listed_count | None, detailed_count); never invent zero."""
    if cancel.is_set():
        return None, "Cancelled", None, 0
    if time.monotonic() >= deadline:
        return None, "Not scanned (scan time budget reached)", None, 0
    ok, stdout, err = _virsh_bounded(uri, "snapshot-list", domain_uuid, "--name", deadline=deadline)
    if not ok:
        return None, f"Unavailable: {err or 'snapshot metadata not returned'}", None, 0
    names = [name.strip() for name in stdout.splitlines() if name.strip()]
    rows = []
    reasons = []
    detailed = 0
    if err:
        reasons.append("snapshot-list diagnostic: " + err)
    if len(names) > MAX_SNAPSHOTS:
        reasons.append(f"first {MAX_SNAPSHOTS} of {len(names)} snapshots (cap)")
    for name in names[:MAX_SNAPSHOTS]:
        if cancel.is_set():
            reasons.append("Cancelled")
            break
        if time.monotonic() >= deadline:
            reasons.append(f"only {len(rows)} of {len(names)} snapshot details (time budget)")
            break
        valid, xml, detail = _virsh_bounded(uri, "snapshot-dumpxml", domain_uuid, name, deadline=deadline)
        if valid:
            try:
                snapshot = _parse_snapshot_xml(xml)
                if not snapshot.get("name") or snapshot["name"] != name:
                    raise ValueError("snapshot name missing or mismatched")
                rows.append(snapshot)
                detailed += 1
                if detail:
                    reasons.append(f"snapshot {name} diagnostic: {detail}")
            except (ET.ParseError, ValueError) as exc:
                rows.append({"name": name, "state": "Error", "parent": "", "created": ""})
                reasons.append(f"snapshot {name}: invalid XML ({exc})")
        else:
            rows.append({"name": name, "state": "Unavailable", "parent": "", "created": ""})
            reasons.append(f"snapshot {name}: {detail or 'unavailable'}")
        if time.monotonic() >= deadline:
            reasons.append("scan time budget reached")
            break
    return rows, "Partial: " + "; ".join(dict.fromkeys(reasons)) if reasons else "Successfully queried", len(names), detailed

def _domain_record(uri, domain_uuid, acquired, cancel, deadline):
    """Collect independently verifiable domain info, XML and snapshots."""
    notes = []
    if cancel.is_set():
        return None
    ok_info, info_text, info_err = _virsh_bounded(uri, "dominfo", domain_uuid, deadline=deadline)
    info = _info(info_text) if ok_info else {}
    if not ok_info:
        notes.append("dominfo: " + (info_err or "not available"))
    elif info_err:
        notes.append("dominfo diagnostic: " + info_err)
    if ok_info:
        reported_uuid = info.get("uuid", "").strip()
        if reported_uuid:
            try:
                same_identity = str(uuidlib.UUID(reported_uuid)) == str(uuidlib.UUID(domain_uuid))
            except ValueError:
                same_identity = False
            if not same_identity:
                notes.append(f"dominfo UUID {reported_uuid!r} conflicts with requested domain UUID {domain_uuid}")
        if not info.get("state") or not info.get("name"):
            notes.append("dominfo: required identity/runtime fields not reported")
    if cancel.is_set():
        return None
    parsed = None
    xml_kind = "Unavailable"
    xml_status = "Unavailable"
    xml_errs = []
    for args, kind in (( ("dumpxml", domain_uuid, "--inactive"), "Inactive configuration (next boot)"),
                       ( ("dumpxml", domain_uuid), "Reported domain XML")):
        if time.monotonic() >= deadline:
            xml_errs.append("Scan time budget reached")
            break
        ok_xml, xml_text, xml_err = _virsh_bounded(uri, *args, deadline=deadline)
        if not ok_xml:
            xml_errs.append(f"{kind}: {xml_err or 'unavailable'}")
            continue
        try:
            candidate = _parse_domain_xml(xml_text)
            actual_uuid = candidate.get("uuid", "").strip()
            if not actual_uuid:
                raise ValueError("XML missing domain UUID; cannot prove identity")
            if str(uuidlib.UUID(actual_uuid)) != str(uuidlib.UUID(domain_uuid)):
                raise ValueError(f"XML UUID {actual_uuid} differs from requested domain UUID {domain_uuid}")
        except (ET.ParseError, ValueError) as exc:
            xml_errs.append(f"{kind}: {exc}")
            continue
        parsed = candidate
        if xml_err:
            xml_errs.append(f"{kind} diagnostic: {xml_err}")
        xml_kind = kind
        if kind == "Reported domain XML":
            state = (info.get("state") or "").lower()
            xml_kind = ("Live configuration (running VM)" if state in ("running", "paused", "pmsuspended", "in shutdown")
                        else "Reported domain XML (live state not established)")
        xml_status = "Acquired"
        break
    if parsed is None:
        notes.append("XML: " + ("; ".join(xml_errs) if xml_errs else "not acquired"))
    else:
        # Preserve individual missing fields as unknown rather than making a
        # sparse <domain> document look fully inspected.
        missing = []
        if not parsed.get("name", "").strip():
            missing.append("name")
        if parsed.get("configured_vcpus") is None or parsed["configured_vcpus"] <= 0:
            missing.append("vCPU count")
        if parsed.get("maximum_memory_bytes") is None or parsed["maximum_memory_bytes"] <= 0:
            missing.append("memory")
        if parsed.get("_device_limit_notes"):
            missing.extend(parsed["_device_limit_notes"])
        if missing:
            xml_status = "Partial: " + "; ".join(missing)
            notes.append("XML: " + xml_status)
        dominfo_name = info.get("name", "").strip()
        xml_name = parsed.get("name", "").strip()
        if dominfo_name and xml_name and dominfo_name != xml_name:
            notes.append(f"Identity mismatch: dominfo name {dominfo_name!r} differs from XML name {xml_name!r}")
            if time.monotonic() < deadline:
                re_ok, re_text, re_err = _virsh_bounded(uri, "dominfo", domain_uuid, deadline=deadline)
                if re_ok:
                    notes.append("Identity recheck: " + ("name now matches XML (changed during scan)" if _info(re_text).get("name", "").strip() == xml_name else "name remains inconsistent"))
                else:
                    notes.append("Identity recheck unavailable: " + re_err)
            xml_status = "Partial: inconsistent VM names" if xml_status == "Acquired" else xml_status + "; inconsistent VM names"
        if xml_errs:
            if xml_status == "Acquired":
                xml_status = "Partial: source diagnostics or fallback were required"
            notes.append("XML diagnostics / fallback: " + "; ".join(xml_errs))
    if cancel.is_set():
        return None
    # Snapshot query is independent, but unknown counts must not become zero.
    snaps, snap_note, snap_listed, snap_detailed = _domain_snapshot(uri, domain_uuid, cancel, deadline)
    if snap_note != "Successfully queried":
        notes.append("Snapshots: " + snap_note)
    data = parsed or {}
    xml_usable = parsed is not None
    devices = ({k: list(v) for k, v in data["_devices"].items()} if xml_usable else
               {"Disks": None, "Network Interfaces": None, "Other Devices": None, "Snapshots": None})
    devices["Snapshots"] = snaps
    config_vcpus = data.get("configured_vcpus")
    config_mem = data.get("configured_memory_bytes")
    # dominfo Used memory does not stand in for *configured* memory.
    vcpus = config_vcpus if config_vcpus is not None else _num(info.get("cpu(s)"))
    maximum_memory = data.get("maximum_memory_bytes")
    memory_bytes = config_mem if config_mem is not None else maximum_memory
    snap_complete = snap_note == "Successfully queried"
    essential_complete = bool(ok_info and not info_err and info.get("state") and info.get("name")
                              and not any("dominfo UUID" in note for note in notes)
                              and xml_status == "Acquired" and not xml_errs
                              and snap_complete and time.monotonic() < deadline)
    if time.monotonic() >= deadline:
        notes.append("Scan time budget reached")
    row = {
        "name": info.get("name") or data.get("name") or domain_uuid,
        "dominfo_name": info.get("name") or "",
        "xml_name": data.get("name") or "",
        "state": info.get("state") or "Not reported",
        "vcpus": vcpus if vcpus is not None else "Not reported",
        "memory": _pretty_bytes(memory_bytes),
        "memory_bytes": memory_bytes,
        "connection": uri,
        "uuid": domain_uuid,
        "acquired": acquired,
        "config_kind": xml_kind,
        "_xml_status": xml_status,
        "domain_type": data.get("domain_type") or "Not reported",
        "persistent": info.get("persistent") or "Not reported",
        "autostart": info.get("autostart") or "Not reported",
        "domain_id": info.get("id") if info.get("id") not in (None, "", "-", "-1") else "",
        "dominfo_vcpus": info.get("cpu(s)") or "Not reported",
        "configured_vcpus": config_vcpus,
        "current_vcpus_xml": data.get("current_vcpus_xml"),
        "configured_memory_bytes": config_mem,
        "maximum_memory_bytes": maximum_memory,
        "info_used_memory": info.get("used memory") or "",
        "cpu_mode": data.get("cpu_mode") or "",
        "cpu_model": data.get("cpu_model") or "",
        "cpu_topology": data.get("cpu_topology") or "",
        "cpu_pinning": data.get("cpu_pinning") or "",
        "cpu_pinning_count": data.get("cpu_pinning_count") or 0,
        "balloon_device": data.get("balloon_device") or "",
        "_devices": devices,
        "_device_counts": data.get("_device_counts") if parsed is not None else None,
        "_device_limit_notes": data.get("_device_limit_notes", []),
        "_snapshot_listed_count": snap_listed,
        "_snapshot_detailed_count": snap_detailed,
        "_notes": "; ".join(dict.fromkeys(notes)),
        "_snapshot_status": snap_note,
        "_essential_complete": essential_complete,
    }
    return row

def scan_connections(cancel):
    """Explicit read-only scan; preserve every independent limitation."""
    acquired = timestamp()
    deadline = time.monotonic() + MAX_SCAN_SECONDS
    connections, vms = [], []
    virsh = shutil.which("virsh")
    for uri, scope in CONNECTIONS:
        if cancel.is_set():
            break
        row = {"connection": uri, "backend": "libvirt / QEMU", "scope": scope,
               "access": "Not scanned", "domains": "Not reported", "acquired": acquired,
               "_notes": "", "_completeness": "Not scanned"}
        if time.monotonic() >= deadline:
            row["_notes"] = "Scan time budget reached"
            connections.append(row)
            continue
        if not virsh:
            row.update(access="Unavailable", _notes="virsh client is not installed", _completeness="Unavailable")
            connections.append(row)
            continue
        ok, stdout, err = _virsh_bounded(uri, "list", "--all", "--uuid", deadline=deadline)
        if not ok:
            state = _error_state(err)
            row.update(access=state, _notes=err or "Could not query libvirt connection", _completeness=state)
            connections.append(row)
            continue
        ids = []
        malformed = []
        seen = set()
        duplicates = 0
        for value in stdout.splitlines():
            value = value.strip()
            if not value:
                continue
            try:
                canonical = str(uuidlib.UUID(value))
                if canonical in seen:
                    duplicates += 1
                else:
                    seen.add(canonical)
                    ids.append(canonical)
            except ValueError:
                malformed.append(value)
        if malformed:
            row.update(access="Error", domains="Not reported", _notes="Unexpected non-UUID domain-list output; no count accepted", _completeness="Error")
            connections.append(row)
            continue
        row["access"] = "Accessible (read-only)"
        row["domains"] = len(ids)
        reasons = []
        if err:
            reasons.append("domain-list diagnostic: " + err)
        if duplicates:
            reasons.append(f"{duplicates} duplicate domain UUID entry/entries (deduplicated)")
        if len(ids) > MAX_DOMAINS:
            reasons.append(f"first {MAX_DOMAINS} of {len(ids)} domains (cap)")
        completed = 0
        for domain_uuid in ids[:MAX_DOMAINS]:
            if cancel.is_set():
                reasons.append("Cancelled")
                break
            if time.monotonic() >= deadline:
                reasons.append(f"scanned {completed} of {len(ids)} domains (time budget)")
                break
            record = _domain_record(uri, domain_uuid, acquired, cancel, deadline)
            if record is None:
                reasons.append("Cancelled")
                break
            vms.append(record)
            completed += 1
            if not record["_essential_complete"]:
                reasons.append("some domain details/metadata unavailable")
            if time.monotonic() >= deadline:
                reasons.append(f"scanned {completed} of {len(ids)} domains (time budget)")
                break
        if reasons:
            row["access"] = "Partial (read-only)"
            row["_completeness"] = "Partial: " + "; ".join(dict.fromkeys(reasons))
            row["_notes"] = "; ".join(dict.fromkeys(reasons))
        else:
            row["_completeness"] = "Complete"
        connections.append(row)
    accessible = any(r.get("access", "").startswith(("Accessible", "Partial (read-only)")) for r in connections)
    partial = any(r.get("_completeness") != "Complete" for r in connections)
    vm_inventory_state = ("Unavailable" if not accessible else "Partial" if partial else "Acquired")
    return {"Connections": connections, "Virtual Machines": vms,
            "vm_inventory_state": vm_inventory_state,
            "acquired": acquired, "cancelled": cancel.is_set()}

def guest_environment():
    acquired = timestamp()
    rows = []
    ok, output, err = _run_command(["systemd-detect-virt", "--vm"], timeout=4, no_vm_negative=True)
    if ok:
        technology = output.strip()
        if not technology or technology.lower() == "none":
            rows.append(_record("VM detection", "Error", "systemd-detect-virt --vm",
                                "Successful detection exit but no valid hypervisor identifier was returned", acquired))
        else:
            rows.append(_record("VM detection", "Detected" if not err else "Detected (diagnostics)",
                                "systemd-detect-virt --vm",
                                f"Reported virtual machine technology: {technology}" +
                                (f"; Command diagnostic: {err}" if err else ""), acquired))
    elif not err and output.strip().lower() == "none":
        rows.append(_record("VM detection", "Not detected", "systemd-detect-virt --vm",
                            "No recognised VM detected by this tool; does not establish physical hardware", acquired))
    elif "Command not installed" in err:
        rows.append(_record("VM detection", "Unavailable", "systemd-detect-virt --vm",
                            "systemd-detect-virt is not installed", acquired))
    else:
        rows.append(_record("VM detection", "Error", "systemd-detect-virt --vm",
                            err or "Detection failed without an interpretable result", acquired))
    for field, display in (("sys_vendor", "DMI manufacturer"), ("product_name", "DMI product"),
                           ("product_version", "DMI product version"), ("bios_vendor", "DMI BIOS vendor")):
        source = f"/sys/class/dmi/id/{field}"
        state, value = read_text(source)
        if state == "Observed":
            rows.append(_record(display, "Reported", source, value or "Empty", acquired))
        else:
            rows.append(_record(display, state, source, "No accessible value" if state != "Error" else value, acquired))
    cpu_state, cpuinfo = read_text("/proc/cpuinfo")
    if cpu_state == "Observed":
        reported = any("hypervisor" in line.split(":", 1)[1].split()
                       for line in cpuinfo.splitlines() if line.startswith(("flags", "Features")) and ":" in line)
        rows.append(_record("CPU hypervisor flag", "Reported" if reported else "Not reported", "/proc/cpuinfo",
                            "Supporting signal only; not an authoritative guest-hypervisor identity", acquired))
    else:
        rows.append(_record("CPU hypervisor flag", cpu_state, "/proc/cpuinfo",
                            "Flag information unavailable", acquired))
    return rows


def export_provenance(view, record, view_state):
    """Mandatory provenance/quality fields for any export, independent of column visibility."""
    data = {"source_view": view, "acquired": record.get("acquired", ""),
            "acquisition_state": view_state, "acquisition_notes": record.get("_notes", "")}
    if view == "Virtual Machines":
        data.update(connection_uri=record.get("connection", ""), domain_uuid=record.get("uuid", ""),
                    domain_acquisition=("Complete" if record.get("_essential_complete") else "Partial"),
                    configuration_source=record.get("config_kind", ""),
                    xml_acquisition=record.get("_xml_status", ""),
                    snapshot_acquisition=record.get("_snapshot_status", ""),
                    device_limits="; ".join(record.get("_device_limit_notes") or []))
    elif view == "Connections":
        data.update(connection_uri=record.get("connection", ""),
                    connection_completeness=record.get("_completeness", ""))
    elif view in ("Host Capabilities", "Guest Environment"):
        data["observation_source"] = record.get("source", "")
    return data
