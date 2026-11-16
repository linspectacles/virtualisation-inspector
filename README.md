# Virtualisation Inspector

**Expose. Explore. Explain.**

Virtualisation Inspector is a read-only Linux applet for reporting host virtualisation capabilities, local libvirt/QEMU connections, registered virtual machines, and evidence that the current Linux installation is itself a VM guest.

Current release: **0.0.3**

Repository: <https://github.com/linspectacles/virtualisation-inspector>

<p align="center">
  <a href="https://github.com/brunonlinespace/brunonlinespace/blob/main/linspectacles/virtualisation-inspector.png">
    <img
      src="https://raw.githubusercontent.com/brunonlinespace/brunonlinespace/main/linspectacles/virtualisation-inspector.png"
      alt="Virtualisation Inspector screenshot"
      width="900"
    >
  </a>
</p>

## What Virtualisation Inspector is

The applet provides four separate, searchable inventories. It reports only information actually exposed by a Linux or libvirt interface; a missing, restricted or unscanned source is not treated as an empty or negative result. This is an inspector, **not** a virtual-machine manager.

## Highlights

- **Host Capabilities** — CPU VMX/SVM flags, `/dev/kvm` character-device presence and current-user access, dynamically listed KVM modules, nested-virtualisation module parameters and the local `virsh` client.
- **Connections** — explicit read-only queries of local `qemu:///session` and `qemu:///system` libvirt endpoints. Each endpoint reports its own access state, acquisition and number of domains.
- **Virtual Machines** — registered libvirt/QEMU domains, reported runtime state, configured vCPUs and memory, persistent/autostart status and source connection. Configuration and runtime observations remain distinct.
- **Guest Environment** — `systemd-detect-virt --vm`, readable DMI identification and the CPU hypervisor flag for the **current** Linux system; not a probe into other guests.
- **Devices...** — selected VM's already acquired disk, network-interface, other-device and snapshot metadata. Opening the dialog does not make new hypervisor queries.
- Refresh List for auto-acquired Host Capabilities; Scan / Scan Again for other inventories; search, sortable inventory, column visibility, synchronized Metadata Details and Options → Appearance / Sources / Export / About.
- Export of acquired records to Plain Text (default), CSV, JSON or Markdown; optional full Metadata Details.

## Data sources and acquisition

- `/proc/cpuinfo`, `/proc/modules`, `/dev/kvm`, selected `/sys/module` parameters and readable `/sys/class/dmi/id` fields.
- `systemd-detect-virt --vm` for the current system's VM detection.
- Optional `virsh` executable with `--readonly` and fixed **local** libvirt connection URIs only. The applet invokes `list --all --uuid`, `dominfo`, `dumpxml`, `snapshot-list` and `snapshot-dumpxml` in an explicit, finite read-only scan.

Host capabilities are read cheaply at launch. **No libvirt connection occurs until Scan is requested in Connections or Virtual Machines.** Switching views, selecting records and exporting do not connect. Libvirt scan operations run in a bounded worker so the UI remains responsive; they may take time on hosts with many domains. Connection failures are labelled separately rather than being translated into zero VMs.

`virsh` may not be installed, libvirt may be unavailable, and access to `qemu:///system` may be denied by the host's socket or authentication policy. This applet never invokes `sudo`, `pkexec` or VM management functions. A connection attempt can itself cause socket/service activation by libvirt, so it occurs only on an explicit Scan / Scan Again action. No automatic authentication workflow is offered.

## Interface and shortcuts

The applet uses the **Kernel Modules 1.0.7** LinSpectacles UI shell conventions: two-row toolbar, inventory/Metadata Details splitter, metadata font and colouring, horizontal/vertical layout, status surface, persistent per-view column hiding and Options tab order **Appearance → Sources → Export → About**. The **View** selector is on the top-right action row, before Devices... (when applicable), the acquisition button and Options...; the Search row contains no inventory selector.

| Command | Shortcut |
| --- | --- |
| Show/hide Metadata Details | `F3` |
| Horizontal/Vertical layout | `Ctrl+L` |
| Refresh List (Host Capabilities) / Scan or Scan Again (other views) | `Shift+F5` |
| Selected VM's Devices... | `F4` |
| Options... | `Ctrl+/` |
| Host Capabilities / Connections / Virtual Machines / Guest Environment | `Ctrl+1` / `Ctrl+2` / `Ctrl+3` / `Ctrl+4` |

## Read-only and data interpretation

CPU flags do not establish usable hypervisor acceleration. Configured memory is not guest resident memory; a configured virtual disk path does not establish that the disk image exists or is accessible. VM domain XML is parsed into selected normalized properties, not dumped wholesale. A guest operating-system label in configuration is not verification of the OS actually running. Libvirt credentials and hypervisor access permissions are not bypassed.

VirtualBox, unmanaged QEMU processes, remote connections, guest agents, containers, VM lifecycle operations, image inspection, screen capture, continual polling and privileged helpers are **out of scope for 0.0.3**. Hardware Topology, Firmware Inspector, Kernel Modules and other specialist applets retain authority for their full subsystems.

## Running from source

Requires Linux, Python 3 and PyQt6. The local libvirt/QEMU VM inventories additionally require the optional libvirt `virsh` client and appropriate ordinary-user permissions. The Python `libvirt` bindings are **not** required.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install PyQt6
python3 linspectacles_virtualisation_inspector/standalone.py
```

## LinSpectacles Hub

This applet runs standalone or inside **[LinSpectacles Hub](https://github.com/linspectacles/linspectacles-hub)**, the optional workbench providing applet discovery, navigation and management. To add a portable package, use **Configuration... → Applets** in the Hub and choose the applet ZIP. No Hub imports are required by the applet.

## Source layout

```text
linspectacles_virtualisation_inspector/
├── __init__.py
├── applet.json
├── standalone.py
├── README.md
├── LICENSE
└── virtualisation_inspector/
    ├── __init__.py
    ├── applet.py
    ├── _support.py
    ├── collector.py
    └── icon.png
```

Settings use `QSettings("brunonlinespace", "Virtualisation Inspector")` to persist presentation state, not VM or secret data. Source collection belongs to this applet and does not require importing other LinSpectacles applets.

## License

GNU General Public License v3.0 or later. See [`LICENSE`](LICENSE).

## Links

- LinSpectacles organisation: <https://github.com/linspectacles/>
- LinSpectacles Hub: <https://github.com/linspectacles/linspectacles-hub>
- Repository: <https://github.com/linspectacles/virtualisation-inspector>

<p align="center">
  <img src="virtualisation_inspector/icon.png" alt="Virtualisation Inspector icon" width="256">
</p>
