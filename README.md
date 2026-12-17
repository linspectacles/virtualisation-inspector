# Virtualisation Inspector

**Expose. Explore. Explain.**

Virtualisation Inspector is a read-only Linux inspector for host virtualisation capabilities, local libvirt/QEMU connections, registered virtual machines and evidence that the current Linux installation is a virtual machine guest.

Current release: **0.0.5**

Repository: <https://github.com/linspectacles/virtualisation-inspector>

<p align="center">
  <a href="https://github.com/linspectacles/linspectacles/blob/main/screenshots/applets/virtualisation-inspector.png">
    <img
      src="https://raw.githubusercontent.com/linspectacles/linspectacles/main/screenshots/applets/virtualisation-inspector.png"
      alt="Virtualisation Inspector screenshot"
      width="900"
    >
  </a>
</p>

## Overview

Virtualisation Inspector answers a focused question: **what virtualisation support does this Linux system expose, which local libvirt-managed VMs can the current user inspect, and what evidence identifies the current system as a guest?**

Its four inventories are independent. It distinguishes reported facts from unavailable, restricted, incomplete or contradictory evidence. It is not a virtual-machine manager.

## Highlights

- **Host Capabilities** — x86 VMX/SVM flags where applicable, host architecture, `/dev/kvm` presence and current-user access, loaded KVM modules, and reported nested-virtualisation parameters.
- **Connections** — explicit read-only inspection of `qemu:///session` and `qemu:///system`, including access state, domain counts and acquisition completeness.
- **Virtual Machines** — libvirt-managed domains with UUID, reported state, configured CPU/memory, persistence, autostart and source connection. Reported runtime state and XML configuration are labelled separately.
- **Guest Environment** — current-system VM detection, readable DMI identity and the CPU hypervisor flag as supporting evidence.
- **Devices...** — cached disk, network-interface, passthrough/other-device and snapshot information for the selected VM; opening it does not contact libvirt.
- Explicit **Scan / Scan Again** for non-automatic inventories; search, sorting, persistent column visibility and synchronised Metadata Details.
- Selectable inventory fields with mandatory acquisition/source provenance in Plain Text, CSV, JSON and Markdown exports.

## Data sources and acquisition

- `/proc/cpuinfo`, `/proc/modules`, `/dev/kvm`, selected `/sys/module` parameters and readable `/sys/class/dmi/id` fields.
- `systemd-detect-virt --vm` for detection of the current system as a VM guest.
- Optional `virsh --readonly` with fixed local `qemu:///session` and `qemu:///system` URIs; explicitly requested commands include `list --all --uuid`, `dominfo`, `dumpxml`, `snapshot-list` and `snapshot-dumpxml`.

Host Capabilities is acquired at launch and can be refreshed manually. Other views begin **Not scanned**. Scanning Connections or Virtual Machines performs a bounded libvirt inspection, which can activate libvirt sockets or services; switching views, opening Devices... and exporting do not initiate new queries. Guest Environment detection runs only when requested.

Libvirt access depends on the host's local authentication and socket policy. An unavailable or inaccessible endpoint is not interpreted as an empty VM inventory. Acquisition limits, omitted records, conflicting identity reports, backend diagnostics and failures remain visible as partial or unavailable evidence. Device and snapshot detail inspection has finite safety limits, which are reported when reached.

## Interface

The applet follows the LinSpectacles inventory and **Metadata Details** pattern: the main table shows the acquired records, while selection, filtering and sorting keep the details pane synchronised with the visible inventory.

The **View** selector is on the upper-right action row, followed by **Devices...** where applicable, the acquisition action (**Refresh List** for Host Capabilities or **Scan / Scan Again** elsewhere) and **Options...**. The Search row contains the search control, not the View selector.

**Options...** includes **Appearance → Sources → Export → About**. Appearance controls the details-panel arrangement and visibility; Sources describes the read-only interfaces; Export selects optional fields while retaining mandatory source and acquisition information.

## Read-only and scope boundaries

Virtualisation Inspector does not start, stop, configure or delete VMs. It never requests administrator privileges, reads guest files or disk-image contents, opens a VM console, starts a background monitor or bypasses libvirt access checks.

VMX/SVM flags do not establish usable hardware acceleration. For non-x86 systems, the inspector does not apply x86-specific flag checks; it reports generic KVM evidence and explicitly identifies the architecture-specific assessment it has not performed. Configured memory is not guest resident memory. A virtual disk source path does not prove that its file exists or is accessible. VM XML configuration is not identical to live guest state, and guest OS labels are not verification of the installed operating system.

VirtualBox, unmanaged QEMU processes, remote libvirt connections, guest-agent queries, containers, VM administration, continual polling and privileged helpers are outside the present scope.

## Useful keyboard shortcuts

| Command | Shortcut |
| --- | --- |
| Show / hide Metadata Details | `F3` |
| Toggle Horizontal / Vertical details | `Ctrl+L` |
| Refresh List or Scan / Scan Again | `Shift+F5` |
| Selected VM Devices... | `F4` |
| Options... | `Ctrl+/` |
| Select Host Capabilities / Connections / Virtual Machines / Guest Environment | `Ctrl+1` / `Ctrl+2` / `Ctrl+3` / `Ctrl+4` |

## Running from source

The supplied source runs on Linux with Python 3 and PyQt6. Local libvirt/QEMU VM inspection additionally needs the optional `virsh` client and an appropriately authorised local connection. Python libvirt bindings are not required.

The standalone launcher imports the `linspectacles_virtualisation_inspector` package. If your extracted source folder has a different name (for example, `virtualisation-inspector-main` after downloading from GitHub), rename it to `linspectacles_virtualisation_inspector` first. Run the following commands from its parent directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install PyQt6
python3 linspectacles_virtualisation_inspector/standalone.py
```

A missing tool or inaccessible data source is reported rather than silently replaced with inferred results. 

## LinSpectacles Hub

This applet can run independently or inside **[LinSpectacles Hub](https://github.com/linspectacles/linspectacles-hub)**, the optional workbench for discovering, opening and organising inspectors.

To install a user applet, open **Configuration... → Applets** in the Hub and add the applet ZIP. The applet does not require Hub imports to run standalone.

## Source layout and LinSpectacles integration

```text
linspectacles_virtualisation_inspector/
├── __init__.py
├── applet.json
├── LICENSE
├── README.md
├── standalone.py
└── virtualisation_inspector/
    ├── __init__.py
    ├── _support.py
    ├── applet.py
    ├── collector.py
    └── icon.png
```

`applet.json` provides the applet identity and integration metadata; `standalone.py` launches the same inspector independently.

## Configuration

The implemented `QSettings("brunonlinespace", "Virtualisation Inspector")` settings retain per-view hidden-column preferences and Metadata Details visibility and layout.

They do not modify VM configuration or store hypervisor credentials.

## Scope

Virtualisation Inspector focuses on Linux virtualisation evidence and explicitly requested local libvirt domain metadata. Hardware, process, namespace and filesystem information outside that context is not silently collected or attributed to a VM.

## License

GNU General Public License v3.0 or later. See [`LICENSE`](LICENSE).

## Links

- LinSpectacles organisation: <https://github.com/linspectacles/>
- LinSpectacles Hub: <https://github.com/linspectacles/linspectacles-hub>
- LinSpectacles Fedora COPR: <https://copr.fedorainfracloud.org/coprs/brunonlinespace/linspectacles/>
- Repository: <https://github.com/linspectacles/virtualisation-inspector>
- Issues: <https://github.com/linspectacles/virtualisation-inspector/issues>

<p align="center">
  <a href="https://github.com/linspectacles/virtualisation-inspector">
    <img src="virtualisation_inspector/icon.png" alt="Virtualisation Inspector" width="256">
  </a>
</p>
