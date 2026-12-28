<div align="center">
<img width="400" alt="Light" src="https://github.com/user-attachments/assets/d5d75cee-4673-41e4-a391-6d9d0b7e7427" />

**Live `netstat` connection viewer for Windows with automatic PID resolution, safe-list flagging, and detailed process inspection.**

**[Download Latest Installer](https://github.com/OneShotArts/NETSTAT-Monitor/raw/main/NETSTAT%20Monitor%20Setup.exe)**

</div>

---

<div align="center">

# Overview

Running standard `netstat` commands outputs raw Process IDs (PIDs), forcing you to manually cross-reference every number in Task Manager to identify active services.

**NETSTAT Monitor** replaces manual lookups with a clean desktop interface that scans all active TCP/UDP connections (`netstat -ano`), resolves process metadata automatically, and flags unrecognized processes so you can review them at a glance.

<img width="1306" height="790" alt="Screenshot 2026-12-28 160931" src="https://github.com/user-attachments/assets/6060fc3b-1ac5-4a9e-952d-3e68c9f2046d" />

# Key Features

</div>

* **Live Connection Telemetry:** Displays all active TCP/UDP connections along with their **Verdict**, **Protocol**, **Local Address**, **Remote Address**, **State**, **PID**, and **Process Name**.
* **Deep Process Inspection:** Click any row to view the executable path, command line arguments, start time, and process owner in the bottom details panel.
* **Intelligent Safe-List Flagging:** Ships with a built-in list of known Windows/system processes and immediately flags unknown connections for review.
* **Custom Safe-List Management:** Mark trusted processes as safe or remove them via the top toolbar or right-click context menu. Preferences are saved locally in `safe_list.json` next to the executable.
* **Live Filtering & Auto-Refresh:** Filter connections dynamically by process name, address, or PID, trigger manual scans with **Refresh**, or rely on the 10-second **Auto-refresh** toggle (enabled by default).
* **Persistent Theme Support:** Switch between **Dark** and **Light mode**, with your choice saved automatically between sessions.
* **Self-Contained Setup:** Bundles the entire application and Python runtime into a single Windows installer—no external dependencies or admin rights required.

<div align="center">

# Installation

</div>

1. Download **`NETSTAT Monitor Setup.exe`** via the [Direct Download Link](https://github.com/OneShotArts/NETSTAT-Monitor/raw/main/NETSTAT%20Monitor%20Setup.exe).
2. Run the installer—no administrator privileges, Python installation, or external dependencies are required.
3. Launch **NETSTAT Monitor** from the Start Menu (or your desktop shortcut, if selected during setup).

> **Uninstalling:** Remove the application anytime using the Start Menu uninstall shortcut or via **Windows Settings > Apps**.

<div align="center">

# Usage

</div>

> [!WARNING]  
> By default, the safe list only includes standard Windows system processes. Third-party applications you trust (such as browsers or games) will initially be flagged as `UNKNOWN` — this does not mean they are malicious. Once you verify a process is safe, it is recommended to add it to your safe list.

1. Open **NETSTAT Monitor** (`NetStatMonitor.exe`). Active connections load automatically on startup.
2. **Click any row** to inspect full process details in the bottom panel, or **right-click a row** for quick actions.
3. Use **Add to safe list** or **Remove from safe list** to manage which processes are trusted. Your custom rules are stored in `safe_list.json` next to the executable.

<div align="center">


### Verdict Color Guide

| Color | Verdict | Meaning |
| :--- | :--- | :--- |
| **Green** | `SAFE` | Recognized built-in safe process |
| **Yellow** | `USER` | Manually marked as safe by you |
| **Blue** | `SYSTEM` | Core Windows system process |
| **Red** | `UNKNOWN` | Unrecognized process flagged for review |
