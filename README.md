# Network Monitor

Live netstat connection viewer for Windows with safe-list flagging.

Shows every TCP/UDP connection with its owning process, and flags anything
that is not in the safe list so you can review it at a glance.

## Features

- Live view of all connections (`netstat -ano`) with process name, PID and state
- Process details: executable path, command line, start time, owner
- Safe-list flagging with built-in list of known Windows/system processes
- Mark processes as safe (yellow) or remove them from the safe list
- Filter by process, address or PID
- Dark / light mode with the choice persisted between runs
- Auto-refresh every 10 seconds (on by default)
- Single-file Windows executable, no installation needed

## Install

1. Download `NETSTAT Monitor Setup.exe` from this repository:
   [direct download link](https://github.com/OneShotArts/NETSTAT-Monitor/raw/main/NETSTAT%20Monitor%20Setup.exe)
2. Run it — no admin rights, Python or other dependencies needed.
3. Launch **NETSTAT Monitor** from the Start Menu (or the desktop, if you
   ticked that option during setup).

The installer bundles the whole app, including the Python runtime.
To remove it, use the Start Menu uninstall shortcut or
Windows Settings → Apps.

## Usage

Run `NetStatMonitor.exe`. Connections are loaded automatically; click a row
to see full details. Right-click a row for quick actions.

- **Verdict colors** — green: known safe, yellow: marked safe by you,
  blue: system process, red: unknown (review it).
- **Add / Remove from safe list** — manage your trusted processes.
- Your safe list is stored in `safe_list.json` next to the executable.

## Author

OneShotArts

## License

All rights reserved. No license is granted; this project is provided
as-is for personal use.