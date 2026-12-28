import ctypes
import json
import os
import subprocess
import sys
import threading
import tkinter as tk
from datetime import datetime
from tkinter import ttk

import customtkinter as ctk
from PIL import Image

APP_NAME = "Network Monitor"
VERSION = "1.0.0"
ACCENT = "#ff9000"
ACCENT_HOVER = "#cc7400"
ICON_FILE = os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "icon.ico")

BUILTIN_SAFE = {
    # Core Windows
    "system", "system idle process", "secure system", "registry", "smss.exe",
    "csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "svchost.exe",
    "winlogon.exe", "lsm.exe", "spoolsv.exe", "searchindexer.exe",
    "searchapp.exe", "searchhost.exe", "searchprotocolhost.exe",
    "sihost.exe", "taskhostw.exe", "backgroundtaskhost.exe",
    "dllhost.exe", "rundll32.exe", "conhost.exe", "runtimebroker.exe",
    "startmenuexperiencehost.exe", "textinputhost.exe", "shellexperience.exe",
    "securityhealthservice.exe", "securityhealthsystray.exe",
    "securityhealth.exe", "msmpeng.exe", "nsi.exe", "mpdefendercore.exe",
    "wmiprvse.exe", "explorer.exe", "dwm.exe", "logonui.exe", "fontdrvhost.exe",
    "services.exe", "agentserv.exe", "alg.exe", "das.exe", "hostprocess.exe",
    "deviceflow.exe", "usbdevview.exe", "memorycompression.exe",
    "unistoresync.exe", "jusched.exe", "cmd.exe", "powershell_ise.exe",
    "powershell.exe", "conhost.exe", "ctfmon.exe", "osuninstaller.exe",
    "officeclicktorun.exe", "officec2rclient.exe", "vbcsvchost.exe",
    "wsmprovhost.exe", "wmiprvse.exe", "widgetservice.exe", "widgetboard.exe",
    "widgetstart.exe", "edge.exe", "msedgewebview2.exe", "msedge.exe",
    "msedge_proxy.exe", "msedgewebview2.exe",
    # Legitmate Apps
    "chrome.exe", "chromium.exe", "firefox.exe", "opera.exe", "brave.exe",
    "vivaldi.exe", "iexplore.exe", "msedge.exe", "whatsapp.exe",
    "teams.exe", "msteams.exe", "outlook.exe", "winstore.app.exe",
    "spotify.exe", "discord.exe", "slack.exe", "telegram.exe",
    "steam.exe", "steamwebhelper.exe", "epicgameslauncher.exe",
    "onedrive.exe", "onedrivestandalone.exe", "dropbox.exe",
    "zoom.exe", "zoomit.exe", "skype.exe", "skypeapp.exe",
    "vlc.exe", "itau.exe", "figma.exe", "notion.exe", "obs64.exe",
    "code.exe", "devenv.exe", "git.exe", "git-gui.exe", "node.exe",
    "python.exe", "pythonw.exe", "py.exe", "powershell.exe", "pwsh.exe",
    "windowscamera.exe", "windowsinternalcompositedriver.exe",
    "realmouse.exe", "rtwlanu.exe", "intelppm.exe", "vmcompute.exe",
    "vmwp.exe", "vmswitch.exe", "docker.exe", "com.docker.backend.exe",
    "vpnkit.exe", "com.docker.build.exe",
}

SAFE_LIST_FILE = os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "safe_list.json")
THEME_FILE = os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "theme.json")
VERDICT_COLORS = {
    "light": {
        "SAFE":    ("#1a7f37", None),
        "USER":    ("#9a6700", "#fff8c5"),
        "SYSTEM":  ("#0969da", None),
        "UNKNOWN": ("#cf222e", "#ffebe9"),
    },
    "dark": {
        "SAFE":    ("#3fb950", None),
        "USER":    ("#d29922", "#341a00"),
        "SYSTEM":  ("#58a6ff", None),
        "UNKNOWN": ("#f85149", "#490202"),
    },
}

def run_cmd(args, timeout=30):
    flags = 0x08000000 if os.name == "nt" else 0 
    try:
        out = subprocess.run(args, capture_output=True, timeout=timeout,
                             creationflags=flags)
        return out.stdout.decode("utf-8", errors="replace")
    except Exception:
        return ""


def get_netstat():
    raw = run_cmd(["netstat", "-ano"])
    conns = []
    for line in raw.splitlines():
        parts = line.split()
        if not parts:
            continue
        proto = parts[0].upper()
        if proto not in ("TCP", "UDP"):
            continue
        if proto == "TCP":
            if len(parts) < 5:
                continue
            local, remote, state, pid = parts[1], parts[2], parts[3], parts[4]
        else:  # UDP: no state
            if len(parts) < 4:
                continue
            local, remote, state, pid = parts[1], parts[2], "-", parts[3]
        conns.append({
            "proto": proto, "local": local, "remote": remote,
            "state": state, "pid": pid, "raw": line.strip(),
        })
    return conns


def get_process_map():
    ps = (
        "Get-CimInstance Win32_Process | "
        "ForEach-Object { "
        "'{0}|{1}|{2}|{3}|{4}' -f $_.ProcessId,$_.Name,$_.ExecutablePath,"
        "$_.CommandLine,$_.ConvertToDateTime($_.CreationTime) }"
    )
    raw = run_cmd(["powershell", "-NoProfile", "-Command", ps], timeout=60)
    pmap = {}
    for line in raw.splitlines():
        f = line.split("|", 4)
        if len(f) < 5 or not f[0].strip().isdigit():
            continue
        pid = f[0].strip()
        started = ""
        try:
            started = datetime.strptime(f[4].strip()[:19], "%Y-%m-%d %H:%M:%S")
        except Exception:
            pass
        pmap[pid] = {
            "name": f[1].strip(),
            "path": f[2].strip(),
            "cmdline": f[3].strip(),
            "started": started.strftime("%Y-%m-%d %H:%M:%S") if started else "n/a",
        }
    if not pmap:
        raw = run_cmd(["tasklist", "/FO", "CSV", "/NH"])
        for line in raw.splitlines():
            parts = line.split('","')
            if len(parts) < 2:
                continue
            name = parts[0].strip('"')
            pid = parts[1].strip('"')
            pmap[pid] = {"name": name, "path": "", "cmdline": "", "started": "n/a"}
    return pmap


def get_owner(pid):
    raw = run_cmd(["tasklist", "/FI", f"PID eq {pid}", "/FO", "LIST"], timeout=15)
    for line in raw.splitlines():
        if "Username" in line or "Nome utente" in line:
            return line.split(":", 1)[-1].strip()
    return "n/a"

def load_user_safe():
    try:
        with open(SAFE_LIST_FILE, "r", encoding="utf-8") as fh:
            return {p.lower() for p in json.load(fh)}
    except Exception:
        return set()


def save_user_safe(safe_set):
    try:
        with open(SAFE_LIST_FILE, "w", encoding="utf-8") as fh:
            json.dump(sorted(safe_set), fh, indent=2)
    except Exception:
        pass


def load_theme():
    try:
        with open(THEME_FILE, "r", encoding="utf-8") as fh:
            name = json.load(fh).get("theme")
            if name in ("light", "dark"):
                return name
    except Exception:
        pass
    return "light"


def save_theme(name):
    try:
        with open(THEME_FILE, "w", encoding="utf-8") as fh:
            json.dump({"theme": name}, fh)
    except Exception:
        pass


class NetStatMonitor(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title(f"{APP_NAME} v{VERSION}")
        self.geometry("1180x720")
        self.minsize(900, 560)

        self.dark = load_theme() == "dark"
        ctk.set_appearance_mode("dark" if self.dark else "light")
        ctk.set_default_color_theme("blue")
        ctk.ThemeManager.theme["CTk"]["fg_color"][1] = "#0d0d0d"
        ctk.ThemeManager.theme["CTkFrame"]["fg_color"][1] = "#161616"
        self.configure(fg_color=("#ebebeb", "#0d0d0d"))
        self.user_safe = load_user_safe()
        self.pmap = {}
        self.conns = []
        self.refreshing = False
        self.auto_var = tk.BooleanVar(value=True)
        self.filter_var = tk.StringVar()

        self._build_ui()
        self._load_icon()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(300, lambda: self._set_titlebar_dark(self.dark))
        self.after(200, self.refresh)

    def _build_ui(self):
        top = ctk.CTkFrame(self, corner_radius=0, fg_color="transparent")
        top.pack(fill="x", padx=12, pady=(12, 4))

        self._load_logo(top)

        self._btn_font = ctk.CTkFont(family="Segoe UI", size=11, weight="bold")
        b1 = ctk.CTkButton(top, text="REFRESH", width=100, font=self._btn_font,
                           fg_color=ACCENT, hover_color=ACCENT_HOVER,
                           command=self.refresh)
        b1.pack(side="left")
        b2 = ctk.CTkButton(top, text="ADD TO SAFE LIST", width=140,
                           font=self._btn_font, fg_color=ACCENT,
                           hover_color=ACCENT_HOVER,
                           command=self._mark_safe)
        b2.pack(side="left", padx=(8, 0))
        b3 = ctk.CTkButton(top, text="REMOVE FROM SAFE LIST", width=170,
                           font=self._btn_font, fg_color=ACCENT,
                           hover_color=ACCENT_HOVER,
                           command=self._mark_unsafe)
        b3.pack(side="left", padx=(8, 0))
        ctk.CTkSwitch(top, text="Auto-refresh (10s)",
                      variable=self.auto_var,
                      progress_color=ACCENT).pack(side="left", padx=16)

        self.theme_btn = ctk.CTkButton(top, text="", width=110,
                                       font=self._btn_font, fg_color=ACCENT,
                                       hover_color=ACCENT_HOVER,
                                       command=self._toggle_theme)
        self.theme_btn.pack(side="right", padx=(8, 0))
        self._buttons = [b1, b2, b3, self.theme_btn]
        self.status_lbl = ctk.CTkLabel(top, text="Loading process info…",
                                       text_color="gray")
        self.status_lbl.pack(side="right", padx=(8, 0))

        filt = ctk.CTkFrame(self, corner_radius=0, fg_color="transparent")
        filt.pack(fill="x", padx=12, pady=(0, 4))
        ctk.CTkLabel(filt, text="Filter:").pack(side="left")
        ent = ctk.CTkEntry(filt, textvariable=self.filter_var, width=320,
                           placeholder_text="process, address, PID...")
        ent.pack(side="left", padx=(6, 0))
        self.filter_var.trace_add("write", lambda *a: self._apply_filter())

        body = ctk.CTkFrame(self, corner_radius=8)
        body.pack(fill="both", expand=True, padx=12, pady=4)

        cols = ("verdict", "proto", "local", "remote", "state", "pid", "process")
        self.tree = ttk.Treeview(body, columns=cols, show="headings",
                                 selectmode="browse")
        headers = {
            "verdict": ("Verdict", 90), "proto": ("Proto", 60),
            "local": ("Local Address", 230), "remote": ("Remote Address", 230),
            "state": ("State", 110), "pid": ("PID", 70),
            "process": ("Process", 220),
        }
        for c in cols:
            text, w = headers[c]
            self.tree.heading(c, text=text)
            self.tree.column(c, width=w, anchor="w")

        self.tree.tag_configure("SAFE")
        self.tree.tag_configure("USER")
        self.tree.tag_configure("SYSTEM")
        self.tree.tag_configure("UNKNOWN")

        ysb = ctk.CTkScrollbar(body, orientation="vertical",
                               command=self.tree.yview)
        xsb = ctk.CTkScrollbar(body, orientation="horizontal",
                               command=self.tree.xview)
        self.tree.configure(yscrollcommand=ysb.set, xscrollcommand=xsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew", padx=(8, 0), pady=8)
        ysb.grid(row=0, column=1, sticky="ns", pady=8)
        xsb.grid(row=1, column=0, sticky="ew", padx=(8, 0))

        body.grid_rowconfigure(0, weight=3)
        body.grid_columnconfigure(0, weight=1)

        det = ctk.CTkFrame(self, corner_radius=8)
        det.pack(fill="both", expand=True, padx=12, pady=(4, 12))
        ctk.CTkLabel(det, text="Connection details (click a row)",
                     text_color="gray").pack(anchor="w", padx=10, pady=(8, 0))
        self.detail = ctk.CTkTextbox(det, wrap="word", font=("Consolas", 12))
        self.detail.pack(fill="both", expand=True, padx=8, pady=8)
        self.detail.configure(state="disabled")

        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.bind("<Button-3>", self._context_menu)
        self._menu = tk.Menu(self, tearoff=0)
        self._menu.add_command(label="Mark process as SAFE",
                               command=self._mark_safe)
        self._menu.add_command(label="Remove from safe list",
                               command=self._mark_unsafe)
        self._menu.add_command(label="Copy row", command=self._copy_row)

        self._apply_theme()

    def _apply_theme(self):
        pal = {
            "light": {"field": "#ffffff", "fg": "#1a1a1a",
                      "head_bg": "#e5e5e5", "head_fg": "#333333",
                      "sel": ACCENT, "sel_fg": "#ffffff",
                      "border": "#979DA2", "muted": "#5B5B5B"},
            "dark": {"field": "#1D1E1E", "fg": "#DCE4EE",
                     "head_bg": "#2B2B2B", "head_fg": "#DCE4EE",
                     "sel": ACCENT, "sel_fg": "#ffffff",
                     "border": "#565B5E", "muted": "#818181"},
        }["dark" if self.dark else "light"]

        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure("Treeview", rowheight=26, font=("Consolas", 10),
                        background=pal["field"], foreground=pal["fg"],
                        fieldbackground=pal["field"], bordercolor=pal["border"],
                        borderwidth=0)
        style.configure("Treeview.Heading", font=("Segoe UI", 10, "bold"),
                        background=pal["head_bg"], foreground=pal["head_fg"],
                        borderwidth=0)
        style.map("Treeview",
                  background=[("selected", pal["sel"])],
                  foreground=[("selected", pal["sel_fg"])])
        style.map("Treeview.Heading",
                  background=[("active", pal["head_bg"])])

        for tag, (fg_col, bg_col) in VERDICT_COLORS["dark" if self.dark else "light"].items():
            cfg = {"foreground": fg_col}
            if bg_col:
                cfg["background"] = bg_col
            self.tree.tag_configure(tag, **cfg)

        self._menu.config(bg=pal["field"], fg=pal["fg"],
                          activebackground=pal["sel"],
                          activeforeground=pal["sel_fg"])
        self.status_lbl.configure(text_color=pal["muted"])
        self.theme_btn.configure(text="LIGHT MODE" if self.dark else "DARK MODE")
        for b in self._buttons:
            b.configure(text_color="#202020" if self.dark else "#ffffff")
        self._set_titlebar_dark(self.dark)

    def _set_titlebar_dark(self, dark):
        if os.name != "nt":
            return
        try:
            hwnd = int(self.frame(), 16)
            value = ctypes.c_int(1 if dark else 0)
            size = ctypes.sizeof(value)
            for attr in (20, 19):
                ctypes.windll.dwmapi.DwmSetWindowAttribute(
                    hwnd, attr, ctypes.byref(value), size)
        except Exception:
            pass

    def _load_icon(self):
        try:
            if os.path.exists(ICON_FILE):
                self.iconbitmap(ICON_FILE)
        except Exception:
            pass

    def _load_logo(self, parent):
        try:
            base = getattr(sys, "_MEIPASS",
                           os.path.dirname(os.path.abspath(sys.argv[0])))
            light = Image.open(os.path.join(base, "logo_light.png")).convert("RGBA")
            dark = Image.open(os.path.join(base, "logo_dark.png")).convert("RGBA")
            h = 34
            self._logo = ctk.CTkImage(light_image=light, dark_image=dark,
                                      size=(int(light.width * h / light.height), h))
            ctk.CTkLabel(parent, image=self._logo,
                         text="").pack(side="left", padx=(0, 12))
        except Exception:
            pass

    def refresh(self):
        if self.refreshing:
            return
        self.refreshing = True
        self.status_lbl.configure(text="Refreshing…")
        threading.Thread(target=self._refresh_worker, daemon=True).start()

    def _refresh_worker(self):
        conns = get_netstat()
        pmap = get_process_map()
        self.after(0, self._update_table, conns, pmap)

    def _update_table(self, conns, pmap):
        self.conns = conns
        self.pmap = pmap
        self.refreshing = False
        self._apply_filter()
        n_unknown = sum(
            1 for c in conns
            if self._verdict(c["pid"]) == "UNKNOWN"
        )
        self.status_lbl.configure(
            text=f"{len(conns)} connections | {n_unknown} unknown flagged")
        if self.auto_var.get():
            self.after(10000, self.refresh)

    def _apply_filter(self):
        needle = self.filter_var.get().strip().lower()
        self.tree.delete(*self.tree.get_children())
        for c in self.conns:
            info = self.pmap.get(c["pid"], {})
            pname = info.get("name") or ("System" if c["pid"] == "0" else "unknown")
            verdict = self._verdict(c["pid"])
            row = (verdict, c["proto"], c["local"], c["remote"],
                   c["state"], c["pid"], pname)
            if needle and not any(needle in str(x).lower() for x in row):
                continue
            self.tree.insert("", "end", values=row, tags=(verdict,))

    def _verdict(self, pid):
        if pid == "0":
            return "SYSTEM"
        info = self.pmap.get(pid)
        if not info:
            return "UNKNOWN"
        name = info.get("name", "").lower()
        if name in self.user_safe:
            return "USER"          
        if name in BUILTIN_SAFE:
            return "SAFE"
        return "UNKNOWN"

    def _on_select(self, _evt=None):
        sel = self.tree.selection()
        if not sel:
            return
        vals = self.tree.item(sel[0], "values")
        verdict, proto, local, remote, state, pid, pname = vals
        info = self.pmap.get(str(pid), {})
        conn = next((c for c in self.conns if c["pid"] == str(pid)
                     and c["local"] == local and c["remote"] == remote), None)
        lines = [
            f"Verdict        : {verdict}",
            f"Protocol       : {proto}",
            f"Local address  : {local}",
            f"Remote address : {remote}",
            f"State          : {state}",
            f"PID            : {pid}",
            f"Process        : {pname}",
        ]
        if info.get("path"):
            lines.append(f"Executable     : {info['path']}")
        if info.get("cmdline"):
            lines.append(f"Command line   : {info['cmdline']}")
        if info.get("started") and info["started"] != "n/a":
            lines.append(f"Started        : {info['started']}")
        owner = get_owner(str(pid))
        lines.append(f"Owner          : {owner}")
        if conn:
            lines.append("")
            lines.append("Raw netstat line:")
            lines.append("  " + conn["raw"])
        if verdict == "UNKNOWN":
            lines.append("")
            lines.append("!! This process is not in the safe list — review it.")
            lines.append("   Select it and click 'Add to safe list' (or")
            lines.append("   right-click -> Mark process as SAFE) if trusted.")
        elif verdict == "USER":
            lines.append("")
            lines.append("* Marked safe manually by you (yellow tag).")
            lines.append("  Click 'Remove from safe list' to revoke.")
        self._set_detail("\n".join(lines))

    def _set_detail(self, text):
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", text)
        self.detail.configure(state="disabled")

    def _toggle_theme(self):
        self.dark = not self.dark
        save_theme("dark" if self.dark else "light")
        ctk.set_appearance_mode("dark" if self.dark else "light")
        self._apply_theme()

    def _context_menu(self, evt):
        row = self.tree.identify_row(evt.y)
        if not row:
            return
        self.tree.selection_set(row)
        self._menu.tk_popup(evt.x_root, evt.y_root)

    def _selected_pid(self):
        sel = self.tree.selection()
        if not sel:
            return None, None
        vals = self.tree.item(sel[0], "values")
        return str(vals[5]), str(vals[6])

    def _mark_safe(self):
        pid, pname = self._selected_pid()
        if not pid or pname == "unknown":
            return
        self.user_safe.add(pname.lower())
        save_user_safe(self.user_safe)
        self._apply_filter()
        self._on_select()

    def _mark_unsafe(self):
        pid, pname = self._selected_pid()
        if not pid:
            return
        self.user_safe.discard(pname.lower())
        save_user_safe(self.user_safe)
        self._apply_filter()
        self._on_select()

    def _copy_row(self):
        pid, _ = self._selected_pid()
        conn = next((c for c in self.conns if c["pid"] == pid), None)
        if conn:
            self.clipboard_clear()
            self.clipboard_append(conn["raw"])

    def _on_close(self):
        self.destroy()

def main():
    app = NetStatMonitor()
    app.mainloop()

if __name__ == "__main__":
    main()