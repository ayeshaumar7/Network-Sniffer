#!/usr/bin/env python3
"""
Network Sniffer - GUI edition
=============================
Captures and analyses network traffic and shows it in a window.
Uses ONLY Python's built-in modules (socket, struct, tkinter...):
no pip install, no Scapy, no Npcap.

What you get
------------
* Live packet table with colour-coded protocols (TCP, UDP, ICMP, DNS, HTTP)
* Click any packet -> plain-English explanation of what is happening,
  the decoded header fields (IP / TCP / UDP / ICMP), the data and a hex dump
* Live filters: protocol, port, search text
* Statistics tab: protocol chart, packets-per-second graph, top IPs and ports
* Security alerts: cleartext traffic, possible passwords, port scans
* Export captured packets to CSV

How to run
----------
Windows : run VS Code / the terminal AS ADMINISTRATOR, then
              python Network_Snipper_GUI.py
Linux   : sudo python3 Network_Sniffer_GUI.py

LEGAL: only capture traffic on networks you own or have permission to monitor.
"""

import csv
import os
import queue
import socket
import struct
import sys
import threading
import time
import tkinter as tk
from collections import Counter, defaultdict, deque
from datetime import datetime
from tkinter import filedialog, messagebox, ttk

# =============================================================================
# 1. PACKET DECODING  (how a packet is structured)
#    [ IP header ][ TCP / UDP / ICMP header ][ data ]
# =============================================================================
PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}
SERVICES = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP",
    161: "SNMP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
    3306: "MySQL", 3389: "RDP", 5353: "mDNS", 8080: "HTTP-ALT",
}
CLEARTEXT_PORTS = {21, 23, 25, 80, 110, 143, 8080}
ICMP_TYPES = {0: "Echo Reply", 3: "Destination Unreachable", 8: "Echo Request",
              11: "Time Exceeded"}
HTTP_START = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ",
              b"PATCH ", b"HTTP/1.")
TCP_FLAGS = [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"),
             (0x08, "PSH"), (0x10, "ACK"), (0x20, "URG")]
FLAG_MEANING = {
    "SYN": "start a new connection", "ACK": "acknowledge received data",
    "FIN": "close the connection politely", "RST": "abort / refuse the connection",
    "PSH": "deliver the data immediately", "URG": "urgent data",
}


def parse_ipv4(data):
    if len(data) < 20 or data[0] >> 4 != 4:
        return None, b""
    header_len = (data[0] & 0x0F) * 4
    total_len = struct.unpack("!H", data[2:4])[0]
    fields = {"ttl": data[8], "proto_num": data[9],
              "src": socket.inet_ntoa(data[12:16]),
              "dst": socket.inet_ntoa(data[16:20]),
              "total_len": total_len, "header_len": header_len}
    end = total_len if 0 < total_len <= len(data) else len(data)
    return fields, data[header_len:end]


def parse_tcp(data):
    if len(data) < 20:
        return None, b""
    sport, dport, seq, ack, off_flags, window = struct.unpack("!HHLLHH", data[:16])
    header_len = (off_flags >> 12) * 4
    bits = off_flags & 0x3F
    return ({"sport": sport, "dport": dport, "seq": seq, "ack": ack,
             "flags": [n for b, n in TCP_FLAGS if bits & b], "window": window,
             "header_len": header_len}, data[header_len:])


def parse_udp(data):
    if len(data) < 8:
        return None, b""
    sport, dport, length, _ = struct.unpack("!HHHH", data[:8])
    return {"sport": sport, "dport": dport, "length": length}, data[8:]


def parse_icmp(data):
    if len(data) < 4:
        return None, b""
    t, code, _ = struct.unpack("!BBH", data[:4])
    return {"type": t, "code": code}, data[4:]


def parse_dns(data):
    """Returns ('query'|'response', 'name') or None."""
    if len(data) < 13:
        return None
    try:
        flags = struct.unpack("!H", data[2:4])[0]
        if struct.unpack("!H", data[4:6])[0] < 1:
            return None
        pos, labels = 12, []
        while pos < len(data) and data[pos] != 0:
            n = data[pos]
            if n & 0xC0:
                break
            labels.append(data[pos + 1:pos + 1 + n].decode("ascii", "replace"))
            pos += n + 1
        return ("response" if flags & 0x8000 else "query"), ".".join(labels)
    except Exception:
        return None


def decode_packet(raw, is_windows):
    """Turn raw bytes into a dictionary the GUI can display."""
    if not is_windows:                                   # Linux: strip Ethernet
        if len(raw) < 14 or struct.unpack("!H", raw[12:14])[0] != 0x0800:
            return None
        raw = raw[14:]
    ip, rest = parse_ipv4(raw)
    if not ip:
        return None

    proto = PROTOCOLS.get(ip["proto_num"], f"IP-{ip['proto_num']}")
    pkt = {"time": datetime.now(), "proto": proto, "app": "", "src": ip["src"],
           "dst": ip["dst"], "sport": None, "dport": None, "length": len(raw),
           "ttl": ip["ttl"], "ip_header_len": ip["header_len"],
           "total_len": ip["total_len"], "flags": [], "seq": None, "ack": None,
           "window": None, "icmp": None, "dns": None, "info": "",
           "payload": b"", "raw": raw[:512]}

    payload = b""
    if proto == "TCP":
        t, payload = parse_tcp(rest)
        if not t:
            return None
        pkt.update(sport=t["sport"], dport=t["dport"], flags=t["flags"],
                   seq=t["seq"], ack=t["ack"], window=t["window"])
        pkt["info"] = f"[{','.join(t['flags'])}] seq={t['seq']} win={t['window']}"
        if payload.startswith(HTTP_START):
            pkt["app"] = "HTTP"
            first = payload.split(b"\r\n", 1)[0][:90].decode("utf-8", "replace")
            pkt["info"] += "  " + first
    elif proto == "UDP":
        u, payload = parse_udp(rest)
        if not u:
            return None
        pkt.update(sport=u["sport"], dport=u["dport"])
        pkt["info"] = f"len={u['length']}"
        if 53 in (u["sport"], u["dport"]):
            d = parse_dns(payload)
            if d:
                pkt["app"], pkt["dns"] = "DNS", d
                pkt["info"] = f"DNS {d[0]}: {d[1]}"
    elif proto == "ICMP":
        i, payload = parse_icmp(rest)
        if not i:
            return None
        pkt["icmp"] = i
        pkt["info"] = ICMP_TYPES.get(i["type"], f"type {i['type']}")
    pkt["payload"] = payload[:1500]
    pkt["payload_len"] = len(payload)
    return pkt


def shown_name(pkt):
    return pkt["app"] or pkt["proto"]


# =============================================================================
# 2. PLAIN-ENGLISH EXPLANATIONS
# =============================================================================
def explain(pkt, local_ip):
    src, dst = pkt["src"], pkt["dst"]
    n = pkt.get("payload_len", 0)
    proto, flags = pkt["proto"], set(pkt["flags"])
    sport, dport = pkt["sport"], pkt["dport"]
    svc = SERVICES.get(dport) or SERVICES.get(sport)

    # what is being sent?
    extra = ""
    if pkt["app"] == "HTTP":
        what = "an unencrypted HTTP web message"
        extra = "HTTP is not encrypted, so anyone on the network could read this."
    elif pkt["app"] == "DNS":
        kind, name = pkt["dns"]
        if kind == "query":
            what = f"a DNS question: 'what is the IP address of {name}?'"
        else:
            what = f"a DNS answer for the name '{name}'"
        extra = "DNS is how names like google.com are turned into IP addresses."
    elif proto == "TCP":
        if "SYN" in flags and "ACK" not in flags:
            what = "a request to open a new connection (step 1 of the TCP handshake)"
        elif "SYN" in flags and "ACK" in flags:
            what = "a reply accepting the connection (step 2 of the handshake)"
        elif "RST" in flags:
            what = "a reset - the connection is being refused or aborted"
        elif "FIN" in flags:
            what = "a message closing the connection"
        elif n:
            what = f"{n} bytes of data"
        else:
            what = "an acknowledgement (confirming that data arrived)"
        if 443 in (sport, dport):
            extra = "Port 443 is HTTPS: the content is encrypted, so only the addresses and sizes are visible."
        elif 80 in (sport, dport) and n:
            extra = "Port 80 is plain HTTP: this data is not encrypted."
        elif svc:
            extra = f"The port number suggests the {svc} service."
    elif proto == "UDP":
        what = f"a UDP packet with {n} bytes (fast, connectionless)"
        if 443 in (sport, dport):
            extra = "UDP on port 443 is usually QUIC / HTTP3, which is encrypted."
        elif svc:
            extra = f"The port number suggests the {svc} service."
    elif proto == "ICMP":
        t = pkt["icmp"]["type"]
        what = {8: "a ping request ('are you there?')",
                0: "a ping reply ('yes, I am here')"}.get(
            t, f"an ICMP control message ({ICMP_TYPES.get(t, 'type ' + str(t))})")
    else:
        what = "a packet"

    if src == local_ip:
        sentence = f"Your computer ({src}) is sending {what} to {dst}."
    elif dst == local_ip:
        sentence = f"{src} is sending {what} to your computer ({dst})."
    else:
        sentence = f"{src} is sending {what} to {dst}."
    return sentence + ((" " + extra) if extra else "")


def hexdump(data, limit=256):
    lines = []
    data = data[:limit]
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        hexpart = " ".join(f"{b:02x}" for b in chunk).ljust(47)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{off:04x}  {hexpart}  {text}")
    return "\n".join(lines)


def printable(data, limit=600):
    text = data[:limit].decode("utf-8", errors="replace")
    return "".join(c if c.isprintable() or c in "\n\t" else "." for c in text).replace("\r", "")


# =============================================================================
# 3. RAW SOCKET HELPERS
# =============================================================================
def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))          # no data is sent
        return s.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return "127.0.0.1"
    finally:
        s.close()


def local_ips():
    main = get_local_ip()
    ips = [main]
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip not in ips and not ip.startswith("127."):
                ips.append(ip)
    except OSError:
        pass
    return ips


def is_admin():
    try:
        if os.name == "nt":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def create_sniffer_socket(host_ip):
    if os.name == "nt":
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        sock.bind((host_ip, 0))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        return sock, True
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    return sock, False


# =============================================================================
# 4. THE GUI
#    Palette: light cream surfaces, ink black for primary actions only,
#    creamy orange for fine outlines, selection and highlights.
# =============================================================================
from tkinter import font as tkfont

CREAM = "#FFF9EE"        # window background (light cream)
PANEL = "#FFFEFB"        # cards and tables
PANEL2 = "#FBEFDC"       # table headings, soft tints
STRIPE = "#FFF8EC"       # alternate table rows
INK = "#1F1B16"          # text + primary buttons
INK_HOVER = "#3D362E"
MUTED = "#85796A"        # secondary text
OUTLINE = "#F2BE86"      # creamy orange outlines
ACCENT = "#EE8434"       # stronger orange: active tab, graph line, hover
SELECT = "#FCE0B8"       # selected table row
GRID = "#F6E6CD"
GREEN, RED, AMBER = "#2F8F5B", "#C8442F", "#B8620A"
PROTO_COLOURS = {"TCP": "#1F6FA8", "UDP": "#B8620A", "ICMP": "#7B4FA3",
                 "DNS": "#2E7D4F", "HTTP": "#9A7B00", "OTHER": "#85796A"}
MAX_PACKETS = 20000


# ----------------------------------------------------------------------------
# Custom widgets (rounded cards, pill buttons, tabs, tooltips)
# ----------------------------------------------------------------------------
def round_rect(canvas, x1, y1, x2, y2, r, **kw):
    pts = [x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r, x2, y2 - r, x2, y2,
           x2 - r, y2, x1 + r, y2, x1, y2, x1, y2 - r, x1, y1 + r, x1, y1]
    return canvas.create_polygon(pts, smooth=True, **kw)


class Card(tk.Canvas):
    """A rounded panel with a thin creamy-orange outline. Put children in .body"""

    def __init__(self, parent, bg=PANEL, outer=CREAM, outline=OUTLINE, radius=14,
                 pad=10, autosize=False, **kw):
        super().__init__(parent, bg=outer, highlightthickness=0, bd=0, **kw)
        self.fill, self.outline, self.radius = bg, outline, radius
        self.pad, self.autosize = pad, autosize
        self.body = tk.Frame(self, bg=bg)
        self._win = self.create_window(pad, pad, window=self.body, anchor="nw")
        self.bind("<Configure>", self._redraw)
        if autosize:
            self.body.bind("<Configure>", self._fit)

    def _redraw(self, e):
        self.delete("bg")
        round_rect(self, 1, 1, e.width - 2, e.height - 2, self.radius,
                   fill=self.fill, outline=self.outline, width=1, tags="bg")
        self.tag_lower("bg")
        w = max(e.width - 2 * self.pad, 1)
        if self.autosize:
            self.itemconfigure(self._win, width=w)
        else:
            self.itemconfigure(self._win, width=w, height=max(e.height - 2 * self.pad, 1))

    def _fit(self, _e=None):
        self.configure(width=self.body.winfo_reqwidth() + 2 * self.pad,
                       height=self.body.winfo_reqheight() + 2 * self.pad)


class PillButton(tk.Canvas):
    """Rounded button. kind='ink' (black, primary) or 'ghost' (cream, outlined)."""

    def __init__(self, parent, text, command, kind="ink", scale=1.0):
        self._font = tkfont.Font(family="Segoe UI", size=10, weight="bold")
        self.bw = self._font.measure(text) + 46
        self.bh = int(38 * scale)
        super().__init__(parent, width=self.bw, height=self.bh, bg=CREAM,
                         highlightthickness=0, bd=0, cursor="hand2")
        self.label, self.command, self.kind = text, command, kind
        self.enabled, self.hover = True, False
        self.bind("<Enter>", lambda _e: self._set_hover(True))
        self.bind("<Leave>", lambda _e: self._set_hover(False))
        self.bind("<ButtonRelease-1>", self._click)
        self.draw()

    def _set_hover(self, flag):
        self.hover = flag
        self.draw()

    def _click(self, _e):
        if self.enabled and self.command:
            self.command()

    def set_enabled(self, flag):
        self.enabled = flag
        self.hover = False
        self.configure(cursor="hand2" if flag else "arrow")
        self.draw()

    def colours(self):
        if not self.enabled:
            return "#F3EADA", "#F3EADA", "#B3A68C"
        if self.kind == "ink":
            c = INK_HOVER if self.hover else INK
            return c, c, CREAM
        if self.hover:
            return "#FFF1DD", ACCENT, INK
        return PANEL, OUTLINE, INK

    def draw(self):
        self.delete("all")
        fill, outline, fg = self.colours()
        round_rect(self, 1, 1, self.bw - 1, self.bh - 1, (self.bh - 2) // 2,
                   fill=fill, outline=outline, width=1)
        self.create_text(self.bw / 2, self.bh / 2, text=self.label, fill=fg, font=self._font)


class Tooltip:
    def __init__(self, widget, text):
        self.widget, self.text, self.tip = widget, text, None
        widget.bind("<Enter>", self.show, add="+")
        widget.bind("<Leave>", self.hide, add="+")

    def show(self, _e=None):
        if self.tip:
            return
        x = self.widget.winfo_rootx() + 8
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + 6
        self.tip = tk.Toplevel(self.widget)
        self.tip.wm_overrideredirect(True)
        self.tip.wm_geometry(f"+{x}+{y}")
        tk.Label(self.tip, text=self.text, bg=INK, fg=CREAM, font=("Segoe UI", 9),
                 padx=10, pady=6, justify="left").pack()

    def hide(self, _e=None):
        if self.tip:
            self.tip.destroy()
            self.tip = None


class Tabs(tk.Frame):
    """Modern tab bar: muted text, active tab gets bold ink text + orange underline."""

    def __init__(self, parent):
        super().__init__(parent, bg=CREAM)
        self.bar = tk.Frame(self, bg=CREAM)
        self.bar.pack(fill="x")
        tk.Frame(self, bg=OUTLINE, height=1).pack(fill="x")
        self.body = tk.Frame(self, bg=CREAM)
        self.body.pack(fill="both", expand=True)
        self.items = []
        self.current = -1
        self.on_change = None

    def add(self, text):
        frame = tk.Frame(self.body, bg=CREAM)
        cell = tk.Frame(self.bar, bg=CREAM)
        cell.pack(side="left", padx=(0, 8))
        lbl = tk.Label(cell, text=text, bg=CREAM, fg=MUTED, cursor="hand2",
                       font=("Segoe UI", 10, "bold"), padx=14, pady=9)
        lbl.pack()
        line = tk.Frame(cell, bg=CREAM, height=3)
        line.pack(fill="x")
        idx = len(self.items)
        lbl.bind("<Button-1>", lambda _e, i=idx: self.select(i))
        lbl.bind("<Enter>", lambda _e, i=idx: self._hover(i, True))
        lbl.bind("<Leave>", lambda _e, i=idx: self._hover(i, False))
        self.items.append((frame, lbl, line))
        if idx == 0:
            self.select(0)
        return frame

    def _hover(self, i, flag):
        if i != self.current:
            self.items[i][1].configure(fg=INK if flag else MUTED)

    def select(self, i):
        for j, (frame, lbl, line) in enumerate(self.items):
            if j == i:
                frame.pack(fill="both", expand=True)
                lbl.configure(fg=INK)
                line.configure(bg=ACCENT)
            else:
                frame.pack_forget()
                lbl.configure(fg=MUTED)
                line.configure(bg=CREAM)
        self.current = i
        if self.on_change:
            self.on_change(i)

    def set_text(self, i, text):
        self.items[i][1].configure(text=text)


# ----------------------------------------------------------------------------
# The application window
# ----------------------------------------------------------------------------
class SnifferApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Network Sniffer")
        self.configure(bg=CREAM)
        self.scale = max(self.winfo_fpixels("1i") / 96.0, 1.0)

        # fit the window to the screen (and maximise on small screens)
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        w, h = min(1320, int(sw * 0.94)), min(860, int(sh * 0.90))
        self.geometry(f"{w}x{h}+{max((sw - w) // 2, 0)}+{max((sh - h) // 2 - 20, 0)}")
        self.minsize(min(1000, w), min(620, h))
        if sh < 900:
            try:
                self.state("zoomed")
            except tk.TclError:
                pass

        self.q = queue.Queue()
        self.stop_event = None
        self.running = False
        self.local_ip = get_local_ip()
        self.host_cache = {}
        self.selected = None
        self._refilter_job = None
        self._empty_msg = None
        self._closing = False

        self.F_UI = ("Segoe UI", 10)
        self.F_BOLD = ("Segoe UI", 10, "bold")
        self.F_TITLE = ("Georgia", 21, "bold")
        self.F_H = ("Georgia", 12, "bold")
        self.F_MONO = ("Consolas", 10)

        self.reset_data()
        self.build_style()
        self.build_ui()

        self.bind("<F5>", lambda _e: self.start())
        self.bind("<F6>", lambda _e: self.stop())
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.after(100, self.poll)
        self.after(1000, self.tick)
        self.show_welcome()

    # ------------------------------------------------------------------ data
    def reset_data(self):
        self.packets = {}
        self.order = deque()
        self.counter = 0
        self.shown_count = 0
        self.total_bytes = 0
        self.hosts = set()
        self.proto_count = Counter()
        self.src_count = Counter()
        self.dst_count = Counter()
        self.port_count = Counter()
        self.alert_keys = set()
        self.alert_total = 0
        self.syn_targets = defaultdict(set)
        self.rate_history = deque([0] * 60, maxlen=60)
        self.sec_counter = 0

    # ----------------------------------------------------------------- style
    def build_style(self):
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure(".", background=CREAM, foreground=INK, fieldbackground=PANEL,
                    font=self.F_UI, borderwidth=0, bordercolor=OUTLINE,
                    lightcolor=OUTLINE, darkcolor=OUTLINE, troughcolor=CREAM,
                    focuscolor=CREAM)

        s.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        s.configure("Treeview", background=PANEL, fieldbackground=PANEL,
                    foreground=INK, rowheight=int(28 * self.scale), borderwidth=0)
        s.map("Treeview", background=[("selected", SELECT)],
              foreground=[("selected", INK)])
        s.configure("Treeview.Heading", background=PANEL2, foreground=INK,
                    relief="flat", font=self.F_BOLD, padding=(8, 8), borderwidth=0,
                    lightcolor=PANEL2, darkcolor=PANEL2)
        s.map("Treeview.Heading", background=[("active", "#F8E2C0")])

        field = dict(fieldbackground=PANEL, foreground=INK, bordercolor=OUTLINE,
                     lightcolor=OUTLINE, darkcolor=OUTLINE, padding=6)
        s.configure("TEntry", **field)
        s.map("TEntry", bordercolor=[("focus", ACCENT)], lightcolor=[("focus", ACCENT)],
              darkcolor=[("focus", ACCENT)])
        s.configure("TCombobox", background=PANEL2, arrowcolor=INK, **field)
        s.map("TCombobox", fieldbackground=[("readonly", PANEL), ("disabled", PANEL2)],
              foreground=[("readonly", INK), ("disabled", MUTED)],
              bordercolor=[("focus", ACCENT)], lightcolor=[("focus", ACCENT)],
              darkcolor=[("focus", ACCENT)])
        s.configure("Card.TCheckbutton", background=PANEL, foreground=INK,
                    indicatorcolor=PANEL, indicatorbackground=PANEL)
        s.map("Card.TCheckbutton", background=[("active", PANEL)],
              indicatorcolor=[("selected", INK)])
        s.configure("Vertical.TScrollbar", background="#F6D9B1", troughcolor=PANEL,
                    bordercolor=PANEL, arrowcolor=INK, lightcolor="#F6D9B1",
                    darkcolor="#F6D9B1", gripcount=0, arrowsize=13)
        s.map("Vertical.TScrollbar", background=[("active", ACCENT)])

        self.option_add("*TCombobox*Listbox.background", PANEL)
        self.option_add("*TCombobox*Listbox.foreground", INK)
        self.option_add("*TCombobox*Listbox.selectBackground", SELECT)
        self.option_add("*TCombobox*Listbox.selectForeground", INK)

    def lbl(self, parent, text, fg=MUTED, bg=PANEL, font=None, **kw):
        return tk.Label(parent, text=text, fg=fg, bg=bg, font=font or self.F_UI, **kw)

    # -------------------------------------------------------------------- UI
    def build_ui(self):
        # subtle top accent bar for visual polish
        tk.Frame(self, bg=ACCENT, height=3).pack(fill="x")

        # ---------- header: logo, title, status ----------
        hdr = tk.Frame(self, bg=CREAM)
        hdr.pack(fill="x", padx=22, pady=(14, 0))
        logo = tk.Canvas(hdr, width=46, height=46, bg=CREAM, highlightthickness=0)
        logo.pack(side="left")
        logo.create_oval(1, 1, 45, 45, outline=OUTLINE, dash=(3, 2))
        round_rect(logo, 3, 3, 43, 43, 12, fill=INK, outline=INK)
        logo.create_line(9, 24, 15, 24, 19, 12, 25, 35, 29, 18, 32, 24, 37, 24,
                         fill=ACCENT, width=3, joinstyle="round", capstyle="round")
        titles = tk.Frame(hdr, bg=CREAM)
        titles.pack(side="left", padx=(12, 0))
        tk.Label(titles, text="Network Sniffer", bg=CREAM, fg=INK,
                 font=self.F_TITLE).pack(anchor="w")
        tk.Label(titles, text="Capture, decode and understand your network traffic",
                 bg=CREAM, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w")
        pill = Card(hdr, bg=PANEL2, pad=3, radius=18, autosize=True)
        pill.pack(side="right")
        self.lbl_state = tk.Label(pill.body, text="●  Idle", bg=PANEL2, fg=MUTED,
                                  font=self.F_BOLD, padx=14, pady=4)
        self.lbl_state.pack()

        # ---------- toolbar ----------
        bar = tk.Frame(self, bg=CREAM)
        bar.pack(fill="x", padx=22, pady=(12, 0))
        self.btn_start = PillButton(bar, "▶  Start", self.start, "ink", self.scale)
        self.btn_stop = PillButton(bar, "■  Stop", self.stop, "ink", self.scale)
        self.btn_clear = PillButton(bar, "Clear", self.clear, "ghost", self.scale)
        self.btn_csv = PillButton(bar, "Save as CSV", self.export_csv, "ghost", self.scale)
        for i, b in enumerate((self.btn_start, self.btn_stop, self.btn_clear, self.btn_csv)):
            b.pack(side="left", padx=(0 if i == 0 else 8, 0))
        self.btn_stop.set_enabled(False)
        Tooltip(self.btn_start, "Begin capturing packets  (F5)")
        Tooltip(self.btn_stop, "Stop capturing  (F6)")
        Tooltip(self.btn_clear, "Remove all captured packets from the screen")
        Tooltip(self.btn_csv, "Save every captured packet into a spreadsheet file (.csv)\n"
                              "that you can open in Excel for your report.")

        self.var_iface = tk.StringVar(value=self.local_ip)
        self.cb_iface = ttk.Combobox(bar, textvariable=self.var_iface, width=16,
                                     values=local_ips(), state="readonly")
        self.cb_iface.pack(side="right")
        tk.Label(bar, text="Network adapter (IP)", bg=CREAM, fg=MUTED,
                 font=self.F_UI).pack(side="right", padx=(0, 8))
        if os.name != "nt":
            self.cb_iface.configure(state="disabled")

        # ---------- live KPI strip ----------
        strip = tk.Frame(self, bg=CREAM)
        strip.pack(fill="x", padx=22, pady=(12, 0))
        self.kpi = {}
        specs = (("packets", "Packets captured"), ("bytes", "Data captured"),
                 ("rate", "Packets per second"), ("hosts", "Unique hosts"),
                 ("alerts", "Alerts"))
        for i, (key, label) in enumerate(specs):
            strip.columnconfigure(i, weight=1, uniform="kpi")
            c = Card(strip, pad=9, radius=14, autosize=True)
            c.grid(row=0, column=i, sticky="ew",
                   padx=(0 if i == 0 else 5, 0 if i == len(specs) - 1 else 5))
            v = tk.StringVar(value="0")
            self.kpi[key] = v
            tk.Label(c.body, textvariable=v, bg=PANEL, fg=INK,
                     font=("Georgia", 17, "bold")).pack(anchor="w", padx=8)
            tk.Label(c.body, text=label, bg=PANEL, fg=MUTED,
                     font=("Segoe UI", 8, "bold")).pack(anchor="w", padx=8)

        # ---------- status bar (packed before tabs so it stays at the bottom) ----------
        status = tk.Frame(self, bg=CREAM)
        status.pack(side="bottom", fill="x", padx=22, pady=(0, 8))
        tk.Label(status, text="F5 start  ·  F6 stop  ·  click a packet to see what it means",
                 bg=CREAM, fg=MUTED, font=("Segoe UI", 9)).pack(side="left")
        self.lbl_counts = tk.Label(status, text="", bg=CREAM, fg=INK, font=("Segoe UI", 9, "bold"))
        self.lbl_counts.pack(side="right")

        # ---------- tabs ----------
        self.tabs = Tabs(self)
        self.tabs.pack(fill="both", expand=True, padx=22, pady=(8, 6))
        self.tab_live = self.tabs.add("Live Packets")
        self.tab_stats = self.tabs.add("Statistics")
        self.tab_alerts = self.tabs.add("Alerts (0)")
        self.tab_help = self.tabs.add("Learn")
        self.build_live_tab()
        self.build_stats_tab()
        self.build_alerts_tab()
        self.build_help_tab()
        self.tabs.on_change = lambda i: (self.after(50, self.refresh_stats) if i == 1 else None)

    def build_live_tab(self):
        f = self.tab_live

        # ---- filter bar ----
        fb = Card(f, pad=8, radius=14, autosize=True)
        fb.pack(fill="x", pady=(12, 10))
        row = tk.Frame(fb.body, bg=PANEL)
        row.pack(fill="x", padx=4)
        self.lbl(row, "Protocol").pack(side="left")
        self.var_proto = tk.StringVar(value="All")
        ttk.Combobox(row, textvariable=self.var_proto, width=8, state="readonly",
                     values=["All", "TCP", "UDP", "ICMP", "DNS", "HTTP"]).pack(
            side="left", padx=(6, 16))
        self.lbl(row, "Port").pack(side="left")
        self.var_port = tk.StringVar()
        ttk.Entry(row, textvariable=self.var_port, width=7).pack(side="left", padx=(6, 16))
        self.lbl(row, "Search").pack(side="left")
        self.var_search = tk.StringVar()
        ttk.Entry(row, textvariable=self.var_search, width=24).pack(side="left", padx=(6, 16))
        self.var_auto = tk.BooleanVar(value=True)
        ttk.Checkbutton(row, text="Auto-scroll", variable=self.var_auto,
                        style="Card.TCheckbutton").pack(side="left")
        for name in ("HTTP", "DNS", "ICMP", "UDP", "TCP"):
            tk.Label(row, text=f"● {name}", bg=PANEL, fg=PROTO_COLOURS[name],
                     font=self.F_BOLD).pack(side="right", padx=(10, 0))
        for v in (self.var_proto, self.var_port, self.var_search):
            v.trace_add("write", lambda *_: self.schedule_refilter())

        pw = tk.PanedWindow(f, orient="vertical", bg=CREAM, bd=0, sashwidth=10,
                            sashrelief="flat", showhandle=False, opaqueresize=True)
        pw.pack(fill="both", expand=True)

        # ---- packet table ----
        tcard = Card(pw, pad=6, radius=12, height=300)
        cols = ("no", "time", "proto", "src", "dst", "len", "info")
        self.tree = ttk.Treeview(tcard.body, columns=cols, show="headings", selectmode="browse")
        heads = {"no": ("#", 60), "time": ("Time", 105), "proto": ("Protocol", 80),
                 "src": ("Source", 195), "dst": ("Destination", 195),
                 "len": ("Bytes", 65), "info": ("Info", 520)}
        for c, (t, w) in heads.items():
            self.tree.heading(c, text=t)
            self.tree.column(c, width=w, anchor="w" if c in ("src", "dst", "info") else "center",
                             stretch=(c == "info"))
        for name, col in PROTO_COLOURS.items():
            self.tree.tag_configure(name.lower(), foreground=col)
        self.tree.tag_configure("stripe", background=STRIPE)
        sb = ttk.Scrollbar(tcard.body, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.on_select)
        self.empty_lbl = tk.Label(tcard.body, text="", bg=PANEL, fg=MUTED,
                                  font=("Georgia", 13, "italic"))
        pw.add(tcard, stretch="always", minsize=130)

        # ---- detail panel ----
        dcard = Card(pw, pad=6, radius=12, height=240)
        self.detail = tk.Text(dcard.body, bg=PANEL, fg=INK, bd=0, padx=14, pady=8,
                              wrap="word", font=self.F_UI, height=8, insertbackground=INK,
                              highlightthickness=0, selectbackground=SELECT,
                              selectforeground=INK)
        dsb = ttk.Scrollbar(dcard.body, orient="vertical", command=self.detail.yview)
        self.detail.configure(yscrollcommand=dsb.set)
        dsb.pack(side="right", fill="y")
        self.detail.pack(side="left", fill="both", expand=True)
        d = self.detail
        d.tag_configure("title", font=self.F_H, foreground=INK, spacing3=2)
        d.tag_configure("h", foreground=AMBER, font=self.F_BOLD, spacing1=14, spacing3=4)
        d.tag_configure("explain", foreground=INK, background="#FFF1DD",
                        font=("Segoe UI", 11), lmargin1=12, lmargin2=12, rmargin=12,
                        spacing1=8, spacing3=8)
        d.tag_configure("k", foreground=MUTED)
        d.tag_configure("v", foreground=INK)
        d.tag_configure("mono", font=self.F_MONO, foreground="#5A4E3A")
        d.tag_configure("warn", foreground=AMBER)
        pw.add(dcard, stretch="always", minsize=110)

    def build_stats_tab(self):
        f = self.tab_stats
        mid = tk.Frame(f, bg=CREAM)
        mid.pack(fill="both", expand=True, pady=(12, 0))
        mid.columnconfigure(0, weight=1, uniform="c")
        mid.columnconfigure(1, weight=1, uniform="c")
        mid.rowconfigure(0, weight=1)
        left = Card(mid, pad=12, radius=14)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        self.lbl(left.body, "Protocols", fg=INK, font=self.F_H).pack(anchor="w")
        self.cv_proto = tk.Canvas(left.body, bg=PANEL, highlightthickness=0, height=170)
        self.cv_proto.pack(fill="both", expand=True)
        right = Card(mid, pad=12, radius=14)
        right.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        self.lbl(right.body, "Packets per second (last 60 s)", fg=INK,
                 font=self.F_H).pack(anchor="w")
        self.cv_rate = tk.Canvas(right.body, bg=PANEL, highlightthickness=0, height=170)
        self.cv_rate.pack(fill="both", expand=True)

        tables = tk.Frame(f, bg=CREAM)
        tables.pack(fill="both", expand=True, pady=(10, 0))
        self.top_trees = {}
        keys = (("src", "Top sources"), ("dst", "Top destinations"),
                ("port", "Top destination ports"))
        for i, (key, title) in enumerate(keys):
            tables.columnconfigure(i, weight=1, uniform="t")
            box = Card(tables, pad=10, radius=14)
            box.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 6, 0 if i == 2 else 6))
            self.lbl(box.body, title, fg=INK, font=self.F_H).pack(anchor="w", pady=(0, 6))
            t = ttk.Treeview(box.body, columns=("item", "n"), show="headings", height=5)
            t.heading("item", text="Item")
            t.heading("n", text="Packets")
            t.column("item", width=150)
            t.column("n", width=70, anchor="e")
            t.pack(fill="both", expand=True)
            self.top_trees[key] = t
        tables.rowconfigure(0, weight=1)

    def build_alerts_tab(self):
        f = self.tab_alerts
        tk.Label(f, bg=CREAM, fg=MUTED, font=self.F_UI, anchor="w",
                 text="Things worth a closer look. These are simple rules, not proof "
                      "of an attack.").pack(fill="x", pady=(12, 8))
        card = Card(f, pad=6, radius=12)
        card.pack(fill="both", expand=True)
        self.alert_tree = ttk.Treeview(card.body, columns=("time", "level", "msg", "why"),
                                       show="headings")
        for c, t, w in (("time", "Time", 80), ("level", "Level", 80),
                        ("msg", "What was detected", 420), ("why", "Why it matters", 560)):
            self.alert_tree.heading(c, text=t)
            self.alert_tree.column(c, width=w, anchor="w", stretch=(c == "why"))
        self.alert_tree.tag_configure("warn", foreground=AMBER)
        self.alert_tree.tag_configure("high", foreground=RED)
        self.alert_tree.pack(fill="both", expand=True)
        self.alert_empty = tk.Label(card.body, bg=PANEL, fg=MUTED,
                                    font=("Georgia", 13, "italic"),
                                    text="Nothing suspicious spotted yet")
        self.alert_empty.place(relx=0.5, rely=0.5, anchor="center")

    def build_help_tab(self):
        card = Card(self.tab_help, pad=8, radius=14)
        card.pack(fill="both", expand=True, pady=(12, 0))
        t = tk.Text(card.body, bg=PANEL, fg=INK, bd=0, padx=22, pady=14, wrap="word",
                    font=("Segoe UI", 11), highlightthickness=0)
        t.pack(fill="both", expand=True)
        t.tag_configure("h", foreground=AMBER, font=("Georgia", 13, "bold"),
                        spacing1=14, spacing3=4)
        sections = [
            ("What is a network sniffer?",
             "A program that listens to the data moving through a network and shows it to "
             "you. Data travels as small pieces called packets. Each packet has a header "
             "(who sent it, who it is for, which protocol and port) followed by the actual data."),
            ("How a packet is built",
             "[ IP header ]  source and destination address, TTL\n"
             "[ TCP / UDP / ICMP header ]  ports, flags, sequence numbers\n"
             "[ Data ]  the content, for example a web request or a DNS question"),
            ("Protocols you will see",
             "TCP - reliable connections (web, email).  UDP - fast, no connection (DNS, video "
             "calls).  ICMP - control messages such as ping.  DNS - turns names into IP "
             "addresses.  HTTP - web traffic that is NOT encrypted.  HTTPS (port 443) is "
             "encrypted, so you can see who talks to whom but not the content."),
            ("TCP flags",
             "SYN = start a connection, ACK = acknowledged, FIN = close politely, "
             "RST = abort, PSH = deliver now.  A new connection is SYN, SYN-ACK, ACK."),
            ("What does 'Save as CSV' do?",
             "It saves every captured packet into a spreadsheet-style file (.csv) with columns "
             "such as time, protocol, source, destination and size. Open it in Excel to sort, "
             "filter, make charts, or attach it to your report."),
            ("Try this",
             "1) Press Start and open a website.\n"
             "2) Set Protocol to DNS to see the names your computer looks up.\n"
             "3) Run 'ping google.com' and set Protocol to ICMP.\n"
             "4) Click any row to read what it means."),
            ("Please remember",
             "Only capture traffic on networks you own or have permission to monitor."),
        ]
        for title, body in sections:
            t.insert("end", title + "\n", "h")
            t.insert("end", body + "\n")
        t.configure(state="disabled")

    # --------------------------------------------------------------- welcome
    def show_welcome(self):
        d = self.detail
        d.configure(state="normal")
        d.delete("1.0", "end")
        d.insert("end", "Welcome\n", "title")
        d.insert("end", "Press ▶ Start to begin capturing. Then click any packet in the "
                        "table and its explanation will appear here.\n", "explain")
        d.configure(state="disabled")

    def set_state(self, text, colour):
        self.lbl_state.configure(text=text, fg=colour)

    # ------------------------------------------------------------- controls
    def start(self):
        if self.running:
            return
        host_ip = self.var_iface.get() or self.local_ip
        self.local_ip = host_ip
        self.stop_event = threading.Event()
        threading.Thread(target=self.capture_loop, args=(host_ip, self.stop_event),
                         daemon=True).start()
        self.running = True
        self.btn_start.set_enabled(False)
        self.btn_stop.set_enabled(True)
        self.cb_iface.configure(state="disabled")
        self.set_state(f"●  Capturing on {host_ip}", GREEN)

    def stop(self):
        if self.stop_event:
            self.stop_event.set()
        self.set_idle()

    def set_idle(self):
        self.running = False
        self.btn_start.set_enabled(True)
        self.btn_stop.set_enabled(False)
        if os.name == "nt":
            self.cb_iface.configure(state="readonly")
        self.set_state("●  Stopped" if self.counter else "●  Idle",
                       AMBER if self.counter else MUTED)

    def clear(self):
        self.tree.delete(*self.tree.get_children())
        self.alert_tree.delete(*self.alert_tree.get_children())
        self.reset_data()
        self.tabs.set_text(2, "Alerts (0)")
        self.alert_empty.place(relx=0.5, rely=0.5, anchor="center")
        self.selected = None
        self.show_welcome()
        self.update_counts()
        self.refresh_stats()

    def export_csv(self):
        if not self.packets:
            messagebox.showinfo("Save as CSV", "There are no packets to save yet.\n"
                                               "Press Start and capture some traffic first.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".csv", filetypes=[("CSV file (opens in Excel)", "*.csv")],
            initialfile=f"capture_{datetime.now():%Y%m%d_%H%M%S}.csv")
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["no", "time", "protocol", "src", "src_port", "dst",
                            "dst_port", "bytes", "ttl", "flags", "info"])
                for no in self.order:
                    p = self.packets[no]
                    w.writerow([no, p["time"].isoformat(timespec="milliseconds"),
                                shown_name(p), p["src"], p["sport"] or "", p["dst"],
                                p["dport"] or "", p["length"], p["ttl"],
                                ",".join(p["flags"]), p["info"]])
            messagebox.showinfo("Saved", f"Saved {len(self.order)} packets to:\n{path}")
        except OSError as e:
            messagebox.showerror("Save failed", str(e))

    def on_close(self):
        self._closing = True
        if self.stop_event:
            self.stop_event.set()
        self.destroy()

    # ------------------------------------------------------ capture thread
    def capture_loop(self, host_ip, stop):
        sock = None
        is_win = os.name == "nt"
        try:
            try:
                sock, is_win = create_sniffer_socket(host_ip)
            except PermissionError:
                self.q.put(("perm", None))
                return
            except AttributeError:
                self.q.put(("error", "Raw packet capture is not supported on this system."))
                return
            except OSError as e:
                self.q.put(("error", f"Could not open the network socket:\n{e}\n\n"
                                     "Make sure you are running as Administrator."))
                return
            sock.settimeout(0.5)
            while not stop.is_set():
                try:
                    raw, _ = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    break
                pkt = decode_packet(raw, is_win)
                if pkt:
                    self.q.put(("pkt", pkt))
        finally:
            if sock is not None:
                if is_win:
                    try:
                        sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
                    except OSError:
                        pass
                sock.close()
            self.q.put(("stopped", None))

    def resolve_host(self, ip):
        def work():
            try:
                name = socket.gethostbyaddr(ip)[0]
            except OSError:
                name = ""
            self.q.put(("host", (ip, name)))
        self.host_cache[ip] = None              # mark as "in progress"
        threading.Thread(target=work, daemon=True).start()

    # ------------------------------------------------------- GUI-side loop
    def poll(self):
        if self._closing:
            return
        try:
            for _ in range(400):
                kind, data = self.q.get_nowait()
                if kind == "pkt":
                    self.handle_packet(data)
                elif kind == "perm":
                    self.set_idle()
                    messagebox.showerror(
                        "Permission denied",
                        "Windows only lets a program read network traffic when the window "
                        "that started it has Administrator rights.\n\n"
                        "Close this program, open VS Code with 'Run as administrator' "
                        "(the same way as when the sniffer showed packets before), and "
                        "run it again.")
                elif kind == "error":
                    self.set_idle()
                    messagebox.showerror("Cannot start capture", data)
                elif kind == "stopped":
                    if self.running and not (self.stop_event and self.stop_event.is_set()):
                        self.set_idle()
                elif kind == "host":
                    ip, name = data
                    self.host_cache[ip] = name
                    if self.selected and ip in (self.selected["src"], self.selected["dst"]):
                        self.show_details(self.selected)
        except queue.Empty:
            pass
        except tk.TclError:                      # window was closed
            return
        try:
            self.update_counts()
            self.after(100, self.poll)
        except tk.TclError:
            return

    def handle_packet(self, pkt):
        self.counter += 1
        no = self.counter
        pkt["no"] = no
        self.packets[no] = pkt
        self.order.append(no)
        self.sec_counter += 1
        self.total_bytes += pkt["length"]
        self.hosts.add(pkt["src"])
        self.hosts.add(pkt["dst"])
        self.proto_count[shown_name(pkt)] += 1
        self.src_count[pkt["src"]] += 1
        self.dst_count[pkt["dst"]] += 1
        if pkt["dport"]:
            self.port_count[pkt["dport"]] += 1

        if len(self.order) > MAX_PACKETS:
            old = self.order.popleft()
            self.packets.pop(old, None)
            if self.tree.exists(str(old)):
                self.tree.delete(str(old))
                self.shown_count -= 1

        if self.matches(pkt):
            self.insert_row(pkt)
        self.detect(pkt)

    def insert_row(self, pkt):
        name = shown_name(pkt)
        tags = [name.lower() if name in PROTO_COLOURS else "other"]
        if pkt["no"] % 2 == 0:
            tags.append("stripe")
        src = f"{pkt['src']}:{pkt['sport']}" if pkt["sport"] else pkt["src"]
        dst = f"{pkt['dst']}:{pkt['dport']}" if pkt["dport"] else pkt["dst"]
        self.tree.insert("", "end", iid=str(pkt["no"]), tags=tuple(tags),
                         values=(pkt["no"], pkt["time"].strftime("%H:%M:%S.%f")[:-3],
                                 name, src, dst, pkt["length"], pkt["info"]))
        self.shown_count += 1
        if self.var_auto.get():
            self.tree.see(str(pkt["no"]))

    # --------------------------------------------------------------- filters
    def matches(self, pkt):
        p = self.var_proto.get()
        if p in ("TCP", "UDP", "ICMP") and pkt["proto"] != p:
            return False
        if p in ("HTTP", "DNS") and pkt["app"] != p:
            return False
        port = self.var_port.get().strip()
        if port.isdigit() and int(port) not in (pkt["sport"], pkt["dport"]):
            return False
        text = self.var_search.get().strip().lower()
        if text:
            hay = f"{pkt['src']} {pkt['dst']} {pkt['info']} {shown_name(pkt)}".lower()
            if text not in hay:
                return False
        return True

    def schedule_refilter(self):
        if self._refilter_job:
            self.after_cancel(self._refilter_job)
        self._refilter_job = self.after(300, self.refilter)

    def refilter(self):
        self._refilter_job = None
        self.tree.delete(*self.tree.get_children())
        self.shown_count = 0
        for no in list(self.order)[-3000:]:          # show the most recent matches
            p = self.packets.get(no)
            if p and self.matches(p):
                self.insert_row(p)
        self.update_counts()

    # ------------------------------------------------------------ detections
    def add_alert(self, key, level, msg, why):
        if key in self.alert_keys:
            return
        self.alert_keys.add(key)
        self.alert_total += 1
        self.alert_empty.place_forget()
        self.alert_tree.insert("", 0, values=(datetime.now().strftime("%H:%M:%S"),
                                              level.upper(), msg, why),
                               tags=("high" if level == "high" else "warn",))
        self.tabs.set_text(2, f"Alerts ({self.alert_total})")

    def detect(self, pkt):
        low = pkt["payload"].lower()
        if pkt["proto"] == "TCP" and pkt.get("payload_len"):
            for port in (pkt["sport"], pkt["dport"]):
                if port in CLEARTEXT_PORTS:
                    self.add_alert(("clear", pkt["src"], pkt["dst"], port), "warn",
                                   f"Unencrypted {SERVICES.get(port, port)} traffic: "
                                   f"{pkt['src']} <-> {pkt['dst']}",
                                   "Data is sent as readable text. Anyone on the same network "
                                   "could read it. Encrypted versions (HTTPS, SFTP) are safer.")
                    break
        if low and any(k in low for k in (b"password=", b"passwd=", b"pwd=",
                                          b"authorization: basic")):
            self.add_alert(("cred", pkt["src"], pkt["dst"], pkt["dport"]), "high",
                           f"Possible password sent in cleartext: {pkt['src']} -> {pkt['dst']}",
                           "Login details travelling unencrypted can be stolen by anyone "
                           "capturing the traffic.")
        if pkt["proto"] == "TCP" and pkt["flags"] == ["SYN"]:
            self.syn_targets[pkt["src"]].add((pkt["dst"], pkt["dport"]))
            n = len(self.syn_targets[pkt["src"]])
            if n >= 20:
                self.add_alert(("scan", pkt["src"]), "high",
                               f"Possible port scan from {pkt['src']} ({n} different targets)",
                               "Many connection attempts to different ports is how scanners "
                               "look for open services.")

    # --------------------------------------------------------------- details
    def on_select(self, _event=None):
        sel = self.tree.selection()
        if not sel:
            return
        pkt = self.packets.get(int(sel[0]))
        if pkt:
            self.selected = pkt
            for ip in (pkt["src"], pkt["dst"]):
                if ip not in self.host_cache:
                    self.resolve_host(ip)
            self.show_details(pkt)

    def host_label(self, ip):
        name = self.host_cache.get(ip)
        tag = " (your computer)" if ip == self.local_ip else ""
        return f"{ip}{tag}" + (f"  [{name}]" if name else "")

    def show_details(self, pkt):
        d = self.detail
        d.configure(state="normal")
        d.delete("1.0", "end")

        def row(k, v):
            d.insert("end", f"  {k:<16}", "k")
            d.insert("end", f"{v}\n", "v")

        d.insert("end", f"Packet #{pkt['no']}  ·  {shown_name(pkt)}  ·  {pkt['length']} bytes\n", "title")
        d.insert("end", "WHAT IS HAPPENING\n", "h")
        d.insert("end", explain(pkt, self.local_ip) + "\n", "explain")

        d.insert("end", "LAYER 3 - IP HEADER (addresses)\n", "h")
        row("Source", self.host_label(pkt["src"]))
        row("Destination", self.host_label(pkt["dst"]))
        row("TTL", f"{pkt['ttl']}  (hops left before the packet is dropped)")
        row("Header length", f"{pkt['ip_header_len']} bytes")
        row("Total length", f"{pkt['total_len']} bytes")

        if pkt["proto"] in ("TCP", "UDP"):
            d.insert("end", f"LAYER 4 - {pkt['proto']} HEADER (ports)\n", "h")
            for label, port in (("Source port", pkt["sport"]), ("Dest. port", pkt["dport"])):
                s = SERVICES.get(port)
                row(label, f"{port}" + (f"  ({s})" if s else ""))
            if pkt["proto"] == "TCP":
                fl = pkt["flags"]
                row("Flags", ",".join(fl) or "none")
                for f_ in fl:
                    d.insert("end", f"{'':<18}{f_}: {FLAG_MEANING[f_]}\n", "k")
                row("Sequence no.", pkt["seq"])
                row("Ack no.", pkt["ack"])
                row("Window size", f"{pkt['window']}  (how much data the sender can receive)")
        elif pkt["proto"] == "ICMP":
            d.insert("end", "LAYER 4 - ICMP HEADER\n", "h")
            row("Type", f"{pkt['icmp']['type']}  ({ICMP_TYPES.get(pkt['icmp']['type'], 'other')})")
            row("Code", pkt["icmp"]["code"])

        d.insert("end", "DATA (PAYLOAD)\n", "h")
        n = pkt.get("payload_len", 0)
        if not n:
            d.insert("end", "  No data in this packet (it only carries header information).\n", "k")
        elif 443 in (pkt["sport"], pkt["dport"]):
            d.insert("end", f"  {n} bytes of encrypted data - unreadable by design.\n", "k")
        else:
            d.insert("end", f"  {n} bytes. Preview:\n", "k")
            d.insert("end", printable(pkt["payload"]) + "\n", "mono")

        d.insert("end", "HEX DUMP (start of packet)\n", "h")
        d.insert("end", hexdump(pkt["raw"]) + "\n", "mono")
        d.configure(state="disabled")

    # ------------------------------------------------------------ statistics
    def update_counts(self):
        self.kpi["packets"].set(f"{self.counter:,}")
        self.kpi["bytes"].set(self.fmt_bytes(self.total_bytes))
        self.kpi["rate"].set(str(self.rate_history[-1]))
        self.kpi["hosts"].set(str(len(self.hosts)))
        self.kpi["alerts"].set(str(self.alert_total))
        self.lbl_counts.configure(
            text=f"Showing {self.shown_count:,} of {self.counter:,} packets")
        if self.shown_count == 0:
            if self.counter:
                msg = "No packets match your filters"
            elif self.running:
                msg = "Listening...  open a website or run ping to create traffic"
            else:
                msg = "Press ▶ Start to begin capturing"
            if msg != self._empty_msg:
                self._empty_msg = msg
                self.empty_lbl.configure(text=msg)
            self.empty_lbl.place(relx=0.5, rely=0.5, anchor="center")
        elif self._empty_msg is not None:
            self._empty_msg = None
            self.empty_lbl.place_forget()

    def tick(self):
        if self._closing:
            return
        if self.running:
            self.rate_history.append(self.sec_counter)
        self.sec_counter = 0
        if self.tabs.current == 1:                      # only redraw when visible
            self.refresh_stats()
        try:
            self.after(1000, self.tick)
        except tk.TclError:
            return

    def refresh_stats(self):
        for key, counter in (("src", self.src_count), ("dst", self.dst_count)):
            self.fill_top(self.top_trees[key], counter.most_common(6))
        self.fill_top(self.top_trees["port"],
                      [(f"{p} {SERVICES.get(p, '')}".strip(), n)
                       for p, n in self.port_count.most_common(6)])
        self.draw_protocols()
        self.draw_rate()

    @staticmethod
    def fmt_bytes(n):
        for unit in ("B", "KB", "MB", "GB"):
            if n < 1024:
                return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
            n /= 1024
        return f"{n:.1f} TB"

    @staticmethod
    def fill_top(tree, rows):
        tree.delete(*tree.get_children())
        for item, n in rows:
            tree.insert("", "end", values=(item, n))

    def draw_protocols(self):
        c = self.cv_proto
        c.delete("all")
        w, h = c.winfo_width(), c.winfo_height()
        items = self.proto_count.most_common(7)
        if not items:
            c.create_text(w / 2, h / 2, text="No data yet - press Start", fill=MUTED,
                          font=("Georgia", 12, "italic"))
            return
        total = sum(self.proto_count.values())
        row_h = min(34, (h - 10) / len(items))
        x0 = 70
        track = max(w - x0 - 160, 40)
        for i, (name, n) in enumerate(items):
            y = 8 + i * row_h
            frac = n / total
            colour = PROTO_COLOURS.get(name, PROTO_COLOURS["OTHER"])
            c.create_text(6, y + row_h / 2, anchor="w", text=name, fill=INK, font=self.F_BOLD)
            round_rect(c, x0, y + 6, x0 + track, y + row_h - 6, 6, fill=PANEL2, outline="")
            round_rect(c, x0, y + 6, x0 + max(track * frac, 12), y + row_h - 6, 6,
                       fill=colour, outline="")
            c.create_text(x0 + track + 10, y + row_h / 2, anchor="w", fill=MUTED,
                          text=f"{n:,}  ({frac * 100:.1f}%)")

    def draw_rate(self):
        c = self.cv_rate
        c.delete("all")
        w, h = c.winfo_width(), c.winfo_height()
        data = list(self.rate_history)
        pad_l, pad_b, pad_t, pad_r = 42, 22, 10, 14
        maxv = max(max(data), 1)
        base = h - pad_b
        for i in range(5):
            y = pad_t + i * (base - pad_t) / 4
            c.create_line(pad_l, y, w - pad_r, y, fill=GRID)
            c.create_text(pad_l - 6, y, anchor="e", fill=MUTED, font=("Segoe UI", 8),
                          text=f"{maxv * (1 - i / 4):.0f}")
        pts = []
        for i, v in enumerate(data):
            x = pad_l + i * (w - pad_l - pad_r) / (len(data) - 1)
            y = base - (v / maxv) * (base - pad_t)
            pts += [x, y]
        c.create_polygon(*pts, pts[-2], base, pts[0], base, fill="#FDE6C6", outline="")
        c.create_line(*pts, fill=ACCENT, width=2)
        c.create_text(pad_l, h - 8, anchor="w", text="60 s ago", fill=MUTED, font=("Segoe UI", 8))
        c.create_text(w - pad_r, h - 8, anchor="e", text="now", fill=MUTED, font=("Segoe UI", 8))


def main():
    if os.name == "nt":                     # crisp text on high-DPI Windows screens
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:  # noqa: BLE001
            pass
    SnifferApp().mainloop()


if __name__ == "__main__":
    main()