"""
Simple Packet Tracer + SIEM demo (single file)
- Tkinter GUI
- Generates simulated packets every 5 seconds (timeline interval configurable)
- Packet pane, SIEM pane (Treeview), timeline canvas
- Start / Stop / Export logs
Run with Python 3 (no external deps).
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import random
from datetime import datetime
import csv

# -------------------------
# Configuration / constants
# -------------------------
TIMELINE_INTERVAL_MS = 5000  # 5000 ms => 5 seconds
CANVAS_WIDTH = 800
CANVAS_HEIGHT = 120
MAX_MARKERS = 50  # max timeline markers to keep visible

# -------------------------
# Helpers: packet & SIEM rules
# -------------------------
def random_ipv4():
    return "{}.{}.{}.{}".format(
        random.randint(1, 223),
        random.randint(0, 255),
        random.randint(0, 255),
        random.randint(1, 254),
    )

protocols = ["TCP", "UDP", "ICMP", "HTTP", "HTTPS", "DNS"]

def generate_packet():
    pkt = {
        "time": datetime.now(),
        "src": random_ipv4(),
        "dst": random_ipv4(),
        "proto": random.choice(protocols),
        "size": random.randint(40, 1500),
        "sport": random.randint(1, 65535),
        "dport": random.choice([80, 443, 53, 22, 21, 25, random.randint(1024, 65535)]),
        "flags": random.choice(["S", "A", "F", "P", "-"])
    }
    return pkt

# Basic SIEM detection rules
BLACKLISTED_PREFIXES = ["192.0.2.", "198.51.100.", "203.0.113."]  # example "bogus" test ranges
SUSPICIOUS_PORTS = {22, 23, 3389, 5900}
SYN_FLOOD_THRESHOLD = 5  # naive count threshold per short window

# Keep a tiny sliding window for SYN counts
syn_counts = {}

def evaluate_siem(packet):
    """
    Return list of SIEM events (strings) for the given packet, empty list if none.
    """
    events = []
    # 1) blacklisted source
    if any(packet["src"].startswith(pfx) for pfx in BLACKLISTED_PREFIXES):
        events.append(("Blacklisted source", "HIGH"))

    # 2) suspicious destination port
    if packet["dport"] in SUSPICIOUS_PORTS:
        events.append((f"Connection to sensitive port {packet['dport']}", "MEDIUM"))

    # 3) SYN flood heuristic: count SYN flags per src in short runtime
    # Keep only recent counts: we use seconds as key
    now_s = int(packet["time"].timestamp())
    if packet["flags"] == "S" and packet["proto"] == "TCP":
        syn_counts.setdefault(packet["src"], []).append(now_s)
        # cleanup older than 60 seconds
        syn_counts[packet["src"]] = [t for t in syn_counts[packet["src"]] if now_s - t <= 60]
        if len(syn_counts[packet["src"]]) >= SYN_FLOOD_THRESHOLD:
            events.append(("Possible SYN flood from " + packet["src"], "CRITICAL"))

    # 4) Large packet size
    if packet["size"] > 1400:
        events.append(("Large packet size (>1400 bytes)", "LOW"))

    return events

# -------------------------
# GUI Application
# -------------------------
class SiemPacketApp:
    def __init__(self, root):
        self.root = root
        root.title("Packet Tracer + SIEM — Timeline 5s")
        root.geometry("1000x700")

        self.running = False
        self.interval = TIMELINE_INTERVAL_MS
        self.packet_log = []   # list of packets
        self.siem_log = []     # list of (time, message, level, packet)
        self.timeline_markers = []

        self._build_ui()

    def _build_ui(self):
        # Top controls
        ctrl_frame = ttk.Frame(self.root)
        ctrl_frame.pack(fill="x", padx=8, pady=6)

        self.start_btn = ttk.Button(ctrl_frame, text="Start", command=self.start)
        self.start_btn.pack(side="left")
        self.stop_btn = ttk.Button(ctrl_frame, text="Stop", command=self.stop, state="disabled")
        self.stop_btn.pack(side="left", padx=(6,0))

        ttk.Label(ctrl_frame, text="Interval (sec):").pack(side="left", padx=(10,0))
        self.interval_var = tk.IntVar(value=self.interval // 1000)
        self.interval_spin = ttk.Spinbox(ctrl_frame, from_=1, to=60, textvariable=self.interval_var, width=4, command=self._update_interval)
        self.interval_spin.pack(side="left")

        self.export_btn = ttk.Button(ctrl_frame, text="Export Logs (CSV)", command=self.export_logs)
        self.export_btn.pack(side="right")

        # Main panes
        main_pane = ttk.Panedwindow(self.root, orient="horizontal")
        main_pane.pack(fill="both", expand=True, padx=8, pady=6)

        # Left: Packet tracer + timeline
        left_frame = ttk.Frame(main_pane, width=520)
        main_pane.add(left_frame, weight=1)

        # Packet list
        pb_label = ttk.Label(left_frame, text="Packet Tracer (recent packets)")
        pb_label.pack(anchor="w")
        self.pkt_list = tk.Listbox(left_frame, height=12)
        self.pkt_list.pack(fill="x", padx=2, pady=2)

        # Timeline canvas
        tl_label = ttk.Label(left_frame, text="Timeline (new markers every interval)")
        tl_label.pack(anchor="w", pady=(8,0))
        self.canvas = tk.Canvas(left_frame, width=CANVAS_WIDTH, height=CANVAS_HEIGHT, bg="#111111")
        self.canvas.pack(fill="x", padx=2, pady=2)
        self.canvas.create_text(10,10, anchor="nw", text="Newest ->", fill="#a9a9a9")

        # Right: SIEM events
        right_frame = ttk.Frame(main_pane, width=380)
        main_pane.add(right_frame, weight=0)

        siem_label = ttk.Label(right_frame, text="SIEM Events")
        siem_label.pack(anchor="w")

        # Treeview for SIEM: columns time, level, message
        cols = ("time", "level", "message")
        self.siem_tree = ttk.Treeview(right_frame, columns=cols, show="headings", height=20)
        self.siem_tree.heading("time", text="Time")
        self.siem_tree.heading("level", text="Level")
        self.siem_tree.heading("message", text="Message")
        self.siem_tree.column("time", width=120)
        self.siem_tree.column("level", width=80)
        self.siem_tree.column("message", width=300)
        self.siem_tree.pack(fill="both", expand=True, padx=2, pady=2)

        # bottom: packet detail area
        det_frame = ttk.Frame(self.root)
        det_frame.pack(fill="x", padx=8, pady=(4,8))
        ttk.Label(det_frame, text="Selected Packet Details").pack(anchor="w")
        self.detail_text = tk.Text(det_frame, height=6, state="disabled")
        self.detail_text.pack(fill="x")

        # Bind selection event
        self.pkt_list.bind("<<ListboxSelect>>", self.on_packet_select)
        self.siem_tree.bind("<<TreeviewSelect>>", self.on_siem_select)

        # status bar
        self.status_var = tk.StringVar(value="Stopped")
        status = ttk.Label(self.root, textvariable=self.status_var, relief="sunken", anchor="w")
        status.pack(fill="x", side="bottom")

    def _update_interval(self):
        val = max(1, int(self.interval_var.get()))
        self.interval = val * 1000
        self.status_var.set(f"Interval set to {val} seconds")
        # if running, restart schedule quickly
        if self.running:
            # stop current and restart - easiest: toggle
            self.stop()
            self.root.after(200, self.start)

    def start(self):
        if not self.running:
            self.running = True
            self.start_btn.config(state="disabled")
            self.stop_btn.config(state="normal")
            self.status_var.set("Running")
            # schedule first tick soon
            self._tick()

    def stop(self):
        self.running = False
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self.status_var.set("Stopped")

    def _tick(self):
        # called every self.interval ms while running
        if not self.running:
            return
        pkt = generate_packet()
        self.packet_log.append(pkt)
        # update packet list
        txt = f"{pkt['time'].strftime('%H:%M:%S')} {pkt['src']}:{pkt['sport']} -> {pkt['dst']}:{pkt['dport']} {pkt['proto']} {pkt['size']}B"
        self.pkt_list.insert(0, txt)
        # keep list manageable
        if self.pkt_list.size() > 200:
            self.pkt_list.delete(200, tk.END)

        # evaluate SIEM rules
        events = evaluate_siem(pkt)
        for ev, level in events:
            record = (pkt["time"], ev, level, pkt)
            self.siem_log.append(record)
            self.siem_tree.insert("", 0, values=(pkt["time"].strftime("%Y-%m-%d %H:%M:%S"), level, ev))

        # update timeline canvas with a marker
        self._add_timeline_marker(pkt)

        # show a brief status
        self.status_var.set(f"Last packet at {pkt['time'].strftime('%H:%M:%S')} ({len(events)} SIEM events)")

        # schedule next
        self.root.after(self.interval, self._tick)

    def _add_timeline_marker(self, pkt):
        # Represent a marker as a small oval with color based on severity
        x = CANVAS_WIDTH - 20  # new marker at right; older markers will be shifted left
        y = CANVAS_HEIGHT // 2
        # determine color
        # if any SIEM event for this packet, color by most severe level
        levels = [rec[2] for rec in self.siem_log if rec[0] == pkt["time"]]
        color = "#00cc00"  # green default
        if any(l == "CRITICAL" for l in levels):
            color = "#ff0000"
        elif any(l == "HIGH" for l in levels):
            color = "#ff6600"
        elif any(l == "MEDIUM" for l in levels):
            color = "#ffcc00"
        elif any(l == "LOW" for l in levels):
            color = "#cccccc"

        # create marker (circle) with small label
        r = 8
        marker = self.canvas.create_oval(x-r, y-r, x+r, y+r, fill=color, outline="")
        tlabel = self.canvas.create_text(x, y + 18, text=pkt["time"].strftime("%H:%M:%S"), fill="#ddd", font=("Helvetica", 8))
        # store as tuple
        self.timeline_markers.insert(0, (marker, tlabel))

        # shift older markers leftwards
        shift_amount = 30
        for i, (m, txt) in enumerate(self.timeline_markers[1:], start=1):
            # move each by -shift_amount (left)
            self.canvas.move(m, -shift_amount, 0)
            self.canvas.move(txt, -shift_amount, 0)

        # remove markers if too many
        if len(self.timeline_markers) > MAX_MARKERS:
            # delete oldest (right-most)
            old_marker, old_text = self.timeline_markers.pop()
            self.canvas.delete(old_marker)
            self.canvas.delete(old_text)

    def on_packet_select(self, event):
        sel = event.widget.curselection()
        if not sel:
            return
        idx = sel[0]
        # listbox is reversed (newest at index 0), we inserted text only; match packet_log accordingly
        # packet_log appended in chronological order, so newest is last
        # but listbox index 0 = last element of packet_log
        listbox_index = idx
        pkt_idx = len(self.packet_log) - 1 - listbox_index
        if 0 <= pkt_idx < len(self.packet_log):
            pkt = self.packet_log[pkt_idx]
            self._show_packet_details(pkt)

    def on_siem_select(self, event):
        sel = self.siem_tree.selection()
        if not sel:
            return
        item = sel[0]
        vals = self.siem_tree.item(item, "values")
        # find the matching siem_log entry by time+message (naive)
        tstr, level, msg = vals
        # find in siem_log
        for rec in reversed(self.siem_log):
            if rec[0].strftime("%Y-%m-%d %H:%M:%S") == tstr and rec[1] == msg and rec[2] == level:
                pkt = rec[3]
                self._show_packet_details(pkt)
                break

    def _show_packet_details(self, pkt):
        txt = (
            f"Timestamp: {pkt['time'].strftime('%Y-%m-%d %H:%M:%S')}\n"
            f"Source: {pkt['src']}:{pkt['sport']}\n"
            f"Destination: {pkt['dst']}:{pkt['dport']}\n"
            f"Protocol: {pkt['proto']}\n"
            f"Size: {pkt['size']} bytes\n"
            f"Flags: {pkt['flags']}\n"
        )
        self.detail_text.config(state="normal")
        self.detail_text.delete("1.0", tk.END)
        self.detail_text.insert(tk.END, txt)
        self.detail_text.config(state="disabled")

    def export_logs(self):
        if not self.packet_log and not self.siem_log:
            messagebox.showinfo("Export Logs", "No logs to export.")
            return
        file = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV files","*.csv")], title="Save logs to CSV")
        if not file:
            return
        # write two sections into CSV: PACKETS then SIEM
        try:
            with open(file, "w", newline='', encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["PACKET_LOG"])
                writer.writerow(["time","src","sport","dst","dport","proto","size","flags"])
                for p in self.packet_log:
                    writer.writerow([p["time"].strftime("%Y-%m-%d %H:%M:%S"), p["src"], p["sport"], p["dst"], p["dport"], p["proto"], p["size"], p["flags"]])
                writer.writerow([])
                writer.writerow(["SIEM_LOG"])
                writer.writerow(["time","level","message","related_src","related_dst"])
                for rec in self.siem_log:
                    t, msg, level, pkt = rec
                    writer.writerow([t.strftime("%Y-%m-%d %H:%M:%S"), level, msg, pkt.get("src"), pkt.get("dst")])
            messagebox.showinfo("Export Logs", f"Logs saved to {file}")
        except Exception as e:
            messagebox.showerror("Export Failed", str(e))


if __name__ == "__main__":
    root = tk.Tk()
    app = SiemPacketApp(root)
    root.mainloop()
