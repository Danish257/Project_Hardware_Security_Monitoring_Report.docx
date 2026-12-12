"""Project 30 - Hardware-Level Security Monitoring System.

Python desktop simulation. Run: py simulation.py
The virtual CPU is an educational model, not real hardware instrumentation.
Only the Python standard library is required.
"""

import argparse
import csv
import json
import sys
from datetime import datetime
from pathlib import Path

try:
    import tkinter as tk
    from tkinter import filedialog, font as tkfont, messagebox, ttk
except ImportError:
    tk = None


class HardwareMonitor:
    MEMORY_SIZE = 256
    PROTECTED_START = 0x80
    PROTECTED_END = 0xBF
    BASELINES = {"SP": 0xFF00, "CS": 0x1000, "DS": 0x2000}

    def __init__(self):
        self.reset()

    def reset(self):
        self.mode = "USER"
        self.registers = {
            "AX": 0, "BX": 0, "CX": 0, "DX": 0,
            "SP": 0xFF00, "CS": 0x1000, "DS": 0x2000, "IP": 0x100,
        }
        self.flags = 0x0202
        self.memory = bytearray(self.MEMORY_SIZE)
        self.counts = dict(total=0, allowed=0, blocked=0, detected=0, alerts=0)
        self.events = []

    @staticmethod
    def require_integer(value, name):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(name + " must be an integer.")

    def record(self, decision, message, detail):
        self.counts["total"] += 1
        self.counts[decision.lower()] += 1
        if decision in ("BLOCKED", "DETECTED"):
            self.counts["alerts"] += 1
            self.flags |= 1  # Virtual CF indicates a block/detection.
        else:
            self.flags &= 0xFFFE
        self.registers["CX"] = self.counts["total"] & 0xFFFF
        self.registers["IP"] = (self.registers["IP"] + 1) & 0xFFFF
        event = {
            "number": self.counts["total"],
            "time": datetime.now().isoformat(timespec="seconds"),
            "mode": self.mode,
            "decision": decision,
            "message": message,
            "detail": detail,
        }
        self.events.append(event)
        return event

    def set_mode(self, mode):
        mode = mode.upper()
        if mode not in ("USER", "SUPERVISOR"):
            raise ValueError("Choose USER or SUPERVISOR.")
        self.mode = mode

    def memory_check(self, address):
        self.require_integer(address, "Address")
        self.registers["BX"] = address & 0xFFFF
        if not 0 <= address < self.MEMORY_SIZE:
            return self.record("BLOCKED", "Address is outside virtual memory.", address)
        if self.PROTECTED_START <= address <= self.PROTECTED_END and self.mode == "USER":
            return self.record("BLOCKED", "USER access to protected memory rejected.", address)
        return None

    def read_memory(self, address):
        denied = self.memory_check(address)
        if denied is not None:
            return denied
        value = self.memory[address]
        self.registers["AX"] = value
        if value == 0:
            self.flags |= 0x40  # Virtual ZF.
        else:
            self.flags &= 0xFFBF
        return self.record("ALLOWED", "Memory read: {:02X}h.".format(value), address)

    def write_memory(self, address, value):
        self.require_integer(value, "Byte value")
        if not 0 <= value <= 0xFF:
            raise ValueError("A byte must be between 00h and FFh.")
        denied = self.memory_check(address)
        if denied is not None:
            return denied
        self.memory[address] = value
        return self.record("ALLOWED", "Memory write: {:02X}h.".format(value), address)

    def request_interrupt(self, vector):
        self.require_integer(vector, "Interrupt vector")
        if not 0 <= vector <= 0xFF:
            raise ValueError("An interrupt vector must be between 00h and FFh.")
        self.registers["DX"] = vector
        permitted = vector in (0x21, 0x60) or (vector == 0x13 and self.mode == "SUPERVISOR")
        if permitted:
            return self.record("ALLOWED", "Simulated interrupt passed the policy.", vector)
        return self.record("BLOCKED", "Disallowed simulated interrupt.", vector)

    def privileged_operation(self, operation):
        operation = operation.upper()
        if operation not in ("CLI", "STI"):
            raise ValueError("Choose CLI or STI.")
        if self.mode == "USER":
            return self.record("BLOCKED", "USER {} blocked; virtual IF unchanged.".format(operation), operation)
        if operation == "CLI":
            self.flags &= 0xFDFF
        else:
            self.flags |= 0x200
        return self.record("ALLOWED", "SUPERVISOR {} changed virtual IF.".format(operation), operation)

    def change_register(self, name, value):
        name = name.upper()
        if name not in self.registers:
            raise ValueError("Unknown virtual register.")
        if name in ("CX", "IP"):
            raise ValueError("CX and IP track events automatically. Choose AX, BX, DX, SP, CS or DS.")
        self.require_integer(value, "Register value")
        if not 0 <= value <= 0xFFFF:
            raise ValueError("A register value must be between 0000h and FFFFh.")
        self.registers[name] = value
        if name in self.BASELINES and value != self.BASELINES[name]:
            self.registers[name] = self.BASELINES[name]
            message = "Unexpected {}={:04X}h detected; baseline {:04X}h restored.".format(
                name, value, self.BASELINES[name]
            )
            return self.record("DETECTED", message, value)
        return self.record("ALLOWED", "Virtual {} change accepted.".format(name), value)

    def snapshot(self):
        return {
            "project": "30 - Hardware-Level Security Monitoring System",
            "scope": "Educational simulation of virtual CPU state",
            "mode": self.mode,
            "registers": dict(self.registers),
            "flags": self.flags,
            "counts": dict(self.counts),
            "memory": list(self.memory),
            "events": list(self.events),
        }


# Each scenario reaches the same policy methods used by the manual controls.
DEMO_STEPS = [
    ("Read normal memory 0020h", "USER", "read_memory", (0x20,), "ALLOWED"),
    ("Write 2Ah to normal memory 0020h", "USER", "write_memory", (0x20, 0x2A), "ALLOWED"),
    ("Read 0020h and observe AX / ZF", "USER", "read_memory", (0x20,), "ALLOWED"),
    ("Attempt protected write at 0090h", "USER", "write_memory", (0x90, 0xAA), "BLOCKED"),
    ("Attempt protected read at 0090h", "USER", "read_memory", (0x90,), "BLOCKED"),
    ("Read outside memory at 0100h", "USER", "read_memory", (0x100,), "BLOCKED"),
    ("Request allowed interrupt 21h", "USER", "request_interrupt", (0x21,), "ALLOWED"),
    ("Request restricted interrupt 13h", "USER", "request_interrupt", (0x13,), "BLOCKED"),
    ("Request unknown interrupt FFh", "USER", "request_interrupt", (0xFF,), "BLOCKED"),
    ("Attempt privileged CLI in USER", "USER", "privileged_operation", ("CLI",), "BLOCKED"),
    ("Tamper with SP; restore FF00h", "USER", "change_register", ("SP", 4), "DETECTED"),
    ("Tamper with CS; restore 1000h", "USER", "change_register", ("CS", 4), "DETECTED"),
    ("SUPERVISOR writes AAh to 0090h", "SUPERVISOR", "write_memory", (0x90, 0xAA), "ALLOWED"),
    ("SUPERVISOR reads protected 0090h", "SUPERVISOR", "read_memory", (0x90,), "ALLOWED"),
    ("SUPERVISOR requests interrupt 13h", "SUPERVISOR", "request_interrupt", (0x13,), "ALLOWED"),
    ("SUPERVISOR CLI clears virtual IF", "SUPERVISOR", "privileged_operation", ("CLI",), "ALLOWED"),
    ("SUPERVISOR STI sets virtual IF", "SUPERVISOR", "privileged_operation", ("STI",), "ALLOWED"),
    ("Tamper with DS; restore 2000h", "SUPERVISOR", "change_register", ("DS", 4), "DETECTED"),
]


class DemoRunner:
    def __init__(self, monitor):
        self.monitor = monitor
        self.position = 0

    def next_step(self):
        if self.position >= len(DEMO_STEPS):
            return None
        title, mode, operation, arguments, _expected = DEMO_STEPS[self.position]
        self.monitor.set_mode(mode)
        event = getattr(self.monitor, operation)(*arguments)
        self.position += 1
        return title, event

    def reset(self):
        self.monitor.reset()
        self.position = 0


def run_demo(monitor, verbose=True):
    runner = DemoRunner(monitor)
    runner.reset()
    while runner.position < len(DEMO_STEPS):
        title, event = runner.next_step()
        if verbose:
            print("{:02d}. [{}] {}".format(runner.position, event["decision"], title))
            print("    " + event["message"])
    if verbose:
        print("\n18 events | 9 allowed | 6 blocked | 3 detected/restored | 9 alerts")
    return monitor.snapshot()


def write_evidence(monitor, path, kind):
    """Save an exclusive new file. A user's previous evidence is preserved."""
    if kind not in ("json", "csv"):
        raise ValueError("Choose JSON or CSV export.")
    path = Path(path)
    with path.open("x", encoding="utf-8", newline="") as stream:
        if kind == "json":
            json.dump(monitor.snapshot(), stream, indent=2)
            stream.write("\n")
        elif kind == "csv":
            fields = ("number", "time", "mode", "decision", "message", "detail")
            writer = csv.DictWriter(stream, fieldnames=fields)
            writer.writeheader()
            writer.writerows(monitor.events)
    return path


class SimulationApp:
    BG = "#090f1c"
    NAVY = "#0d1729"
    CARD = "#121f33"
    INPUT = "#0b1627"
    BORDER = "#283b55"
    INK = "#e6edf8"
    MUTED = "#a3b4cc"
    ACCENT = "#76b4ff"
    GREEN = "#65dfac"
    RED = "#ff8196"
    AMBER = "#f5c86a"
    PURPLE = "#c1a3ff"

    def __init__(self, root):
        self.root = root
        self.monitor = HardwareMonitor()
        self.runner = DemoRunner(self.monitor)
        self.running = False
        self.timer = None
        self.selected_address = 0x90
        self.last_snapshot = self.monitor.snapshot()
        self.manual_controls = []
        self.memory_items = []
        self.memory_values = []
        self.register_variables = {}
        self.register_widgets = {}
        self.counter_variables = {}
        self.root.title("Project 30 | Hardware Security Monitor - Python Simulation")
        self.root.geometry("1240x900")
        self.root.minsize(1050, 820)
        self.root.configure(bg=self.BG)
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self._styles()
        self._build()
        self.render()

    def _styles(self):
        families = set(tkfont.families(self.root))
        self.ui_font = next((name for name in ("Segoe UI", "DejaVu Sans", "Arial") if name in families), "TkDefaultFont")
        self.mono_font = next((name for name in ("Cascadia Mono", "Consolas", "DejaVu Sans Mono", "Courier") if name in families), "TkFixedFont")
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(".", background=self.CARD, foreground=self.INK, bordercolor=self.BORDER,
                        lightcolor=self.BORDER, darkcolor=self.BORDER, troughcolor=self.INPUT)
        style.configure("TFrame", background=self.BG)
        style.configure("Card.TFrame", background=self.CARD)
        style.configure("TLabel", background=self.CARD, foreground=self.INK, font=(self.ui_font, 10))
        style.configure("Muted.TLabel", foreground=self.MUTED, background=self.CARD, font=(self.ui_font, 9))
        style.configure("Title.TLabel", foreground=self.INK, background=self.CARD, font=(self.ui_font, 11, "bold"))
        style.configure("Register.TLabel", background=self.INPUT, foreground=self.INK,
                        font=(self.mono_font, 12, "bold"), padding=(5, 4))
        style.configure("TButton", font=(self.ui_font, 10), padding=(10, 6), background="#1b2e48",
                        foreground=self.INK, bordercolor=self.BORDER, lightcolor="#1b2e48",
                        darkcolor="#1b2e48", focuscolor=self.ACCENT, relief="flat")
        style.map("TButton", background=[("disabled", self.CARD), ("pressed", "#213953"), ("active", "#294563")],
                  foreground=[("disabled", "#8195af"), ("active", self.INK)])
        style.configure("Primary.TButton", background="#326fc1", foreground="#ffffff",
                        lightcolor="#326fc1", darkcolor="#326fc1", bordercolor="#4388df")
        style.map("Primary.TButton", background=[("disabled", "#203654"), ("pressed", "#285b9e"), ("active", "#3c80d4")],
                  foreground=[("disabled", "#9bb0cd"), ("active", "#ffffff")])
        style.configure("Treeview", rowheight=26, font=(self.ui_font, 9), background=self.INPUT,
                        fieldbackground=self.INPUT, foreground=self.INK, bordercolor=self.BORDER)
        style.map("Treeview", background=[("selected", "#294b72")], foreground=[("selected", "#ffffff")])
        style.configure("Treeview.Heading", font=(self.ui_font, 9, "bold"), padding=6,
                        background="#1b2d45", foreground=self.MUTED, relief="flat")
        style.map("Treeview.Heading", background=[("active", "#233c59")], foreground=[("active", self.INK)])
        style.configure("TNotebook", background=self.CARD, borderwidth=0)
        style.configure("TNotebook.Tab", padding=(10, 7), font=(self.ui_font, 9), background=self.CARD,
                        foreground=self.MUTED, lightcolor=self.CARD, darkcolor=self.CARD, bordercolor=self.BORDER)
        style.map("TNotebook.Tab", background=[("selected", "#223955"), ("active", "#1a2b43")],
                  foreground=[("selected", self.ACCENT), ("active", self.INK)])
        style.configure("TCombobox", padding=4, background="#1b2e48", fieldbackground=self.INPUT,
                        foreground=self.INK, arrowcolor=self.MUTED, bordercolor=self.BORDER,
                        selectbackground="#294b72", selectforeground=self.INK)
        style.map("TCombobox", fieldbackground=[("disabled", self.CARD), ("readonly", self.INPUT)],
                  foreground=[("disabled", "#8195af"), ("readonly", self.INK)],
                  background=[("active", "#294563")], arrowcolor=[("disabled", "#8195af")])
        style.configure("TEntry", padding=5, fieldbackground=self.INPUT, foreground=self.INK,
                        insertcolor=self.INK, bordercolor=self.BORDER, selectbackground="#294b72",
                        selectforeground=self.INK)
        style.map("TEntry", fieldbackground=[("disabled", self.CARD)], foreground=[("disabled", "#8195af")],
                  bordercolor=[("focus", self.ACCENT)])
        style.configure("Vertical.TScrollbar", background="#2b405d", troughcolor=self.INPUT,
                        arrowcolor=self.MUTED, bordercolor=self.INPUT, lightcolor="#2b405d", darkcolor="#2b405d")
        style.map("Vertical.TScrollbar", background=[("active", "#42658d")])
        style.configure("Horizontal.TProgressbar", background=self.ACCENT, troughcolor=self.INPUT,
                        bordercolor=self.BORDER, lightcolor=self.ACCENT, darkcolor=self.ACCENT, thickness=8)
        self.root.option_add("*Font", "{{{}}} 10".format(self.ui_font))
        self.root.option_add("*TCombobox*Listbox.background", self.INPUT)
        self.root.option_add("*TCombobox*Listbox.foreground", self.INK)
        self.root.option_add("*TCombobox*Listbox.selectBackground", "#294b72")
        self.root.option_add("*TCombobox*Listbox.selectForeground", "#ffffff")

    def _card(self, parent, title):
        frame = ttk.Frame(parent, style="Card.TFrame", padding=12)
        ttk.Label(frame, text=title, style="Title.TLabel").pack(anchor="w", pady=(0, 8))
        return frame

    def _build(self):
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(4, weight=1)
        header = tk.Frame(self.root, bg=self.NAVY, padx=20, pady=12)
        header.grid(row=0, column=0, sticky="ew")
        tk.Label(header, text="HARDWARE SECURITY MONITOR", bg=self.NAVY, fg=self.INK,
                 font=(self.ui_font, 20, "bold")).pack(anchor="w")
        tk.Label(header, text="PROJECT 30  /  Python desktop simulation  /  Danish Javid",
                 bg=self.NAVY, fg=self.MUTED, font=(self.ui_font, 10)).pack(anchor="w", pady=(2, 0))

        toolbar = ttk.Frame(self.root, padding=(14, 10))
        toolbar.grid(row=1, column=0, sticky="ew")
        self.run_button = ttk.Button(toolbar, text="Run Full Demo", style="Primary.TButton", command=self.start_demo)
        self.run_button.pack(side="left", padx=(0, 6))
        self.step_button = ttk.Button(toolbar, text="Next Step", command=self.step_demo)
        self.step_button.pack(side="left", padx=4)
        self.pause_button = ttk.Button(toolbar, text="Pause", command=self.pause_demo)
        self.pause_button.pack(side="left", padx=4)
        ttk.Button(toolbar, text="Reset", command=self.reset).pack(side="left", padx=4)
        ttk.Button(toolbar, text="Save JSON", command=lambda: self.export("json")).pack(side="right", padx=4)
        ttk.Button(toolbar, text="Save CSV", command=lambda: self.export("csv")).pack(side="right", padx=4)
        self.speed = tk.StringVar(value="Normal")
        ttk.Combobox(toolbar, textvariable=self.speed, values=("Slow", "Normal", "Fast"), state="readonly", width=8).pack(side="right", padx=6)
        ttk.Label(toolbar, text="Demo speed", background=self.BG).pack(side="right")

        counters = ttk.Frame(self.root, padding=(14, 0, 14, 10))
        counters.grid(row=2, column=0, sticky="ew")
        colors = (self.INK, self.GREEN, self.RED, self.PURPLE, self.AMBER)
        for col, (name, label) in enumerate((("total", "EVENTS"), ("allowed", "ALLOWED"),
                                            ("blocked", "BLOCKED"), ("detected", "DETECTED / RESTORED"), ("alerts", "ALERTS"))):
            counters.columnconfigure(col, weight=1)
            cell = ttk.Frame(counters, style="Card.TFrame", padding=(12, 8))
            cell.grid(row=0, column=col, sticky="ew", padx=(0 if col == 0 else 7, 0))
            self.counter_variables[name] = tk.StringVar(value="0")
            tk.Frame(cell, bg=colors[col], height=2).pack(fill="x", pady=(0, 7))
            ttk.Label(cell, text=label, style="Muted.TLabel").pack(anchor="w")
            ttk.Label(cell, textvariable=self.counter_variables[name], foreground=colors[col],
                      font=(self.ui_font, 22, "bold")).pack(anchor="w")

        middle = ttk.Frame(self.root, padding=(14, 0, 14, 10))
        middle.grid(row=3, column=0, sticky="ew")
        middle.columnconfigure(0, minsize=370)
        middle.columnconfigure(1, weight=1)
        middle.rowconfigure(0, weight=1)
        controls = self._card(middle, "OPERATION CONTROLS")
        controls.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        controls.configure(width=355)
        mode_row = ttk.Frame(controls, style="Card.TFrame")
        mode_row.pack(fill="x")
        ttk.Label(mode_row, text="Privilege mode").pack(side="left")
        self.mode = tk.StringVar(value="USER")
        mode_box = ttk.Combobox(mode_row, textvariable=self.mode, values=("USER", "SUPERVISOR"), width=13, state="readonly")
        mode_box.pack(side="right")
        mode_box.bind("<<ComboboxSelected>>", self.change_mode)
        self.manual_controls.append((mode_box, "readonly"))
        ttk.Label(controls, text="All numeric inputs use hexadecimal.", style="Muted.TLabel").pack(anchor="w", pady=(8, 6))
        notebook = ttk.Notebook(controls)
        notebook.pack(fill="x")
        self.tabs = notebook
        pages = {}
        for title in ("Memory", "Interrupts", "Privilege", "Registers"):
            page = ttk.Frame(notebook, style="Card.TFrame", padding=(8, 10))
            notebook.add(page, text=title)
            pages[title] = page
        self.address = tk.StringVar(value="0090")
        self.byte_value = tk.StringVar(value="AA")
        self._entry_row(pages["Memory"], "Address", self.address)
        self._entry_row(pages["Memory"], "Byte value", self.byte_value)
        row = ttk.Frame(pages["Memory"], style="Card.TFrame")
        row.pack(fill="x", pady=7)
        self._action_button(row, "Read", self.read_memory).pack(side="left", expand=True, fill="x", padx=(0, 4))
        self._action_button(row, "Write", self.write_memory).pack(side="left", expand=True, fill="x", padx=(4, 0))
        self._action_button(pages["Memory"], "Normal read (0020h)", lambda: self.quick_read(0x20)).pack(fill="x", pady=3)
        self._action_button(pages["Memory"], "Out-of-bounds read (0100h)", lambda: self.quick_read(0x100)).pack(fill="x", pady=3)
        ttk.Label(pages["Memory"], text="Memory: 0000h-00FFh\nProtected: 0080h-00BFh", style="Muted.TLabel").pack(anchor="w", pady=(6, 0))

        self.vector = tk.StringVar(value="FF")
        self._entry_row(pages["Interrupts"], "Vector", self.vector)
        self._action_button(pages["Interrupts"], "Request Interrupt", self.request_interrupt).pack(fill="x", pady=8)
        ttk.Label(pages["Interrupts"], text="21h / 60h: allowed\n13h: SUPERVISOR only\nOther vectors: blocked", style="Muted.TLabel").pack(anchor="w", pady=8)
        self._action_button(pages["Privilege"], "CLI - clear virtual IF", lambda: self.privileged("CLI")).pack(fill="x", pady=5)
        self._action_button(pages["Privilege"], "STI - set virtual IF", lambda: self.privileged("STI")).pack(fill="x", pady=5)
        ttk.Label(pages["Privilege"], text="USER: operation is blocked.\nSUPERVISOR: virtual IF changes.", style="Muted.TLabel").pack(anchor="w", pady=10)
        self.register_name = tk.StringVar(value="SP")
        self.register_value = tk.StringVar(value="0004")
        row = ttk.Frame(pages["Registers"], style="Card.TFrame")
        row.pack(fill="x", pady=4)
        ttk.Label(row, text="Register").pack(side="left")
        register_box = ttk.Combobox(row, values=("AX", "BX", "DX", "SP", "CS", "DS"), textvariable=self.register_name, state="readonly", width=10)
        register_box.pack(side="right")
        self.manual_controls.append((register_box, "readonly"))
        self._entry_row(pages["Registers"], "New value", self.register_value)
        self._action_button(pages["Registers"], "Apply Register Change", self.change_register).pack(fill="x", pady=8)
        ttk.Label(pages["Registers"], text="SP / CS / DS: monitored baselines.\nCX / IP: automatic event tracking.", style="Muted.TLabel").pack(anchor="w", pady=6)

        self.outcome = tk.StringVar(value="READY")
        self.observation = tk.StringVar(value="Use the controls or run the full demo.")
        self.outcome_label = ttk.Label(controls, textvariable=self.outcome, font=(self.ui_font, 12, "bold"), foreground=self.INK)
        self.outcome_label.pack(anchor="w", pady=(12, 4))
        ttk.Label(controls, textvariable=self.observation, wraplength=325, style="Muted.TLabel").pack(anchor="w", fill="x")

        view = self._card(middle, "VIRTUAL CPU & MEMORY")
        view.grid(row=0, column=1, sticky="nsew")
        register_grid = ttk.Frame(view, style="Card.TFrame")
        register_grid.pack(fill="x")
        for col in range(8):
            register_grid.columnconfigure(col, weight=1)
        for col, name in enumerate(self.monitor.registers):
            ttk.Label(register_grid, text=name, style="Muted.TLabel").grid(row=0, column=col, sticky="w")
            var = tk.StringVar()
            self.register_variables[name] = var
            label = ttk.Label(register_grid, textvariable=var, style="Register.TLabel")
            label.grid(row=1, column=col, sticky="ew", pady=(2, 5), padx=(0, 5))
            self.register_widgets[name] = label
        self.flags = tk.StringVar()
        ttk.Label(view, textvariable=self.flags, font=(self.mono_font, 10), foreground=self.ACCENT).pack(anchor="w", pady=(1, 6))
        ttk.Label(view, text="Click a byte to select its address. Purple = protected; green = changed.", style="Muted.TLabel").pack(anchor="w")
        self.canvas = tk.Canvas(view, height=242, bg=self.CARD, highlightthickness=0)
        self.canvas.pack(fill="x", pady=(5, 1))
        self.canvas.bind("<Configure>", self.draw_memory)
        self.canvas.bind("<Button-1>", self.select_memory)
        self.selection_text = tk.StringVar()
        ttk.Label(view, textvariable=self.selection_text, style="Muted.TLabel").pack(anchor="w")
        ttk.Label(view, text="Observer view. USER CPU requests still obey the protected-memory policy.", style="Muted.TLabel").pack(anchor="w", pady=(3, 0))

        log_card = self._card(self.root, "SECURITY EVENT LOG")
        log_card.grid(row=4, column=0, sticky="nsew", padx=14, pady=(0, 8))
        self.progress_text = tk.StringVar(value="Ready. The guided demo contains 18 security events.")
        ttk.Label(log_card, textvariable=self.progress_text, style="Muted.TLabel").pack(anchor="w", pady=(0, 5))
        self.progress_bar = ttk.Progressbar(log_card, maximum=len(DEMO_STEPS), mode="determinate")
        self.progress_bar.pack(fill="x", pady=(0, 7))
        table_frame = ttk.Frame(log_card, style="Card.TFrame")
        columns = ("number", "time", "mode", "decision", "message")
        self.log = ttk.Treeview(table_frame, columns=columns, show="headings", height=6)
        for name, title, width in (("number", "#", 40), ("time", "Time", 80), ("mode", "Mode", 105),
                                   ("decision", "Decision", 110), ("message", "Observation", 620)):
            self.log.heading(name, text=title)
            self.log.column(name, width=width, minwidth=40, stretch=(name == "message"))
        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self.log.yview)
        self.log.configure(yscrollcommand=scrollbar.set)
        self.log.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        for decision, color in (("ALLOWED", self.GREEN), ("BLOCKED", self.RED), ("DETECTED", self.PURPLE)):
            self.log.tag_configure(decision, foreground=color)
        self.log.bind("<<TreeviewSelect>>", self.inspect_event)
        self.event_detail = tk.StringVar(value="Select an event to inspect its complete details.")
        self.detail_label = ttk.Label(log_card, textvariable=self.event_detail, style="Muted.TLabel", wraplength=1100)
        self.detail_label.pack(side="bottom", anchor="w", fill="x", pady=(6, 0))
        table_frame.pack(fill="both", expand=True)
        footer = ttk.Frame(self.root, padding=(15, 2, 15, 9))
        footer.grid(row=5, column=0, sticky="ew")
        ttk.Label(footer, text="Educational virtual CPU model  |  Mode switch is a demo control  |  Alerts = blocked + detected",
                  background=self.BG, foreground=self.MUTED, font=(self.ui_font, 9)).pack(anchor="w")

    def _entry_row(self, parent, caption, variable):
        row = ttk.Frame(parent, style="Card.TFrame")
        row.pack(fill="x", pady=4)
        ttk.Label(row, text=caption).pack(side="left")
        entry = ttk.Entry(row, textvariable=variable, width=13)
        entry.pack(side="right")
        self.manual_controls.append((entry, "normal"))
        return entry

    def _action_button(self, parent, title, command):
        button = ttk.Button(parent, text=title, command=command)
        self.manual_controls.append((button, "normal"))
        return button

    @staticmethod
    def parse_hex(value, maximum=0xFFFF):
        text = value.strip()
        if text.lower().endswith("h"):
            text = text[:-1]
        try:
            number = int(text, 16)
        except ValueError:
            raise ValueError("Enter a hexadecimal value, such as 0090, AA or FF.")
        if not 0 <= number <= maximum:
            raise ValueError("Enter a value between 0 and {:X}h.".format(maximum))
        return number

    def _perform(self, action):
        if self.running:
            return
        before = self.monitor.snapshot()
        try:
            event = action()
        except ValueError as error:
            self.outcome.set("INPUT ERROR")
            self.outcome_label.configure(foreground=self.RED)
            self.observation.set(str(error))
            return
        self.runner.position = 0
        self.progress_text.set("Manual operation. Next Step starts a new guided demonstration.")
        self.progress_bar["value"] = 0
        self.render(event, before)

    def read_memory(self):
        def action():
            address = self.parse_hex(self.address.get())
            self.selected_address = address
            return self.monitor.read_memory(address)
        self._perform(action)

    def write_memory(self):
        def action():
            address = self.parse_hex(self.address.get())
            value = self.parse_hex(self.byte_value.get(), 0xFF)
            self.selected_address = address
            return self.monitor.write_memory(address, value)
        self._perform(action)

    def quick_read(self, address):
        self.address.set("{:04X}".format(address))
        self.read_memory()

    def request_interrupt(self):
        self._perform(lambda: self.monitor.request_interrupt(self.parse_hex(self.vector.get(), 0xFF)))

    def privileged(self, operation):
        self._perform(lambda: self.monitor.privileged_operation(operation))

    def change_register(self):
        self._perform(lambda: self.monitor.change_register(self.register_name.get(), self.parse_hex(self.register_value.get())))

    def change_mode(self, _event=None):
        if self.running:
            return
        self.monitor.set_mode(self.mode.get())
        self.runner.position = 0
        self.progress_bar["value"] = 0
        self.progress_text.set("Manual mode. Next Step starts a new guided demonstration.")
        self.observation.set("{} selected by the simulation operator.".format(self.monitor.mode))
        self.outcome.set("MODE CHANGED")
        self.outcome_label.configure(foreground=self.INK)
        self.render()

    def render(self, event=None, before=None):
        before = before or self.last_snapshot
        state = self.monitor.snapshot()
        self.mode.set(state["mode"])
        for name, value in state["counts"].items():
            self.counter_variables[name].set(str(value))
        for name, value in state["registers"].items():
            self.register_variables[name].set("{:04X}".format(value))
            changed = value != before["registers"][name]
            self.register_widgets[name].configure(foreground=self.ACCENT if changed else self.INK)
        flags = state["flags"]
        self.flags.set("FLAGS {:04X}h     CF {}    ZF {}    IF {}     Mode: {}".format(
            flags, flags & 1, (flags >> 6) & 1, (flags >> 9) & 1, state["mode"]))
        # Clear stale rows when a simulation reset reused the event numbers.
        children = self.log.get_children()
        if len(children) > len(state["events"]):
            self.log.delete(*children)
        existing = set(self.log.get_children())
        for entry in state["events"]:
            key = str(entry["number"])
            if key not in existing:
                self.log.insert("", "end", iid=key, values=(entry["number"], entry["time"].split("T")[-1],
                    entry["mode"], entry["decision"], entry["message"]), tags=(entry["decision"],))
        if event:
            color = {"ALLOWED": self.GREEN, "BLOCKED": self.RED, "DETECTED": self.PURPLE}[event["decision"]]
            self.outcome.set(event["decision"])
            self.outcome_label.configure(foreground=color)
            self.observation.set(event["message"])
            self.log.see(str(event["number"]))
        self.draw_memory()
        self.last_snapshot = state
        self.pause_button.configure(state="normal" if self.running else "disabled")
        self.step_button.configure(state="disabled" if self.running else "normal")
        self.run_button.configure(text="Running..." if self.running else "Run Full Demo", state="disabled" if self.running else "normal")
        for widget, enabled_state in self.manual_controls:
            widget.configure(state="disabled" if self.running else enabled_state)

    def draw_memory(self, _event=None):
        canvas = self.canvas
        canvas.delete("all")
        self.memory_items = []
        self.memory_values = []
        width = max(canvas.winfo_width(), 570)
        self.cell_width = (width - 53) / 16
        self.cell_height = 13.5
        left, top = 50, 20
        for col in range(16):
            canvas.create_text(left + (col + 0.5) * self.cell_width, 8, text="{:X}".format(col),
                               fill=self.MUTED, font=(self.mono_font, 8))
        for row in range(16):
            y = top + row * self.cell_height
            canvas.create_text(2, y + self.cell_height / 2, text="{:04X}".format(row * 16),
                               anchor="w", fill=self.MUTED, font=(self.mono_font, 8))
            for col in range(16):
                address = row * 16 + col
                value = self.monitor.memory[address]
                protected = 0x80 <= address <= 0xBF
                background = "#32274c" if protected else "#192a40"
                if value:
                    background = "#153e34"
                selected = address == self.selected_address
                x = left + col * self.cell_width
                item = canvas.create_rectangle(x + 1, y + 1, x + self.cell_width - 1, y + self.cell_height,
                    fill=background, outline=self.ACCENT if selected else self.CARD, width=2 if selected else 1)
                canvas.create_text(x + self.cell_width / 2, y + self.cell_height / 2 + 1,
                    text="{:02X}".format(value), fill=self.PURPLE if protected else self.INK, font=(self.mono_font, 8))
                self.memory_items.append(item)
                self.memory_values.append(value)
        if 0 <= self.selected_address < self.monitor.MEMORY_SIZE:
            region = "protected" if 0x80 <= self.selected_address <= 0xBF else "normal"
            self.selection_text.set("Selected: {:04X}h = {:02X}h  ({})".format(
                self.selected_address, self.monitor.memory[self.selected_address], region))
        else:
            self.selection_text.set("Selected: {:04X}h - outside virtual memory".format(self.selected_address))

    def select_memory(self, event):
        if self.running:
            return
        col = int((event.x - 50) // self.cell_width)
        row = int((event.y - 20) // self.cell_height)
        if 0 <= col < 16 and 0 <= row < 16:
            self.selected_address = row * 16 + col
            self.address.set("{:04X}".format(self.selected_address))
            self.draw_memory()

    def inspect_event(self, _event=None):
        selected = self.log.selection()
        if not selected:
            return
        number = int(selected[0])
        event = next((item for item in self.monitor.events if item["number"] == number), None)
        if event:
            detail = event["detail"]
            if isinstance(detail, int):
                detail = "{:04X}h".format(detail)
            self.event_detail.set("Event #{number} | {time} | {mode} | {decision} | {message} Detail: {detail}".format(
                detail=detail, **{k: v for k, v in event.items() if k != "detail"}))

    def pause_demo(self):
        self.running = False
        if self.timer is not None:
            self.root.after_cancel(self.timer)
            self.timer = None
        self.progress_text.set("Paused at step {} / {}. Use Next Step or Run Full Demo to continue.".format(
            self.runner.position, len(DEMO_STEPS)))
        self.render()

    def _clear_log(self):
        children = self.log.get_children()
        if children:
            self.log.delete(*children)
        self.event_detail.set("Select an event to inspect its complete details.")

    def reset(self):
        self.pause_demo()
        self.runner.reset()
        self._clear_log()
        self.selected_address = 0x90
        self.address.set("0090")
        self.outcome.set("READY")
        self.outcome_label.configure(foreground=self.INK)
        self.observation.set("Simulation reset. USER mode, empty memory and a new event log.")
        self.progress_text.set("Ready. Run the demo or use Next Step for a presentation.")
        self.progress_bar["value"] = 0
        self.render()

    def start_demo(self):
        if self.running:
            return
        if self.runner.position == 0 or self.runner.position >= len(DEMO_STEPS):
            self.runner.reset()
            self._clear_log()
        self.running = True
        self._advance()

    def step_demo(self):
        if self.running:
            return
        if self.runner.position == 0 or self.runner.position >= len(DEMO_STEPS):
            self.runner.reset()
            self._clear_log()
        self._advance()

    def _advance(self):
        self.timer = None
        before = self.monitor.snapshot()
        result = self.runner.next_step()
        if result is None:
            self.running = False
            self.render()
            return
        title, event = result
        step = DEMO_STEPS[self.runner.position - 1]
        operation, arguments = step[2], step[3]
        if operation in ("read_memory", "write_memory"):
            self.tabs.select(0)
            self.selected_address = arguments[0]
            self.address.set("{:04X}".format(arguments[0]))
            if operation == "write_memory":
                self.byte_value.set("{:02X}".format(arguments[1]))
        elif operation == "request_interrupt":
            self.tabs.select(1)
            self.vector.set("{:02X}".format(arguments[0]))
        elif operation == "privileged_operation":
            self.tabs.select(2)
        else:
            self.tabs.select(3)
            self.register_name.set(arguments[0])
            self.register_value.set("{:04X}".format(arguments[1]))
        self.progress_bar["value"] = self.runner.position
        self.progress_text.set("Step {} / {}: {}".format(self.runner.position, len(DEMO_STEPS), title))
        if self.runner.position == len(DEMO_STEPS):
            self.running = False
            self.progress_text.set("DEMO COMPLETE: 18 events | 9 allowed | 6 blocked | 3 restored | 9 alerts")
        self.render(event, before)
        self.log.selection_set(str(event["number"]))
        self.inspect_event()
        if self.running:
            delay = {"Slow": 1800, "Normal": 1000, "Fast": 400}[self.speed.get()]
            self.timer = self.root.after(delay, self._advance)

    def export(self, kind):
        # Pause so the evidence is a consistent snapshot of the displayed state.
        if self.running:
            self.pause_demo()
        name = "Project30_{}.{}".format(datetime.now().strftime("%Y%m%d_%H%M%S"), kind)
        path = filedialog.asksaveasfilename(parent=self.root, title="Save simulation evidence",
            initialfile=name, defaultextension="." + kind,
            filetypes=[(kind.upper() + " file", "*." + kind)])
        if not path:
            return
        try:
            write_evidence(self.monitor, path, kind)
        except (OSError, ValueError) as error:
            messagebox.showerror("Could not save", "{}\nChoose a new filename if it already exists.".format(error), parent=self.root)
        else:
            messagebox.showinfo("Evidence saved", str(Path(path).resolve()), parent=self.root)

    def close(self):
        if self.timer is not None:
            self.root.after_cancel(self.timer)
            self.timer = None
        self.root.destroy()


def main():
    parser = argparse.ArgumentParser(description="Project 30: complete Python desktop security simulation")
    parser.add_argument("--demo", action="store_true", help="run all 18 scenarios in the terminal and exit")
    args = parser.parse_args()
    if args.demo:
        run_demo(HardwareMonitor())
        return 0
    if tk is None:
        print("Tkinter is missing. Use the standard Windows Python installer with Tcl/Tk enabled.")
        return 1
    try:
        root = tk.Tk()
    except tk.TclError as error:
        print("The desktop window could not open:", error)
        print("Run this program in a desktop session, or use --demo for terminal mode.")
        return 1
    SimulationApp(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


