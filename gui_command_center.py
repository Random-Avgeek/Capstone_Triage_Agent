import inspect
import queue
import threading
import time
import webbrowser
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

try:
    import triage_and_remediate_v3_2 as core
except ImportError:
    import triage_and_remediate_v3 as core

PALETTE = {
    "bg": "#0f172a",
    "panel": "#1e293b",
    "card": "#273549",
    "input": "#0b1220",
    "fg": "#f8fafc",
    "muted": "#94a3b8",
    "accent": "#38bdf8",
    "safe": "#16a34a",
    "review": "#d97706",
    "malicious": "#dc2626",
}

OPERATOR_MANUAL_TEXT = """CAPSTONE TRIAGE AGENT v3 — OPERATOR MANUAL & FIELD GUIDE

1. MULTI-MODAL DETECTION ENGINES & 278-FEATURE PIPELINE
   All three engines evaluate 278 reverse-engineered features (PE-bear forensics,
   SIG.txt packer signatures, 100 Win32/NT APIs + 6 capability clusters, Capstone
   Control-Flow Graph basic blocks/bigrams, and 4-quartile sliding entropy):
   • HYBRID (Default — Byte-1DCNN + Tabular Meta-Learner):
     Fuses 4 tree/gradient-boosted models (ET, XGB, LGBM, HGB), a PyTorch Tabular
     ResNet-MLP, a raw-byte 1D-CNN (MalConv-style, first 32 KB), and PE heuristics.
     Best overall balance for general incident response and unknown packed binaries.
   • CASCADE (Lowest False-Positive Rate):
     Fast LightGBM Tier-1 gate that escalates ambiguous or high-entropy samples
     to Deep ExtraTrees + RBF-SVM layers. Ideal when alert fatigue must be minimal.
   • STACKED (Peak Tabular Recall):
     6-model tabular ensemble (RF, ET, XGB, LGBM, HGB, ResNet-MLP) + heuristics
     fused by a meta-learner. Ideal for aggressive malware hunting.

2. RISK VERDICT THRESHOLDS
   • SAFE (< 26% Hybrid | < 35% Cascade/Stacked):
     Standard Windows PE layout, normal section entropy, and benign API usage.
   • GRAY-ZONE REVIEW (26%–74.9% Hybrid | 35%–74.9% Cascade/Stacked):
     Triggered by unusual structural traits, Unicode homoglyph filenames, sharp
     cross-modal disagreement (Byte-1DCNN vs. Tabular), or ML-vs-Defender
     disagreement. Hold in sandbox or verify before running.
   • MALICIOUS (>= 75%):
     High-confidence threat. Synthesizes a mutation-tested YARA rule (validated
     against 500 benign Windows binaries) and merges high-survival rules
     (>= 7/10 mutants) into reports/active_shield.yar.

3. MICROSOFT DEFENDER SECOND-OPINION ORACLE & DUAL CONSENSUS
   • Non-Destructive Local Verification:
     Invokes Windows Defender's MpCmdRun.exe (-ScanType 3 -DisableRemediation)
     in read-only mode, bypassing workspace exclusions without altering files.
   • Dual-Engine Consensus Matrix:
     - DUAL-VERIFIED SAFE: Both ML and Defender report clean.
     - DUAL-CONFIRMED MALICIOUS / DEFENDER SIGNATURE CATCH: Escalated to >= 95%
       MALICIOUS with Microsoft's exact threat signature attached.
     - DISAGREEMENT (ML High vs. Defender Clean): Caps risk at 72.00%
       (GRAY-ZONE REVIEW) so dual-use tools (e.g., emu8086) are never auto-deleted.
   • Auto-Heal Defender Clean Disagreements:
     When enabled, binaries flagged by ML/YARA but cleared by Defender are
     automatically trusted, calibrated via (ImpHash | Signer), and pruned from
     active_shield.yar.

4. STATIC DROP-BOX VS. DYNAMIC DROPZONE (LIVE SENTINEL)
   • Static Drop-Box (On-Demand):
     Click the drop card or use 'Browse File' / 'Batch Folder' to scan binaries
     immediately. Enable 'Auto-Quarantine Malicious Files' to neutralize hits.
   • Dynamic Dropzone (Live Sentinel):
     Continuously monitors a target folder (default: dropzone\\) for .exe, .dll,
     and .bin arrivals.
       - Scan Existing Files on Start OFF (default): Snapshots existing files at
         startup and only scans newly arrived binaries (safe for Downloads\\).
       - Scan Existing Files on Start ON (--scan-existing): Immediately sweeps
         files already sitting in the folder when Start Sentinel is clicked.
       - Windows Action Center Toasts: Fires native Windows notifications via
         PowerShell with zero external dependencies.

5. QUARANTINE VAULT & 1-CLICK ROLLBACK (TAB 2)
   • Neutralization: Quarantined threats are XOR-masked (CAPSTONE_QUAR_V3) and
     stored as quarantine/<sha256>.quar so they cannot execute or trigger OS locks.
   • Rollback: Click 'Restore' on the Verdict Card or inside Tab 2 (Vault) to
     reverse the mask and place the binary back at its exact original path.

6. ANALYST-IN-THE-LOOP SELF-HEALING & YARA PRUNING
   • Mark Safe (Heal FP):
     1) Locks the SHA-256 in trusted_hashes (forces future risk <= 5%).
     2) Nudges the binary's (ImpHash | Authenticode Signer) pair weight by -0.18
        (up to -0.45) so sibling builds from that publisher stop false-alarming.
     3) Automatically restores the file if quarantined.
     4) Scans and revokes any offending rule from reports/active_shield.yar.
   • Confirm Malware:
     Locks the SHA-256 in blocked_hashes (>= 99% risk) and boosts its
     (ImpHash | Signer) pair weight by +0.18 (up to +0.45) without retraining.
"""


class TriageCommandCenter(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Capstone Triage Agent v3 — Desktop Command Center")
        self.geometry("1260x810")
        self.minsize(1100, 700)
        self.configure(bg=PALETTE["bg"])

        # Core state
        self.engine: core.MultiLayerTriageEngine | None = None
        self.engine_var = tk.StringVar(value="hybrid")
        self.status_var = tk.StringVar(value="● Loading HYBRID Engine...")
        self.shield_var = tk.StringVar(value="Shield: 0 Active Rules")

        # Threading & Sentinel state
        self.ui_queue: queue.Queue = queue.Queue()
        self.sentinel_stop = threading.Event()
        self.sentinel_thread: threading.Thread | None = None
        self.current_result: dict | None = None
        self.forensics_visible = tk.BooleanVar(value=True)

        # Tab 1 controls
        self.static_auto_quar = tk.BooleanVar(value=True)
        self.use_defender = tk.BooleanVar(value=True)
        self.auto_heal_defender = tk.BooleanVar(value=False)
        self.watch_folder_var = tk.StringVar(value=str(Path("dropzone").resolve()))
        self.watch_scan_existing = tk.BooleanVar(value=False)
        self.watch_auto_quar = tk.BooleanVar(value=True)
        self.watch_toasts = tk.BooleanVar(value=True)

        # Tab 2 controls
        self.vault_filter_var = tk.StringVar(value="ALL")
        self.vault_summary_var = tk.StringVar(value="Vault: 0 Quarantined | 0 Trusted | 0 Blocked")

        self._configure_styles()
        self._build_header()
        self._build_tabs()
        self._refresh_shield_badge()
        self._refresh_vault()

        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(100, self._poll_ui_queue)
        self._load_engine_async("hybrid")

    def _configure_styles(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TFrame", background=PALETTE["bg"])
        style.configure("Panel.TFrame", background=PALETTE["panel"])
        style.configure("TLabel", background=PALETTE["bg"], foreground=PALETTE["fg"], font=("Segoe UI", 10))
        style.configure("Panel.TLabel", background=PALETTE["panel"], foreground=PALETTE["fg"], font=("Segoe UI", 10))
        style.configure("TCheckbutton", background=PALETTE["panel"], foreground=PALETTE["fg"], font=("Segoe UI", 9))
        style.map("TCheckbutton", background=[("active", PALETTE["panel"])])
        style.configure("TNotebook", background=PALETTE["bg"], borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            background=PALETTE["panel"],
            foreground=PALETTE["muted"],
            padding=(16, 8),
            font=("Segoe UI", 10, "bold"),
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", PALETTE["card"])],
            foreground=[("selected", PALETTE["accent"])],
        )
        style.configure(
            "Treeview",
            background=PALETTE["input"],
            foreground=PALETTE["fg"],
            fieldbackground=PALETTE["input"],
            rowheight=26,
            font=("Segoe UI", 9),
            borderwidth=0,
        )
        style.configure(
            "Treeview.Heading",
            background=PALETTE["card"],
            foreground=PALETTE["accent"],
            font=("Segoe UI", 9, "bold"),
        )
        style.map("Treeview", background=[("selected", "#0284c7")], foreground=[("selected", "#ffffff")])

    # =========================================================================
    # Header & Notebook Shell
    # =========================================================================

    def _build_header(self) -> None:
        bar = tk.Frame(self, bg=PALETTE["panel"], height=54, padx=16)
        bar.pack(fill="x", side="top")
        bar.pack_propagate(False)

        tk.Label(
            bar,
            text="CAPSTONE TRIAGE AGENT v3",
            bg=PALETTE["panel"],
            fg=PALETTE["accent"],
            font=("Segoe UI", 12, "bold"),
        ).pack(side="left")

        tk.Label(
            bar, text="   Active Engine:", bg=PALETTE["panel"], fg=PALETTE["muted"], font=("Segoe UI", 10)
        ).pack(side="left")
        engine_box = ttk.Combobox(
            bar,
            textvariable=self.engine_var,
            values=["hybrid", "cascade", "stacked"],
            state="readonly",
            width=10,
        )
        engine_box.pack(side="left", padx=6)
        engine_box.bind("<<ComboboxSelected>>", lambda _e: self._load_engine_async(self.engine_var.get()))

        tk.Label(
            bar,
            textvariable=self.shield_var,
            bg=PALETTE["card"],
            fg=PALETTE["fg"],
            padx=10,
            pady=4,
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left", padx=12)

        tk.Label(
            bar,
            textvariable=self.status_var,
            bg=PALETTE["panel"],
            fg=PALETTE["accent"],
            font=("Segoe UI", 10, "bold"),
        ).pack(side="right")

    def _build_tabs(self) -> None:
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=12, pady=10)

        self.tab_triage = ttk.Frame(self.notebook)
        self.tab_vault = ttk.Frame(self.notebook)
        self.tab_manual = ttk.Frame(self.notebook)

        self.notebook.add(self.tab_triage, text="  1. Triage & Live Sentinel  ")
        self.notebook.add(self.tab_vault, text="  2. Quarantine & Self-Healing Vault  ")
        self.notebook.add(self.tab_manual, text="  3. Operator Manual  ")

        self._build_triage_tab()
        self._build_vault_tab()
        self._build_manual_tab()

    # =========================================================================
    # Tab 1: Static Drop-Box, Dynamic Dropzone Sentinel & Verdict Card
    # =========================================================================

    def _build_triage_tab(self) -> None:
        left = tk.Frame(self.tab_triage, bg=PALETTE["panel"], width=395, padx=12, pady=12)
        left.pack(side="left", fill="y", padx=(0, 10))
        left.pack_propagate(False)

        # --- Static Drop-Box ---
        tk.Label(
            left,
            text="STATIC DROP-BOX (ON-DEMAND)",
            bg=PALETTE["panel"],
            fg=PALETTE["accent"],
            font=("Segoe UI", 9, "bold"),
        ).pack(anchor="w")

        drop_box = tk.Frame(
            left,
            bg=PALETTE["card"],
            highlightbackground=PALETTE["accent"],
            highlightthickness=1,
            height=92,
            cursor="hand2",
        )
        drop_box.pack(fill="x", pady=(6, 8))
        drop_box.pack_propagate(False)

        drop_lbl = tk.Label(
            drop_box,
            text="[+] Click Here to Pick a Binary\n(.exe / .dll / .bin)",
            bg=PALETTE["card"],
            fg=PALETTE["fg"],
            font=("Segoe UI", 10, "bold"),
            cursor="hand2",
        )
        drop_lbl.pack(expand=True, fill="both")
        drop_box.bind("<Button-1>", lambda _e: self._pick_single_file())
        drop_lbl.bind("<Button-1>", lambda _e: self._pick_single_file())

        btn_row = tk.Frame(left, bg=PALETTE["panel"])
        btn_row.pack(fill="x")
        self.btn_browse_file = tk.Button(
            btn_row,
            text="Browse File",
            command=self._pick_single_file,
            bg=PALETTE["accent"],
            fg="#0f172a",
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            padx=10,
            pady=4,
        )
        self.btn_browse_file.pack(side="left", expand=True, fill="x", padx=(0, 4))

        self.btn_batch_folder = tk.Button(
            btn_row,
            text="Batch Folder",
            command=self._pick_batch_folder,
            bg=PALETTE["card"],
            fg=PALETTE["fg"],
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            padx=10,
            pady=4,
        )
        self.btn_batch_folder.pack(side="left", expand=True, fill="x", padx=(4, 0))

        ttk.Checkbutton(
            left, text="Auto-Quarantine Malicious Files", variable=self.static_auto_quar
        ).pack(anchor="w", pady=(6, 10))
        ttk.Checkbutton(
            left, text="Microsoft Defender Second-Opinion", variable=self.use_defender
        ).pack(anchor="w")
        ttk.Checkbutton(
            left, text="Auto-Heal Defender Clean Disagreements", variable=self.auto_heal_defender
        ).pack(anchor="w", pady=(0, 8))

        tk.Frame(left, bg=PALETTE["card"], height=1).pack(fill="x", pady=4)

        # --- Dynamic Dropzone (Live Sentinel) ---
        tk.Label(
            left,
            text="DYNAMIC DROPZONE (LIVE SENTINEL)",
            bg=PALETTE["panel"],
            fg=PALETTE["accent"],
            font=("Segoe UI", 9, "bold"),
        ).pack(anchor="w", pady=(6, 4))

        dir_row = tk.Frame(left, bg=PALETTE["panel"])
        dir_row.pack(fill="x")
        tk.Entry(
            dir_row,
            textvariable=self.watch_folder_var,
            bg=PALETTE["card"],
            fg=PALETTE["fg"],
            insertbackground=PALETTE["fg"],
            relief="flat",
            font=("Segoe UI", 9),
        ).pack(side="left", fill="x", expand=True, ipady=4)
        tk.Button(
            dir_row,
            text="..",
            command=self._browse_watch_folder,
            bg=PALETTE["card"],
            fg=PALETTE["accent"],
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            width=3,
        ).pack(side="left", padx=(4, 0))

        ttk.Checkbutton(
            left, text="Scan Existing Files on Start (--scan-existing)", variable=self.watch_scan_existing
        ).pack(anchor="w", pady=(6, 0))
        ttk.Checkbutton(
            left, text="Auto-Quarantine Threats (--quarantine)", variable=self.watch_auto_quar
        ).pack(anchor="w")
        ttk.Checkbutton(
            left, text="Windows Action Center Toasts", variable=self.watch_toasts
        ).pack(anchor="w", pady=(0, 6))

        s_btns = tk.Frame(left, bg=PALETTE["panel"])
        s_btns.pack(fill="x", pady=(2, 8))
        self.btn_start_sentinel = tk.Button(
            s_btns,
            text="▶ Start Sentinel",
            command=self._start_sentinel,
            bg=PALETTE["safe"],
            fg="#ffffff",
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            pady=5,
        )
        self.btn_start_sentinel.pack(side="left", expand=True, fill="x", padx=(0, 4))

        self.btn_stop_sentinel = tk.Button(
            s_btns,
            text="■ Stop",
            command=self._stop_sentinel,
            bg=PALETTE["malicious"],
            fg="#ffffff",
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            pady=5,
            state="disabled",
        )
        self.btn_stop_sentinel.pack(side="left", expand=True, fill="x", padx=(4, 0))

        feed_hdr = tk.Frame(left, bg=PALETTE["panel"])
        feed_hdr.pack(fill="x")
        tk.Label(
            feed_hdr, text="LIVE SENTINEL FEED:", bg=PALETTE["panel"], fg=PALETTE["muted"], font=("Segoe UI", 8, "bold")
        ).pack(side="left")
        tk.Button(
            feed_hdr,
            text="Clear",
            command=self._clear_feed,
            bg=PALETTE["panel"],
            fg=PALETTE["muted"],
            font=("Segoe UI", 8),
            relief="flat",
        ).pack(side="right")

        self.feed_text = tk.Text(
            left,
            bg=PALETTE["input"],
            fg="#cbd5e1",
            font=("Consolas", 8),
            relief="flat",
            wrap="word",
            state="disabled",
        )
        self.feed_text.pack(fill="both", expand=True, pady=(2, 0))

        # --- Right Pane: Verdict Card, Actions & Collapsible Forensics ---
        right = tk.Frame(self.tab_triage, bg=PALETTE["panel"], padx=14, pady=12)
        right.pack(side="left", fill="both", expand=True)

        self.verdict_banner = tk.Frame(right, bg=PALETTE["card"], padx=14, pady=10)
        self.verdict_banner.pack(fill="x")
        self.verdict_title_lbl = tk.Label(
            self.verdict_banner,
            text="NO FILE SCANNED YET",
            bg=PALETTE["card"],
            fg=PALETTE["accent"],
            font=("Segoe UI", 12, "bold"),
            anchor="w",
        )
        self.verdict_title_lbl.pack(fill="x")
        self.verdict_file_lbl = tk.Label(
            self.verdict_banner,
            text="Select a binary from the Static Drop-Box or start the Live Sentinel.",
            bg=PALETTE["card"],
            fg=PALETTE["fg"],
            font=("Segoe UI", 9),
            anchor="w",
        )
        self.verdict_file_lbl.pack(fill="x", pady=(2, 0))
        self.verdict_action_lbl = tk.Label(
            self.verdict_banner,
            text="",
            bg=PALETTE["card"],
            fg="#e2e8f0",
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        )
        self.verdict_action_lbl.pack(fill="x", pady=(4, 0))

        tk.Label(
            right,
            text="WHY THIS FILE WAS FLAGGED (PLAIN-ENGLISH SUMMARY)",
            bg=PALETTE["panel"],
            fg=PALETTE["accent"],
            font=("Segoe UI", 9, "bold"),
        ).pack(anchor="w", pady=(10, 4))
        self.reasons_text = tk.Text(
            right,
            height=5,
            bg=PALETTE["card"],
            fg=PALETTE["fg"],
            font=("Segoe UI", 9),
            relief="flat",
            wrap="word",
            padx=10,
            pady=8,
            state="disabled",
        )
        self.reasons_text.pack(fill="x")

        tk.Label(
            right,
            text="ONE-CLICK REMEDIATION & ARTIFACTS",
            bg=PALETTE["panel"],
            fg=PALETTE["accent"],
            font=("Segoe UI", 9, "bold"),
        ).pack(anchor="w", pady=(10, 4))
        act_row = tk.Frame(right, bg=PALETTE["panel"])
        act_row.pack(fill="x")

        self.btn_quar = tk.Button(
            act_row, text="Quarantine", command=self._action_quarantine,
            bg=PALETTE["malicious"], fg="#fff", font=("Segoe UI", 9, "bold"), relief="flat", padx=10, pady=4, state="disabled"
        )
        self.btn_restore = tk.Button(
            act_row, text="Restore", command=self._action_restore,
            bg="#0284c7", fg="#fff", font=("Segoe UI", 9, "bold"), relief="flat", padx=10, pady=4, state="disabled"
        )
        self.btn_heal = tk.Button(
            act_row, text="Mark Safe (Heal FP)", command=self._action_heal_fp,
            bg=PALETTE["safe"], fg="#fff", font=("Segoe UI", 9, "bold"), relief="flat", padx=10, pady=4, state="disabled"
        )
        self.btn_confirm = tk.Button(
            act_row, text="Confirm Malware", command=self._action_confirm_malware,
            bg="#b91c1c", fg="#fff", font=("Segoe UI", 9, "bold"), relief="flat", padx=10, pady=4, state="disabled"
        )
        self.btn_report = tk.Button(
            act_row, text="Open .md Report", command=self._open_report,
            bg=PALETTE["card"], fg=PALETTE["fg"], font=("Segoe UI", 9), relief="flat", padx=10, pady=4, state="disabled"
        )
        self.btn_yara = tk.Button(
            act_row, text="View .yar", command=self._open_yara,
            bg=PALETTE["card"], fg=PALETTE["fg"], font=("Segoe UI", 9), relief="flat", padx=10, pady=4, state="disabled"
        )

        for b in (self.btn_quar, self.btn_restore, self.btn_heal, self.btn_confirm, self.btn_report, self.btn_yara):
            b.pack(side="left", padx=(0, 6))

        self.btn_toggle_forensics = tk.Button(
            right,
            text="▾ Hide Technical Forensics",
            command=self._toggle_forensics,
            bg=PALETTE["panel"],
            fg=PALETTE["muted"],
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            anchor="w",
        )
        self.btn_toggle_forensics.pack(fill="x", pady=(10, 4))

        self.forensics_text = tk.Text(
            right,
            bg=PALETTE["input"],
            fg="#cbd5e1",
            font=("Consolas", 9),
            relief="flat",
            wrap="word",
            padx=10,
            pady=8,
            state="disabled",
        )
        self.forensics_text.pack(fill="both", expand=True)

    # =========================================================================
    # Tab 2: Quarantine & Self-Healing Vault
    # =========================================================================

    def _build_vault_tab(self) -> None:
        container = tk.Frame(self.tab_vault, bg=PALETTE["panel"], padx=14, pady=12)
        container.pack(fill="both", expand=True)

        top_bar = tk.Frame(container, bg=PALETTE["panel"])
        top_bar.pack(fill="x", pady=(0, 8))

        tk.Label(
            top_bar, text="Filter View:", bg=PALETTE["panel"], fg=PALETTE["muted"], font=("Segoe UI", 9, "bold")
        ).pack(side="left")

        for label, val in [
            ("All Records", "ALL"),
            ("Quarantined", "QUARANTINED"),
            ("Restored", "RESTORED"),
            ("Trusted (Healed)", "TRUSTED"),
            ("Blocked (Malware)", "BLOCKED"),
        ]:
            tk.Radiobutton(
                top_bar,
                text=label,
                variable=self.vault_filter_var,
                value=val,
                command=self._refresh_vault,
                bg=PALETTE["panel"],
                fg=PALETTE["fg"],
                selectcolor=PALETTE["card"],
                activebackground=PALETTE["panel"],
                activeforeground=PALETTE["accent"],
                font=("Segoe UI", 9),
            ).pack(side="left", padx=8)

        tk.Button(
            top_bar,
            text="↻ Refresh",
            command=self._refresh_vault,
            bg=PALETTE["card"],
            fg=PALETTE["accent"],
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            padx=10,
            pady=3,
        ).pack(side="right")

        tk.Label(
            top_bar,
            textvariable=self.vault_summary_var,
            bg=PALETTE["panel"],
            fg=PALETTE["muted"],
            font=("Segoe UI", 9),
        ).pack(side="right", padx=12)

        # --- Primary Vault Treeview ---
        tree_frame = tk.Frame(container, bg=PALETTE["panel"])
        tree_frame.pack(fill="both", expand=True)

        cols = ("status", "filename", "sha256", "timestamp", "location")
        self.vault_tree = ttk.Treeview(tree_frame, columns=cols, show="headings", selectmode="browse")
        self.vault_tree.heading("status", text="Status")
        self.vault_tree.heading("filename", text="Binary Filename")
        self.vault_tree.heading("sha256", text="SHA-256")
        self.vault_tree.heading("timestamp", text="Updated At")
        self.vault_tree.heading("location", text="Original Path / Context")

        self.vault_tree.column("status", width=130, anchor="center")
        self.vault_tree.column("filename", width=230)
        self.vault_tree.column("sha256", width=270)
        self.vault_tree.column("timestamp", width=155, anchor="center")
        self.vault_tree.column("location", width=360)

        v_scroll = ttk.Scrollbar(tree_frame, orient="vertical", command=self.vault_tree.yview)
        self.vault_tree.configure(yscrollcommand=v_scroll.set)
        self.vault_tree.pack(side="left", fill="both", expand=True)
        v_scroll.pack(side="right", fill="y")

        # --- Vault Action Strip ---
        v_actions = tk.Frame(container, bg=PALETTE["panel"])
        v_actions.pack(fill="x", pady=(10, 8))

        tk.Button(
            v_actions,
            text="Restore Selected to Original Path",
            command=self._vault_restore_selected,
            bg="#0284c7",
            fg="#ffffff",
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            padx=12,
            pady=5,
        ).pack(side="left", padx=(0, 8))

        tk.Button(
            v_actions,
            text="Mark Selected Safe (Self-Heal FP)",
            command=self._vault_heal_selected,
            bg=PALETTE["safe"],
            fg="#ffffff",
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            padx=12,
            pady=5,
        ).pack(side="left", padx=(0, 8))

        tk.Button(
            v_actions,
            text="Confirm Selected Malware",
            command=self._vault_confirm_selected,
            bg=PALETTE["malicious"],
            fg="#ffffff",
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            padx=12,
            pady=5,
        ).pack(side="left", padx=(0, 8))

        tk.Button(
            v_actions,
            text="Open active_shield.yar",
            command=self._open_active_shield,
            bg=PALETTE["card"],
            fg=PALETTE["fg"],
            font=("Segoe UI", 9),
            relief="flat",
            padx=12,
            pady=5,
        ).pack(side="right")
        
        tk.Button(
            v_actions,
            text="Reset RL (Square 0)",
            command=self._vault_reset_rl,
            bg=PALETTE["card"],
            fg=PALETTE["review"],
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            padx=12,
            pady=5,
        ).pack(side="right", padx=(0, 8))

        # --- Learned ImpHash | Signer Calibration Inspector ---
        tk.Label(
            container,
            text="LEARNED SELF-HEALING CALIBRATIONS (RL Policy Weights, IMPHASH | AUTHENTICODE SIGNER WEIGHTS & REVOKED RULES)",
            bg=PALETTE["panel"],
            fg=PALETTE["accent"],
            font=("Segoe UI", 9, "bold"),
        ).pack(anchor="w", pady=(4, 4))

        self.calibration_text = tk.Text(
            container,
            height=10,
            bg=PALETTE["input"],
            fg="#cbd5e1",
            font=("Consolas", 9),
            relief="flat",
            wrap="word",
            padx=10,
            pady=6,
            state="disabled",
        )
        self.calibration_text.pack(fill="x")

    def _refresh_vault(self) -> None:
        if not hasattr(self, "vault_tree"):
            return

        for item in self.vault_tree.get_children():
            self.vault_tree.delete(item)

        manifest = core.load_quarantine_manifest()
        state = core.load_healing_state()
        trusted = state.get("trusted_hashes", {})
        blocked = state.get("blocked_hashes", {})

        all_hashes = set(manifest.keys()) | set(trusted.keys()) | set(blocked.keys())
        flt = self.vault_filter_var.get()

        q_count = sum(1 for v in manifest.values() if v.get("status") == "quarantined")
        rl_cls = getattr(core, "ContextualRLSelfHealer", None)
        rl_summary = rl_cls().get_summary() if rl_cls is not None else None
        rl_ep = rl_summary["episodes"] if rl_summary else 0

        self.vault_summary_var.set(
            f"Vault: {q_count} Quarantined | {len(trusted)} Trusted | {len(blocked)} Blocked | RL: {rl_ep} ep"
        )

        for sha in sorted(all_hashes):
            m_entry = manifest.get(sha, {})
            t_entry = trusted.get(sha)
            b_entry = blocked.get(sha)

            if t_entry:
                status = "TRUSTED"
                ts = t_entry.get("healed_at", "")
            elif b_entry:
                status = "BLOCKED"
                ts = b_entry.get("confirmed_at", "")
            elif m_entry.get("status") == "quarantined":
                status = "QUARANTINED"
                ts = m_entry.get("quarantined_at", "")
            else:
                status = "RESTORED"
                ts = m_entry.get("restored_at", m_entry.get("quarantined_at", ""))

            if flt != "ALL" and status != flt:
                continue

            fname = (
                m_entry.get("filename")
                or (t_entry or {}).get("filename")
                or (b_entry or {}).get("filename")
                or "unknown"
            )
            loc = m_entry.get("original_path", "Calibrated via analyst feedback")
            self.vault_tree.insert("", "end", iid=sha, values=(status, fname, sha, ts, loc))

        pairs = state.get("pair_adjustments", {})
        revoked = state.get("revoked_yara_rules", [])
        lines = []
        if rl_summary is not None:
            upd = rl_summary["total_updates"]
            last_ts = rl_summary["last_updated"] or "never"
            lines.append(
                f"  [Contextual RL Policy] Episodes: {rl_ep} | Updates: {upd} | Last Trained: {last_ts}"
            )
            top_w = rl_summary["top_weights"]
            if top_w:
                w_str = " | ".join(f"{name}: {val:+.3f}" for name, val in top_w)
                lines.append(f"  Top RL Weights  : {w_str}")
            else:
                lines.append(
                    "  Top RL Weights  : Square 0 (all zeros — train via Mark Safe / Confirm Malware / Auto-Heal)"
                )
            lines.append("")
        if pairs:
            for pair_key, delta in sorted(pairs.items()):
                lines.append(f"  {pair_key:<58} -> {delta:+.3f} risk adjustment")
        else:
            lines.append("  No ImpHash|Signer pair nudges recorded yet. Use 'Mark Safe' or 'Confirm Malware' to train.")

        lines.append("")
        lines.append(
            f"  Revoked YARA Rules ({len(revoked)}): {', '.join(revoked) if revoked else 'None'}"
        )

        self.calibration_text.config(state="normal")
        self.calibration_text.delete("1.0", "end")
        self.calibration_text.insert("1.0", "\n".join(lines))
        self.calibration_text.config(state="disabled")

    def _get_selected_vault_sha(self) -> str | None:
        sel = self.vault_tree.selection()
        if not sel:
            messagebox.showinfo("No Row Selected", "Select an entry from the Vault table first.")
            return None
        return sel[0]

    def _vault_restore_selected(self) -> None:
        sha = self._get_selected_vault_sha()
        if not sha:
            return
        restored = core.restore_from_quarantine(sha)
        if restored:
            messagebox.showinfo("Restored", f"Binary restored to:\n{restored}")
        else:
            messagebox.showwarning("Cannot Restore", "Selected record is not currently quarantined on disk.")
        self._refresh_vault()

    def _vault_heal_selected(self) -> None:
        sha = self._get_selected_vault_sha()
        if not sha:
            return
        core.heal_false_positive(sha)
        self._refresh_shield_badge()
        self._refresh_vault()
        messagebox.showinfo("Self-Healed", f"Marked safe, updated ImpHash/Signer weights, and pruned YARA for:\n{sha[:24]}...")

    def _vault_confirm_selected(self) -> None:
        sha = self._get_selected_vault_sha()
        if not sha:
            return
        core.confirm_malware(sha)
        self._refresh_vault()
        messagebox.showinfo("Confirmed Malware", f"Locked hash & boosted ImpHash/Signer weight for:\n{sha[:24]}...")

    def _open_active_shield(self) -> None:
        if core.ACTIVE_SHIELD_PATH.exists():
            webbrowser.open(core.ACTIVE_SHIELD_PATH.resolve().as_uri())
        else:
            messagebox.showinfo("Active Shield", "reports/active_shield.yar has not been generated yet.")
    
    def _vault_reset_rl(self) -> None:
        rl_cls = getattr(core, "ContextualRLSelfHealer", None)
        if rl_cls is None:
            messagebox.showwarning("RL Unavailable", "ContextualRLSelfHealer is not wired into the backend.")
            return
        if not messagebox.askyesno(
            "Reset RL Policy",
            "Delete learned RL weights and replay episodes (reset to Square 0)?",
        ):
            return
        rl_cls().state_path.unlink(missing_ok=True)
        self._refresh_vault()
        self._log_feed_line("[RL RESET] Contextual RL policy cleared back to Square 0.")
    # =========================================================================
    # Tab 3: Built-In Operator Manual
    # =========================================================================

    def _build_manual_tab(self) -> None:
        container = tk.Frame(self.tab_manual, bg=PALETTE["panel"], padx=16, pady=14)
        container.pack(fill="both", expand=True)

        tk.Label(
            container,
            text="OPERATOR GUIDE & INCIDENT-RESPONSE REFERENCE",
            bg=PALETTE["panel"],
            fg=PALETTE["accent"],
            font=("Segoe UI", 10, "bold"),
        ).pack(anchor="w", pady=(0, 8))

        scroll_wrap = tk.Frame(container, bg=PALETTE["input"])
        scroll_wrap.pack(fill="both", expand=True)

        manual_box = tk.Text(
            scroll_wrap,
            bg=PALETTE["input"],
            fg="#e2e8f0",
            font=("Consolas", 10),
            relief="flat",
            wrap="word",
            padx=16,
            pady=14,
        )
        m_scroll = ttk.Scrollbar(scroll_wrap, orient="vertical", command=manual_box.yview)
        manual_box.configure(yscrollcommand=m_scroll.set)

        manual_box.insert("1.0", OPERATOR_MANUAL_TEXT.strip())
        manual_box.config(state="disabled")

        manual_box.pack(side="left", fill="both", expand=True)
        m_scroll.pack(side="right", fill="y")

    # =========================================================================
    # Async Workers, Sentinel Loop & Verdict Rendering
    # =========================================================================

    def _refresh_shield_badge(self) -> None:
        if core.ACTIVE_SHIELD_PATH.exists():
            blocks = core._parse_yara_blocks(core.ACTIVE_SHIELD_PATH.read_text(encoding="utf-8"))
            self.shield_var.set(f"Shield: {len(blocks)} Active Rule(s)")
        else:
            self.shield_var.set("Shield: 0 Active Rules")

    def _load_engine_async(self, mode: str) -> None:
        self.status_var.set(f"● Loading {mode.upper()} Engine...")

        def _worker():
            try:
                eng = core.MultiLayerTriageEngine(mode)
                self.ui_queue.put(("engine_ready", eng))
            except Exception as exc:
                self.ui_queue.put(("error", f"Failed to load {mode}: {exc}"))

        threading.Thread(target=_worker, daemon=True).start()

    def _poll_ui_queue(self) -> None:
        while not self.ui_queue.empty():
            kind, payload = self.ui_queue.get_nowait()
            if kind == "engine_ready":
                self.engine = payload
                self.status_var.set(f"● Ready ({self.engine.mode.upper()})")
            elif kind == "scan_result":
                self._render_verdict(payload)
            elif kind == "sentinel_event":
                self._append_feed(payload)
                self._render_verdict(payload)
            elif kind == "batch_done":
                self._set_scan_buttons_state("normal")
                self.status_var.set(f"● Scan Complete ({payload} file(s))")
            elif kind == "error":
                self._set_scan_buttons_state("normal")
                self.status_var.set("● Error")
                messagebox.showerror("Capstone Triage Agent", str(payload))
        self.after(100, self._poll_ui_queue)

    def _set_scan_buttons_state(self, state: str) -> None:
        self.btn_browse_file.config(state=state)
        self.btn_batch_folder.config(state=state)

    def _pick_single_file(self) -> None:
        if not self.engine:
            messagebox.showinfo("Engine Loading", "Please wait until the ML engine finishes loading.")
            return
        picked = filedialog.askopenfilename(
            title="Select Windows PE Binary",
            filetypes=[("PE Binaries", "*.exe *.dll *.bin"), ("All Files", "*.*")],
        )
        if picked:
            self._run_scan_async([Path(picked)], self.static_auto_quar.get())

    def _pick_batch_folder(self) -> None:
        if not self.engine:
            messagebox.showinfo("Engine Loading", "Please wait until the ML engine finishes loading.")
            return
        folder = filedialog.askdirectory(title="Select Folder to Batch Scan")
        if folder:
            files = [
                f for f in Path(folder).iterdir()
                if f.is_file() and f.suffix.lower() in core.WATCH_EXTENSIONS
            ]
            if not files:
                messagebox.showwarning(
                    "No Binaries Found",
                    f"No {', '.join(sorted(core.WATCH_EXTENSIONS))} files found in {folder}.",
                )
                return
            self._run_scan_async(files, self.static_auto_quar.get())

    def _run_scan_async(self, files: list[Path], quarantine: bool) -> None:
        self._set_scan_buttons_state("disabled")
        self.status_var.set(f"● Scanning {len(files)} file(s)...")
        use_def = self.use_defender.get()
        auto_heal = self.auto_heal_defender.get()
        triage_params = inspect.signature(core.triage_file).parameters

        def _worker():
            scanned = 0
            for f in files:
                try:
                    kwargs = {"quarantine": quarantine}
                    if "use_defender" in triage_params:
                        kwargs["use_defender"] = use_def
                    if "auto_heal_defender" in triage_params:
                        kwargs["auto_heal_defender"] = auto_heal
                    res = core.triage_file(f, self.engine, **kwargs)
                    res.setdefault("target_path", str(f.resolve()))
                    scanned += 1
                    self.ui_queue.put(("scan_result", res))
                except Exception as exc:
                    self.ui_queue.put(("error", f"Skipped {f.name}: {exc}"))
            self.ui_queue.put(("batch_done", scanned))

        threading.Thread(target=_worker, daemon=True).start()

    def _browse_watch_folder(self) -> None:
        chosen = filedialog.askdirectory(title="Select Dynamic Dropzone Folder")
        if chosen:
            self.watch_folder_var.set(chosen)

    def _start_sentinel(self) -> None:
        if not self.engine:
            messagebox.showinfo("Engine Loading", "Please wait until the ML engine finishes loading.")
            return
        if self.sentinel_thread and self.sentinel_thread.is_alive():
            return

        folder = Path(self.watch_folder_var.get().strip() or "dropzone")
        quarantine = self.watch_auto_quar.get()
        enable_toast = self.watch_toasts.get()
        scan_existing = self.watch_scan_existing.get()
        use_def = self.use_defender.get()
        auto_heal = self.auto_heal_defender.get()

        self.sentinel_stop.clear()
        self.btn_start_sentinel.config(state="disabled")
        self.btn_stop_sentinel.config(state="normal")
        self.status_var.set(f"● Sentinel Watching: {folder.name}")
        self._log_feed_line(
            f"[WATCH] Monitoring {folder.resolve()} (Existing={'ON' if scan_existing else 'OFF'})"
        )

        def _worker():
            sig_params = inspect.signature(core.watch_folder).parameters
            if "stop_event" in sig_params and "on_event" in sig_params:
                w_kwargs = {}
                if "use_defender" in sig_params:
                    w_kwargs["use_defender"] = use_def
                if "auto_heal_defender" in sig_params:
                    w_kwargs["auto_heal_defender"] = auto_heal
                core.watch_folder(
                    folder=folder,
                    engine=self.engine,
                    quarantine=quarantine,
                    enable_toast=enable_toast,
                    scan_existing=scan_existing,
                    stop_event=self.sentinel_stop,
                    on_event=lambda r: self.ui_queue.put(("sentinel_event", r)),
                    
                )
            else:
                # Built-in fallback loop if backend watch_folder lacks stop_event/on_event
                folder.mkdir(parents=True, exist_ok=True)
                seen: dict[Path, float] = (
                    {}
                    if scan_existing
                    else {
                        f: f.stat().st_mtime
                        for f in folder.iterdir()
                        if f.is_file() and f.suffix.lower() in core.WATCH_EXTENSIONS
                    }
                )
                while not self.sentinel_stop.is_set():
                    for old_f in list(seen):
                        if not old_f.exists():
                            seen.pop(old_f, None)
                    for f in list(folder.iterdir()):
                        if not f.is_file() or f.suffix.lower() not in core.WATCH_EXTENSIONS:
                            continue
                        try:
                            mtime = f.stat().st_mtime
                        except OSError:
                            continue
                        if f in seen and seen[f] == mtime:
                            continue
                        if hasattr(core, "_wait_for_file_ready") and not core._wait_for_file_ready(f):
                            continue
                        seen[f] = mtime
                        try:
                            res = core.triage_file(f, self.engine, quarantine=quarantine)
                            res.setdefault("target_path", str(f.resolve()))
                            self.ui_queue.put(("sentinel_event", res))
                            if enable_toast and hasattr(core, "send_windows_toast"):
                                reason = res["plain_reasons"][0] if res.get("plain_reasons") else res.get("plain_headline", "")
                                suffix = " [QUARANTINED]" if res.get("quarantined") else ""
                                core.send_windows_toast(
                                    f"{res['verdict']}{suffix}: {res['filename']} ({res['risk_prob']*100:.1f}%)",
                                    reason,
                                )
                        except Exception as exc:
                            self.ui_queue.put(("error", f"Sentinel skipped {f.name}: {exc}"))
                    time.sleep(1.5)

        self.sentinel_thread = threading.Thread(target=_worker, daemon=True)
        self.sentinel_thread.start()

    def _stop_sentinel(self) -> None:
        self.sentinel_stop.set()
        self.btn_start_sentinel.config(state="normal")
        self.btn_stop_sentinel.config(state="disabled")
        self.status_var.set(f"● Ready ({self.engine.mode.upper()})" if self.engine else "● Stopped")
        self._log_feed_line("[STOP] Live Sentinel paused.")

    def _clear_feed(self) -> None:
        self.feed_text.config(state="normal")
        self.feed_text.delete("1.0", "end")
        self.feed_text.config(state="disabled")

    def _log_feed_line(self, line: str) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        self.feed_text.config(state="normal")
        self.feed_text.insert("end", f"{stamp} {line}\n")
        self.feed_text.see("end")
        self.feed_text.config(state="disabled")

    def _append_feed(self, res: dict) -> None:
        q_tag = " [QUARANTINED]" if res.get("quarantined") else ""
        d_ver = res.get("defender_verdict", "")
        d_tag = f" [DEF:{d_ver}]" if d_ver and d_ver not in ("DISABLED", "UNAVAILABLE") else ""
        self._log_feed_line(f"[{res['verdict']}] {res['filename']} ({res['risk_prob']*100:.1f}%){d_tag}{q_tag}")

    def _toggle_forensics(self) -> None:
        if self.forensics_visible.get():
            self.forensics_text.pack_forget()
            self.forensics_visible.set(False)
            self.btn_toggle_forensics.config(text="▸ Show Technical Forensics")
        else:
            self.forensics_text.pack(fill="both", expand=True)
            self.forensics_visible.set(True)
            self.btn_toggle_forensics.config(text="▾ Hide Technical Forensics")

    def _render_verdict(self, res: dict) -> None:
        self.current_result = res
        self._refresh_shield_badge()
        self._refresh_vault()

        verdict = res.get("verdict", "UNKNOWN")
        bg_color = (
            PALETTE["malicious"]
            if verdict == "MALICIOUS"
            else (PALETTE["review"] if verdict == "GRAY-ZONE REVIEW" else PALETTE["safe"])
        )
        self.verdict_banner.config(bg=bg_color)
        for lbl in (self.verdict_title_lbl, self.verdict_file_lbl, self.verdict_action_lbl):
            lbl.config(bg=bg_color, fg="#ffffff")

        clean_action = res.get("plain_action", "").replace("**", "")
        self.verdict_title_lbl.config(text=f"{verdict} — {res.get('risk_prob', 0.0)*100:.2f}% THREAT CONFIDENCE")
        def_badge = res.get("defender_badge", "Disabled")
        self.verdict_file_lbl.config(
            text=f"File: {res.get('filename', 'unknown')}   |   SHA-256: {res.get('sha256', '')[:16]}...   |   Defender: {def_badge}"
        )
        self.verdict_action_lbl.config(text=clean_action)

        self.reasons_text.config(state="normal")
        self.reasons_text.delete("1.0", "end")
        for r in res.get("plain_reasons", []):
            self.reasons_text.insert("end", f"• {r.replace('**', '').replace('`', '')}\n")
        self.reasons_text.config(state="disabled")

        sha = res.get("sha256", "")
        manifest = core.load_quarantine_manifest()
        is_quar = manifest.get(sha, {}).get("status") == "quarantined"
        live_exists = Path(res["target_path"]).exists() if res.get("target_path") else False

        self.btn_quar.config(state="normal" if (live_exists and not is_quar) else "disabled")
        self.btn_restore.config(state="normal" if is_quar else "disabled")
        self.btn_heal.config(state="normal" if sha else "disabled")
        self.btn_confirm.config(state="normal" if sha else "disabled")
        self.btn_report.config(
            state="normal" if res.get("report_path") and Path(res["report_path"]).exists() else "disabled"
        )
        self.btn_yara.config(
            state="normal"
            if res.get("yara_path") and res["yara_path"] != "N/A" and Path(res["yara_path"]).exists()
            else "disabled"
        )

        tel = res.get("telemetry", {})
        cluster = res.get("cluster", {})
        mitre = ", ".join(f"{t[0]} ({t[1]})" for t in res.get("mitre_hits", [])) or "None mapped"
        apis = ", ".join(res.get("flagged_apis", [])) or "None detected"
        models_str = " | ".join(f"{k}: {v*100:.1f}%" for k, v in res.get("layer_probs", {}).items()) or "See .md report"

        forensic_dump = (
            f"SHA-256          : {sha}\n"
            f"Authenticode     : {res.get('auth_badge', 'See .md report')}\n"
            f"Defender Oracle  : {def_badge}\n"
            f"Dual Consensus   : {res.get('consensus_status', 'Single-Engine ML')}\n"
            f"Campaign Cluster : ImpHash={cluster.get('imphash', 'N/A')} | Rich={cluster.get('rich_hash', 'N/A')} (Peers: {cluster.get('peer_count', 0)})\n"
            f"Self-Healing     : {res.get('healing_note', 'None')}\n"
            f"YARA Shield      : Hits={res.get('shield_hits') or 'None'} | Pruned={res.get('pruned_rules') or 'None'}\n"
            f"PE Geometry      : {tel.get('filesize', 0):,} B | Sections={tel.get('num_sections', 0)} (W+X={tel.get('wx_sections', 0)}) | MaxEnt={tel.get('max_entropy', 0):.3f}\n"
            f"Disasm (.text)   : {tel.get('disasm_insns', 0)} instructions | Disagreement Gap={res.get('disagreement_gap', 0)*100:.2f}%\n"
            f"MITRE ATT&CK     : {mitre}\n"
            f"Suspicious APIs  : {apis}\n"
            f"Ensemble Scores  : {models_str}\n"
            f"RL Policy        : {res.get('rl_note', 'Unavailable')} (scan delta: {res.get('rl_delta', 0.0):+.3f})\n"
        )
        self.forensics_text.config(state="normal")
        self.forensics_text.delete("1.0", "end")
        self.forensics_text.insert("1.0", forensic_dump)
        self.forensics_text.config(state="disabled")

    def _action_quarantine(self) -> None:
        if not self.current_result:
            return
        target = Path(self.current_result["target_path"])
        if not target.exists():
            messagebox.showwarning("Missing File", "File is no longer at its original path.")
            return
        q_path = core.quarantine_file(target, self.current_result["sha256"])
        self.current_result["quarantined"] = True
        self.current_result["quarantine_path"] = str(q_path)
        self.current_result["plain_action"] = f"Quarantined: Neutralized at {q_path}"
        rl_cls = getattr(core, "ContextualRLSelfHealer", None)
        if rl_cls is not None:
            ep_cnt = rl_cls().get_summary()["episodes"]
            self.current_result["rl_note"] = f"RL Policy Updated ({ep_cnt} episode(s))"
        self._render_verdict(self.current_result)
        self._log_feed_line(f"[QUARANTINED] {self.current_result['filename']}")

    def _action_restore(self) -> None:
        if not self.current_result:
            return
        restored = core.restore_from_quarantine(self.current_result["sha256"])
        if restored:
            self.current_result["quarantined"] = False
            self.current_result["target_path"] = str(restored)
            self.current_result["plain_action"] = f"Restored to: {restored}"
            self._render_verdict(self.current_result)
            self._log_feed_line(f"[RESTORED] {self.current_result['filename']}")

    def _action_heal_fp(self) -> None:
        if not self.current_result:
            return
        core.heal_false_positive(self.current_result["sha256"])
        self.current_result["quarantined"] = False
        self.current_result["healing_note"] = "Analyst-Verified Safe (Self-Healed)"
        self.current_result["plain_action"] = "Self-Healed: Marked Safe, Restored & YARA Shield Pruned."
        self._render_verdict(self.current_result)
        self._log_feed_line(f"[HEALED FP] {self.current_result['filename']}")

    def _action_confirm_malware(self) -> None:
        if not self.current_result:
            return
        core.confirm_malware(self.current_result["sha256"])
        self.current_result["healing_note"] = "Analyst-Confirmed Malware (Boosted)"
        self._render_verdict(self.current_result)
        self._log_feed_line(f"[CONFIRMED MALWARE] {self.current_result['filename']}")

    def _open_report(self) -> None:
        if self.current_result and self.current_result.get("report_path"):
            webbrowser.open(Path(self.current_result["report_path"]).resolve().as_uri())

    def _open_yara(self) -> None:
        if self.current_result and self.current_result.get("yara_path") not in (None, "N/A"):
            webbrowser.open(Path(self.current_result["yara_path"]).resolve().as_uri())

    def _on_close(self) -> None:
        self.sentinel_stop.set()
        self.destroy()


if __name__ == "__main__":
    app = TriageCommandCenter()
    app.mainloop()