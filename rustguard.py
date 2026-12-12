import customtkinter as ctk
import tkinter as tk
from tkinter import filedialog, messagebox
import math, re, threading, os, sys, subprocess, webbrowser

try:
    import pefile; PE_AVAILABLE = True
except ImportError: PE_AVAILABLE = False
try:
    import psutil; PSUTIL_AVAILABLE = True
except ImportError: PSUTIL_AVAILABLE = False
try:
    import winreg; WINREG_AVAILABLE = True
except ImportError: WINREG_AVAILABLE = False

PALETTE = {
    "bg": "#0a0f1a", "card": "#111827", "card_hover": "#1a2332",
    "accent": "#3b82f6", "accent2": "#60a5fa", "danger": "#ef4444",
    "warn": "#f59e0b", "ok": "#10b981", "text": "#e2e8f0",
    "text_dim": "#64748b", "border": "#1e293b",
}
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("dark-blue")

SUSPICIOUS_KEYWORDS = [b"powershell", b"cmd.exe", b"inject", b"miner", b"keylog",
    b"stratum", b"bitcoin", b"wallet", b"stealer", b"rat",
    b"virtualalloc", b"writeprocessmemory", b"createremotethread",
    b"setwindowshookex", b"getasynckeystate", b"urlmon"]
SUSPICIOUS_APIS = ["VirtualAlloc", "VirtualProtect", "WriteProcessMemory",
    "CreateRemoteThread", "SetWindowsHookEx", "GetAsyncKeyState",
    "URLDownloadToFile", "WinExec", "ShellExecute", "CreateProcess",
    "NtUnmapViewOfSection", "QueueUserAPC"]

def calculate_entropy(data):
    if not data: return 0.0
    e = 0.0
    for x in range(256):
        p = data.count(x) / len(data)
        if p > 0: e -= p * math.log2(p)
    return e

def scan_file(filepath, log_cb, progress_cb):
    res = {"entropy": 0.0, "keywords": [], "urls": [], "ips": [], "apis": [], "score": 0}
    log_cb(f"[*] Открываю: {os.path.basename(filepath)}", "info")
    try:
        with open(filepath, "rb") as f: data = f.read()
    except Exception as e:
        log_cb(f"[!] Ошибка: {e}", "error"); return res
    progress_cb(0.15)
    log_cb(f"[*] Размер: {len(data)/(1024*1024):.2f} MB", "info")
    ent = calculate_entropy(data); res["entropy"] = ent
    log_cb(f"[*] Энтропия: {ent:.3f}/8", "info")
    if ent > 7.5: log_cb("[!] Упакован/зашифрован", "warn"); res["score"] += 30
    elif ent > 7.0: log_cb("[?] Повышенная энтропия", "warn"); res["score"] += 15
    progress_cb(0.35)
    low = data.lower()
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in low: res["keywords"].append(kw.decode(errors="ignore"))
    if res["keywords"]:
        log_cb(f"[!] Строки: {', '.join(res['keywords'])}", "warn")
        res["score"] += 10 * len(res["keywords"])
    progress_cb(0.55)
    text = data.decode("latin-1", errors="ignore")
    urls = set(re.findall(r"https?://[^\s\"'<>]{4,}", text))
    ips = set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text))
    res["urls"], res["ips"] = list(urls)[:10], list(ips)[:10]
    if urls: log_cb(f"[!] URL: {len(urls)}", "warn"); res["score"] += 5
    if ips: log_cb(f"[!] IP: {len(ips)}", "warn"); res["score"] += 5
    progress_cb(0.75)
    if PE_AVAILABLE and data[:2] == b"MZ":
        try:
            pe = pefile.PE(data=data, fast_load=True); pe.parse_data_directories()
            for s in pe.sections:
                se = calculate_entropy(s.get_data())
                sn = s.Name.decode(errors="ignore").strip("\x00")
                if se > 7.4 and sn != ".rsrc":
                    log_cb(f"[!] Секция {sn} упакована (энтропия {se:.2f})", "warn")
                    res["score"] += 10
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    for imp in entry.imports:
                        if imp.name:
                            n = imp.name.decode(errors="ignore")
                            if n in SUSPICIOUS_APIS: res["apis"].append(n)
            if res["apis"]:
                log_cb(f"[!] API: {', '.join(set(res['apis']))}", "warn")
                res["score"] += 8 * len(set(res["apis"]))
        except Exception as e:
            log_cb(f"[?] PE parse fail: {e}", "warn")
    progress_cb(1.0)
    log_cb("[*] Готово.", "ok")
    return res

def verdict_from_score(s):
    if s >= 60: return "ОПАСНО", PALETTE["danger"]
    if s >= 25: return "ПОДОЗРИТЕЛЬНО", PALETTE["warn"]
    return "ЧИСТО", PALETTE["ok"]

def get_autostart_entries():
    entries = []
    reg_paths = [
        (winreg.HKEY_CURRENT_USER,  r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM Run (x86)")]
    if WINREG_AVAILABLE:
        for hive, path, label in reg_paths:
            try:
                with winreg.OpenKey(hive, path, 0, winreg.KEY_READ) as key:
                    i = 0
                    while True:
                        try:
                            name, val, _ = winreg.EnumValue(key, i); i += 1
                            entries.append({"source": label, "name": name, "command": val,
                                            "type": "registry", "hive": hive, "path": path})
                        except OSError: break
            except Exception: pass
    for d in [os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup"),
              os.path.join(os.environ.get("PROGRAMDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup")]:
        if os.path.isdir(d):
            for fn in os.listdir(d):
                entries.append({"source": "Startup", "name": fn, "command": os.path.join(d, fn),
                                "type": "file", "path": os.path.join(d, fn)})
    return entries

def remove_autostart(entry):
    if entry["type"] == "registry":
        try:
            with winreg.OpenKey(entry["hive"], entry["path"], 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, entry["name"])
            return True, "Удалено из реестра"
        except Exception as e: return False, str(e)
    elif entry["type"] == "file":
        try: os.remove(entry["path"]); return True, "Файл удалён"
        except Exception as e: return False, str(e)
    return False, "?"

SUSPICIOUS_PATHS = ["\\temp\\", "\\appdata\\local\\temp", "\\downloads\\", "\\public\\", "\\$recycle.bin"]
SUSPICIOUS_NAMES = ["svch0st", "lsasss", "csrsss", "explorer1", "winlogon1"]

def flag_process(p):
    flags = []
    try:
        exe = (p.exe() or "").lower(); name = p.name().lower()
        if any(sp in exe for sp in SUSPICIOUS_PATHS): flags.append("Temp")
        if any(sn in name for sn in SUSPICIOUS_NAMES): flags.append("маскировка")
        if exe and not os.path.exists(exe): flags.append("файл удалён")
    except: pass
    return flags

RUNONCE_KEY = r"Software\Microsoft\Windows\CurrentVersion\RunOnce"
RUNONCE_VALUE = "*RustGuardSafeMode"

def get_exe_path():
    if getattr(sys, "frozen", False): return sys.executable
    return os.path.abspath(sys.argv[0])

def install_safemode():
    if not WINREG_AVAILABLE: return False, "winreg недоступен"
    exe = get_exe_path()
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUNONCE_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, RUNONCE_VALUE, 0, winreg.REG_SZ, f'"{exe}"')
        return True, f"Запись добавлена:\n{exe}"
    except Exception as e: return False, str(e)

def uninstall_safemode():
    if not WINREG_AVAILABLE: return False, "winreg недоступен"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUNONCE_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, RUNONCE_VALUE)
        return True, "Удалено"
    except FileNotFoundError: return True, "Записи не было"
    except Exception as e: return False, str(e)

def check_safemode_installed():
    if not WINREG_AVAILABLE: return False
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUNONCE_KEY, 0, winreg.KEY_READ) as key:
            winreg.QueryValueEx(key, RUNONCE_VALUE)
        return True
    except: return False

def draw_gradient(canvas, w, h, start, end, steps=120):
    canvas.delete("all")
    if w < 2: return
    for i in range(steps):
        t = i / (steps - 1)
        r = int(start[0] + (end[0] - start[0]) * t)
        g = int(start[1] + (end[1] - start[1]) * t)
        b = int(start[2] + (end[2] - start[2]) * t)
        canvas.create_rectangle(i*w/steps, 0, (i+1)*w/steps+1, h,
                                fill=f"#{r:02x}{g:02x}{b:02x}", outline="")
class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("RustGuard Scanner")
        self.geometry("1000x760"); self.minsize(900, 700)
        self.filepath = None
        self.autostart_entries = []
        self.proc_refresh_job = None
        self._selected_proc_pid = None
        self._selected_autostart_index = None
        self._progress_value = 0.0
        self._build_ui()

    def _build_ui(self):
        self.header = tk.Canvas(self, height=72, highlightthickness=0, bg=PALETTE["card"])
        self.header.pack(fill="x")
        self.header.bind("<Configure>", lambda e: draw_gradient(
            self.header, e.width, 72, (0x0a,0x16,0x28), (0x1e,0x6f,0xd9)))
        ctk.CTkLabel(self.header, text="🛡  RustGuard Scanner",
            font=ctk.CTkFont(size=22, weight="bold"), text_color="#ffffff",
            fg_color="transparent").place(x=24, y=12)
        ctk.CTkLabel(self.header, text="эвристический анализатор · защита от стилеров и RAT",
            font=ctk.CTkFont(size=11), text_color="#cbd5e1", fg_color="transparent").place(x=26, y=42)
        self.theme_btn = ctk.CTkButton(self.header, text="☀️", width=40, height=36,
            corner_radius=18, fg_color="#1e293b", hover_color="#334155",
            text_color="#e2e8f0", font=ctk.CTkFont(size=16, weight="bold"),
            command=self._toggle_theme)
        self.theme_btn.place(relx=1.0, x=-60, y=18)

        self.tabview = ctk.CTkTabview(self, fg_color=PALETTE["bg"],
            segmented_button_selected_color=PALETTE["accent"],
            segmented_button_selected_hover_color="#2563eb",
            segmented_button_unselected_color=PALETTE["card"],
            segmented_button_unselected_hover_color=PALETTE["card_hover"],
            text_color=PALETTE["text"], corner_radius=14, border_width=0)
        self.tabview.pack(fill="both", expand=True, padx=16, pady=(8, 4))
        for n in ["Сканер", "Автозагрузка", "Процессы", "Восстановление", "Безопасный режим"]:
            self.tabview.add(n)
        self._build_scanner_tab(self.tabview.tab("Сканер"))
        self._build_autostart_tab(self.tabview.tab("Автозагрузка"))
        self._build_proc_tab(self.tabview.tab("Процессы"))
        self._build_restore_tab(self.tabview.tab("Восстановление"))
        self._build_safemode_tab(self.tabview.tab("Безопасный режим"))

        bar = ctk.CTkFrame(self, height=28, fg_color=PALETTE["card"], corner_radius=0)
        bar.pack(fill="x", side="bottom")
        self.status_left = ctk.CTkLabel(bar, text="● Готов",
            text_color=PALETTE["accent"], font=ctk.CTkFont(size=11))
        self.status_left.pack(side="left", padx=12, pady=4)
        admin = self._is_admin()
        ctk.CTkLabel(bar, text=f"v1.0  ·  {'👑 администратор' if admin else '👤 пользователь'}",
            text_color=PALETTE["text_dim"], font=ctk.CTkFont(size=11)).pack(side="right", padx=12, pady=4)

    def _toggle_theme(self):
        if ctk.get_appearance_mode() == "Dark":
            ctk.set_appearance_mode("Light"); self.theme_btn.configure(text="🌙")
        else:
            ctk.set_appearance_mode("Dark"); self.theme_btn.configure(text="☀️")

    def _is_admin(self):
        try:
            import ctypes; return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except: return False

    def _build_scanner_tab(self, parent):
        card = ctk.CTkFrame(parent, fg_color=PALETTE["card"], corner_radius=14)
        card.pack(fill="x", padx=4, pady=(4, 8))
        self.file_label = ctk.CTkLabel(card, text="📄  Файл не выбран", anchor="w",
            text_color=PALETTE["text"], font=ctk.CTkFont(size=13))
        self.file_label.pack(side="left", padx=18, pady=14, fill="x", expand=True)
        ctk.CTkButton(card, text="Выбрать файл", width=140, height=36, corner_radius=18,
            fg_color=PALETTE["accent"], hover_color="#2563eb", text_color="#ffffff",
            font=ctk.CTkFont(weight="bold"), command=self.pick_file).pack(side="right", padx=12, pady=12)

        af = ctk.CTkFrame(parent, fg_color="transparent"); af.pack(fill="x", pady=4)
        self.scan_btn = ctk.CTkButton(af, text="▶  Сканировать", height=42, corner_radius=21,
            font=ctk.CTkFont(size=14, weight="bold"), fg_color=PALETTE["accent"],
            hover_color="#2563eb", text_color="#ffffff", command=self.start_scan, state="disabled")
        self.scan_btn.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self.vt_btn = ctk.CTkButton(af, text="🌐  VirusTotal", height=42, width=170, corner_radius=21,
            fg_color=PALETTE["card"], hover_color=PALETTE["card_hover"],
            text_color=PALETTE["text"], command=self.open_vt, state="disabled")
        self.vt_btn.pack(side="left")

        self.progress_canvas = tk.Canvas(parent, height=8, highlightthickness=0, bg=PALETTE["bg"])
        self.progress_canvas.pack(fill="x", pady=10)
        self.progress_canvas.bind("<Configure>", lambda e: self._draw_progress(self._progress_value))

        vcard = ctk.CTkFrame(parent, fg_color=PALETTE["card"], corner_radius=14, height=150)
        vcard.pack(fill="x", pady=4); vcard.pack_propagate(False)
        self.risk_canvas = tk.Canvas(vcard, width=110, height=110, bg=PALETTE["card"], highlightthickness=0)
        self.risk_canvas.pack(side="left", padx=20, pady=20)
        self._draw_risk_ring(0, PALETTE["text_dim"])
        vbox = ctk.CTkFrame(vcard, fg_color="transparent"); vbox.pack(side="left", fill="both", expand=True, pady=18)
        self.verdict_label = ctk.CTkLabel(vbox, text="—", font=ctk.CTkFont(size=22, weight="bold"),
            text_color=PALETTE["text_dim"], anchor="w"); self.verdict_label.pack(anchor="w")
        self.score_label = ctk.CTkLabel(vbox, text="Выбери файл и нажми «Сканировать»",
            font=ctk.CTkFont(size=12), text_color=PALETTE["text_dim"], anchor="w")
        self.score_label.pack(anchor="w", pady=(4, 0))

        ctk.CTkLabel(parent, text="Журнал анализа", anchor="w", text_color=PALETTE["text_dim"],
            font=ctk.CTkFont(size=11, weight="bold")).pack(fill="x", pady=(8, 2))
        self.log_box = ctk.CTkTextbox(parent, font=ctk.CTkFont(family="Consolas", size=12),
            fg_color=PALETTE["card"], text_color=PALETTE["text"], corner_radius=12,
            border_width=1, border_color=PALETTE["border"])
        self.log_box.pack(fill="both", expand=True, pady=4)
        self.log_box.configure(state="disabled")
        for tag, color in [("info", PALETTE["text"]), ("warn", PALETTE["warn"]),
                           ("error", PALETTE["danger"]), ("ok", PALETTE["ok"])]:
            self.log_box.tag_config(tag, foreground=color)

    def _draw_progress(self, value):
        c = self.progress_canvas; c.delete("all")
        w = c.winfo_width()
        if w < 2: return
        c.create_rectangle(0, 0, w, 8, fill=PALETTE["border"], outline="")
        fw = int(w * max(0, min(1, value)))
        if fw > 0:
            for i in range(60):
                t = i / 59
                if t > value: break
                r = int(0x3b + (0x60 - 0x3b) * t); g = int(0x82 + (0xa5 - 0x82) * t); b = int(0xf6 + (0xfa - 0xf6) * t)
                c.create_rectangle(i*fw/60, 0, (i+1)*fw/60+1, 8, fill=f"#{r:02x}{g:02x}{b:02x}", outline="")

    def _set_progress(self, v):
        self._progress_value = v; self._draw_progress(v)

    def _draw_risk_ring(self, score, color):
        c = self.risk_canvas; c.delete("all")
        c.create_oval(10, 10, 100, 100, outline=PALETTE["border"], width=8)
        if score > 0:
            c.create_arc(10, 10, 100, 100, start=90, extent=-min(score, 100)*3.6, outline=color, width=8, style="arc")
        c.create_text(55, 50, text=f"{score}", fill=color, font=("Segoe UI", 20, "bold"))
        c.create_text(55, 72, text="риск", fill=PALETTE["text_dim"], font=("Segoe UI", 9))

    def pick_file(self):
        path = filedialog.askopenfilename(title="Выбери файл",
            filetypes=[("Все файлы", "*.*"), ("EXE/DLL", "*.exe *.dll")])
        if path:
            self.filepath = path
            size = os.path.getsize(path) / (1024*1024)
            self.file_label.configure(text=f"📄  {os.path.basename(path)}  ({size:.2f} MB)")
            self.scan_btn.configure(state="normal"); self.vt_btn.configure(state="normal")

    def _log(self, text, tag="info"):
        self.log_box.configure(state="normal")
        self.log_box.insert("end", text + "\n", tag)
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def start_scan(self):
        if not self.filepath: return
        self.scan_btn.configure(state="disabled"); self._set_progress(0)
        self.verdict_label.configure(text="Сканирование...", text_color=PALETTE["text_dim"])
        threading.Thread(target=self._scan_worker, daemon=True).start()

    def _scan_worker(self):
        res = scan_file(self.filepath,
            lambda t, g: self.after(0, lambda: self._log(t, g)),
            lambda v: self.after(0, lambda: self._set_progress(v)))
        verdict, color = verdict_from_score(res["score"])
        self.after(0, lambda: self._finish(res, verdict, color))

    def _finish(self, res, verdict, color):
        self.verdict_label.configure(text=verdict, text_color=color)
        self.score_label.configure(text=f"Энтропия: {res['entropy']:.2f} · строк: {len(res['keywords'])} · URL: {len(res['urls'])} · API: {len(set(res['apis']))}",
            text_color=PALETTE["text_dim"])
        self._draw_risk_ring(res["score"], color)
        for u in res["urls"]: self._log(f"    URL: {u}", "warn")
        for i in res["ips"]: self._log(f"    IP: {i}", "warn")
        self.scan_btn.configure(state="normal")
        self._log(f"[=] Вердикт: {verdict}", "ok")
        self.status_left.configure(text=f"● {verdict}", text_color=color)

    def open_vt(self):
        if self.filepath:
            webbrowser.open("https://www.virustotal.com/gui/home/upload")
            messagebox.showinfo("VirusTotal", "Загрузи файл вручную на открывшейся странице.")

    def _build_autostart_tab(self, parent):
        top = ctk.CTkFrame(parent, fg_color="transparent"); top.pack(fill="x", pady=5)
        ctk.CTkButton(top, text="🔄 Обновить", width=150, fg_color=PALETTE["accent"],
            hover_color="#2563eb", text_color="#ffffff", command=self.refresh_autostart).pack(side="left")
        ctk.CTkButton(top, text="🗑 Удалить", width=150, fg_color=PALETTE["danger"],
            hover_color="#dc2626", text_color="#ffffff", command=self.remove_selected_autostart).pack(side="left", padx=8)
        self.autostart_box = ctk.CTkTextbox(parent, font=ctk.CTkFont(family="Consolas", size=12),
            fg_color=PALETTE["card"], text_color=PALETTE["text"], corner_radius=12)
        self.autostart_box.pack(fill="both", expand=True, pady=8)
        self.autostart_box.configure(state="disabled")
        self.autostart_box.tag_config("header", foreground=PALETTE["ok"])
        self.autostart_box.tag_config("warn", foreground=PALETTE["warn"])
        self.autostart_box.tag_config("danger", foreground=PALETTE["danger"])
        self.autostart_box.tag_config("info", foreground=PALETTE["text"])
        self.autostart_box.bind("<Button-1>", self._on_autostart_click)
        self.after(200, self.refresh_autostart)

    def refresh_autostart(self):
        self.autostart_entries = get_autostart_entries()
        self.autostart_box.configure(state="normal"); self.autostart_box.delete("1.0", "end")
        self.autostart_box.insert("end", f"Всего: {len(self.autostart_entries)}\n\n", "header")
        for i, e in enumerate(self.autostart_entries):
            cl = (e["command"] or "").lower()
            tag = "danger" if any(x in cl for x in ["temp", "downloads"]) else \
                  "warn" if any(x in cl for x in ["powershell", "cmd /c", "wscript"]) else "info"
            self.autostart_box.insert("end", f"[{i+1}] ({e['source']}) {e['name']}\n      → {e['command']}\n\n", tag)
        self.autostart_box.configure(state="disabled")
        self._selected_autostart_index = None

    def _on_autostart_click(self, event):
        try:
            line = int(self.autostart_box.index(f"@{event.x},{event.y}").split(".")[0])
            for i in range(line, 0, -1):
                m = re.match(r"\[(\d+)\]", self.autostart_box.get(f"{i}.0", f"{i}.end").strip())
                if m: self._selected_autostart_index = int(m.group(1)) - 1; break
        except: pass

    def remove_selected_autostart(self):
        idx = self._selected_autostart_index
        if idx is None or idx >= len(self.autostart_entries):
            messagebox.showwarning("Автозагрузка", "Сначала выбери строку"); return
        e = self.autostart_entries[idx]
        if not messagebox.askyesno("Удалить?", f"{e['name']}\n{e['command']}"): return
        ok, msg = remove_autostart(e)
        (messagebox.showinfo if ok else messagebox.showerror)("Результат", msg)
        if ok: self.refresh_autostart()

    def _build_proc_tab(self, parent):
        top = ctk.CTkFrame(parent, fg_color="transparent"); top.pack(fill="x", pady=5)
        ctk.CTkButton(top, text="🔄 Обновить", width=140, fg_color=PALETTE["accent"],
            hover_color="#2563eb", text_color="#ffffff", command=self.refresh_procs).pack(side="left")
        ctk.CTkButton(top, text="🛑 Завершить", width=160, fg_color=PALETTE["danger"],
            hover_color="#dc2626", text_color="#ffffff", command=self.kill_selected_proc).pack(side="left", padx=8)
        self.auto_refresh_var = tk.BooleanVar(value=False)
        ctk.CTkCheckBox(top, text="Автообновление (2с)", variable=self.auto_refresh_var,
            command=self._toggle_auto_refresh, fg_color=PALETTE["accent"]).pack(side="left", padx=12)
        cols = ctk.CTkFrame(parent, fg_color="transparent"); cols.pack(fill="x", pady=(8, 2))
        for text, w in [("PID", 70), ("Имя", 220), ("CPU %", 80), ("RAM MB", 90), ("Путь", 400)]:
            ctk.CTkLabel(cols, text=text, width=w, anchor="w", font=ctk.CTkFont(weight="bold"),
                text_color=PALETTE["text"]).pack(side="left")
        self.proc_frame = ctk.CTkScrollableFrame(parent, fg_color=PALETTE["card"], corner_radius=12)
        self.proc_frame.pack(fill="both", expand=True, pady=5)
        self.proc_rows = []
        self.after(300, self.refresh_procs)

    def _toggle_auto_refresh(self):
        if self.proc_refresh_job: self.after_cancel(self.proc_refresh_job); self.proc_refresh_job = None
        if self.auto_refresh_var.get(): self._auto_refresh_loop()

    def _auto_refresh_loop(self):
        self.refresh_procs()
        if self.auto_refresh_var.get(): self.proc_refresh_job = self.after(2000, self._auto_refresh_loop)

    def refresh_procs(self):
        if not PSUTIL_AVAILABLE: return
        for row in self.proc_rows: row.destroy()
        self.proc_rows = []
        procs = []
        for p in psutil.process_iter(["pid", "name", "memory_info"]):
            try:
                cpu = p.cpu_percent(interval=None)
                mem = (p.info["memory_info"].rss / (1024*1024)) if p.info["memory_info"] else 0
                procs.append((p.pid, p.info["name"] or "?", cpu, mem, p))
            except: pass
        procs.sort(key=lambda x: x[2], reverse=True)
        for pid, name, cpu, mem, p in procs[:40]:
            flags = flag_process(p)
            fg, tc = (PALETTE["danger"]+"33", PALETTE["warn"]) if flags else ("transparent", PALETTE["text"])
            try: exe = p.exe() or ""
            except: exe = ""
            row = ctk.CTkFrame(self.proc_frame, fg_color=fg, height=28); row.pack(fill="x", pady=1)
            def mk(txt, w, color=tc):
                ctk.CTkLabel(row, text=txt, width=w, anchor="w", text_color=color,
                    font=ctk.CTkFont(size=12)).pack(side="left", padx=2)
            mk(str(pid), 70); mk(name + (" ⚠" if flags else ""), 220)
            mk(f"{cpu:.1f}", 80); mk(f"{mem:.0f}", 90)
            mk((exe[:70]+"...") if len(exe) > 70 else exe, 400)
            row.bind("<Button-1>", lambda e, pi=pid: setattr(self, "_selected_proc_pid", pi))
            for c in row.winfo_children():
                c.bind("<Button-1>", lambda e, pi=pid: setattr(self, "_selected_proc_pid", pi))
            self.proc_rows.append(row)

    def kill_selected_proc(self):
        if not self._selected_proc_pid:
            messagebox.showwarning("Процессы", "Сначала выбери процесс"); return
        try:
            p = psutil.Process(self._selected_proc_pid)
            if messagebox.askyesno("Завершить?", f"{p.name()} (PID {self._selected_proc_pid})?"):
                p.terminate()
                try: p.wait(timeout=3)
                except: p.kill()
                self.refresh_procs()
        except Exception as e: messagebox.showerror("Ошибка", str(e))
    def _build_restore_tab(self, parent):
        ctk.CTkLabel(parent, text="Быстрые действия для восстановления Windows",
            font=ctk.CTkFont(size=14, weight="bold"), text_color=PALETTE["text"]).pack(pady=(10, 5))
        ctk.CTkLabel(parent, text="⚠️ Некоторые действия требуют прав администратора",
            text_color=PALETTE["warn"], font=ctk.CTkFont(size=11)).pack(pady=(0, 10))
        grid = ctk.CTkFrame(parent, fg_color="transparent"); grid.pack(fill="both", expand=True, padx=10)
        buttons = [
            ("🔤 Восстановить шрифты", self.fix_fonts),
            ("🛡 Включить UAC", self.enable_uac),
            ("📁 Показать скрытые файлы", self.show_hidden_files),
            ("🧩 Восстановить ассоциации EXE", self.fix_exe_assoc),
            ("🔧 Проверить целостность (SFC)", self.run_sfc),
            ("🧹 Очистить Temp", self.clean_temp)]
        for i, (text, cmd) in enumerate(buttons):
            ctk.CTkButton(grid, text=text, command=cmd, height=44, corner_radius=12,
                fg_color=PALETTE["card"], hover_color=PALETTE["card_hover"],
                text_color=PALETTE["text"], font=ctk.CTkFont(size=13, weight="bold")
            ).grid(row=i//2, column=i%2, padx=8, pady=8, sticky="ew")
        grid.grid_columnconfigure(0, weight=1); grid.grid_columnconfigure(1, weight=1)
        self.restore_log = ctk.CTkTextbox(parent, height=150, font=ctk.CTkFont(family="Consolas", size=11),
            fg_color=PALETTE["card"], text_color=PALETTE["text"], corner_radius=12)
        self.restore_log.pack(fill="both", expand=True, padx=10, pady=5)
        self.restore_log.configure(state="disabled")
        self.restore_log.tag_config("ok", foreground=PALETTE["ok"])
        self.restore_log.tag_config("err", foreground=PALETTE["danger"])
        self.restore_log.tag_config("info", foreground=PALETTE["text"])

    def _rlog(self, text, tag="info"):
        self.restore_log.configure(state="normal")
        self.restore_log.insert("end", text + "\n", tag)
        self.restore_log.see("end"); self.restore_log.configure(state="disabled")

    def _run_cmd(self, cmd, timeout=1200):
        try:
            si = subprocess.STARTUPINFO(); si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            r = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                timeout=timeout, startupinfo=si, encoding="cp866", errors="ignore")
            return r.returncode, (r.stdout or "") + (r.stderr or "")
        except subprocess.TimeoutExpired: return -1, "Таймаут"
        except Exception as e: return -1, str(e)

    def fix_fonts(self):
        self._rlog("[*] Перезапуск FontCache...")
        for svc in ["FontCache", "FontCache3.0.0.0"]:
            self._run_cmd(f"net stop {svc} /y"); code, _ = self._run_cmd(f"net start {svc}")
            self._rlog(f"[{svc}] код {code}", "ok" if code == 0 else "err")
        self._rlog("[+] Готово. Перезагрузи ПК если шрифты не видны.", "ok")

    def enable_uac(self):
        if not messagebox.askyesno("UAC", "Включить UAC? Нужна перезагрузка."): return
        for c in ['reg add "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" /v EnableLUA /t REG_DWORD /d 1 /f',
                  'reg add "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" /v ConsentPromptBehaviorAdmin /t REG_DWORD /d 5 /f']:
            code, _ = self._run_cmd(c); self._rlog(f"  код {code}", "ok" if code == 0 else "err")
        self._rlog("[+] UAC включён. Перезагрузи ПК.", "ok")

    def show_hidden_files(self):
        self._run_cmd('reg add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced" /v Hidden /t REG_DWORD /d 1 /f')
        self._run_cmd('reg add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced" /v ShowSuperHidden /t REG_DWORD /d 1 /f')
        self._run_cmd("taskkill /f /im explorer.exe")
        subprocess.Popen("explorer.exe", shell=True)
        self._rlog("[+] Готово. Проводник перезапущен.", "ok")

    def fix_exe_assoc(self):
        if not messagebox.askyesno("EXE", "Восстановить ассоциацию .exe?"): return
        code, _ = self._run_cmd('reg add "HKCR\\exefile\\shell\\open\\command" /ve /t REG_SZ /d "\\"%1\\" %*" /f')
        self._rlog(f"[+] Готово, код {code}", "ok" if code == 0 else "err")

    def run_sfc(self):
        if not messagebox.askyesno("SFC", "Запустить sfc /scannow? 5–15 минут."): return
        self._rlog("[*] Запуск sfc /scannow...")
        self.update_idletasks()
        code, out = self._run_cmd("sfc /scannow")
        self._rlog(f"[+] SFC код {code}", "ok" if code == 0 else "err")
        for l in out.splitlines()[-10:]:
            if l.strip(): self._rlog(f"  {l}")

    def clean_temp(self):
        if not messagebox.askyesno("Temp", "Очистить временные файлы?"): return
        import shutil
        temp = os.environ.get("TEMP", ""); rem = err = 0
        if temp and os.path.isdir(temp):
            for n in os.listdir(temp):
                p = os.path.join(temp, n)
                try:
                    if os.path.isfile(p) or os.path.islink(p): os.remove(p); rem += 1
                    elif os.path.isdir(p): shutil.rmtree(p, ignore_errors=True); rem += 1
                except: err += 1
        self._rlog(f"[+] Удалено: {rem}, ошибок: {err}", "ok")

    def _build_safemode_tab(self, parent):
        ctk.CTkLabel(parent, text="Установка автозапуска в безопасном режиме",
            font=ctk.CTkFont(size=14, weight="bold"), text_color=PALETTE["text"]).pack(pady=(20, 5))
        ctk.CTkLabel(parent, text="Запись в RunOnce со звёздочкой — запуск один раз",
            text_color=PALETTE["text_dim"], font=ctk.CTkFont(size=11)).pack(pady=(0, 20))
        self.sm_status = ctk.CTkLabel(parent, text="", font=ctk.CTkFont(size=14, weight="bold"))
        self.sm_status.pack(pady=10)
        for text, cmd, color in [
            ("⚙ Установить автозапуск", self.sm_install, PALETTE["accent"]),
            ("🗑 Удалить автозапуск", self.sm_uninstall, PALETTE["danger"]),
            ("🔄 Проверить статус", self.sm_check, PALETTE["card"])]:
            ctk.CTkButton(parent, text=text, width=320, height=44, corner_radius=12,
                fg_color=color, hover_color="#2563eb" if color == PALETTE["accent"] else "#dc2626" if color == PALETTE["danger"] else PALETTE["card_hover"],
                text_color="#ffffff" if color != PALETTE["card"] else PALETTE["text"],
                font=ctk.CTkFont(size=13, weight="bold"), command=cmd).pack(pady=6)
        self.sm_log = ctk.CTkTextbox(parent, height=120, font=ctk.CTkFont(family="Consolas", size=11),
            fg_color=PALETTE["card"], text_color=PALETTE["text"], corner_radius=12)
        self.sm_log.pack(fill="both", expand=True, padx=20, pady=20)
        self.sm_log.configure(state="disabled")
        self.sm_log.tag_config("ok", foreground=PALETTE["ok"])
        self.sm_log.tag_config("err", foreground=PALETTE["danger"])
        self.sm_check()

    def _smlog(self, text, tag="info"):
        self.sm_log.configure(state="normal")
        self.sm_log.insert("end", text + "\n", tag)
        self.sm_log.see("end"); self.sm_log.configure(state="disabled")

    def sm_install(self):
        ok, msg = install_safemode()
        self._smlog(("[+] " if ok else "[!] ") + msg, "ok" if ok else "err")
        self.sm_check()

    def sm_uninstall(self):
        ok, msg = uninstall_safemode()
        self._smlog(("[+] " if ok else "[!] ") + msg, "ok" if ok else "err")
        self.sm_check()

    def sm_check(self):
        installed = check_safemode_installed()
        self.sm_status.configure(
            text="✅ УСТАНОВЛЕН" if installed else "❌ НЕ УСТАНОВЛЕН",
            text_color=PALETTE["ok"] if installed else PALETTE["text_dim"])

if __name__ == "__main__":
    App().mainloop()
