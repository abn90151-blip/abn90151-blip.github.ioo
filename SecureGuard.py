# -*- coding: utf-8 -*-
"""SecureGuard Pro 2.0 - educational security suite (file scan, encryption, password vault)."""
import csv
import hashlib
import io
import json
import math
import os
import queue
import secrets
import string
import sys
import threading
import time
import tkinter as tk
from collections import Counter
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from tkinter import font as tkfont

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
except ImportError:
    command = f'& "{sys.executable}" -m pip install cryptography'
    print("Missing library. Run:\n" + command)
    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    messagebox.showerror("SecureGuard", "Missing library / مكتبة ناقصة\n\n" + command, parent=root)
    sys.exit(1)

# =====================================================================  CORE
MAGIC = b"SG01"
MAX_ENCRYPT = 200 * 1024 * 1024
DATA_DIR = Path.home() / ".secureguard"
OLD_VAULT = Path.home() / ".secureguard_vault.bin"
PERMS = ("scan", "crypto", "vault")
DEFAULTS = {"lang": "ar", "size": 12, "lock_min": 5, "clip_sec": 20}


def derive_key(password, salt):
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode("utf-8"))


def seal(data, key):
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, MAGIC)


def unseal(blob, key):
    return AESGCM(key).decrypt(blob[:12], blob[12:], MAGIC)


def encrypt_bytes(data, password):
    salt = os.urandom(16)
    return MAGIC + salt + seal(data, derive_key(password, salt))


def decrypt_bytes(blob, password):
    if len(blob) < 48 or blob[:4] != MAGIC:
        raise AppError("not_encrypted")
    try:
        return unseal(blob[20:], derive_key(password, blob[4:20]))
    except InvalidTag:
        raise AppError("bad_decrypt") from None


class AppError(Exception):
    """An expected error; the message is a translation key."""


def write_safely(path, data):
    tmp = Path(str(path) + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def free_name(path):
    path = Path(path)
    candidate, i = path, 1
    while candidate.exists():
        candidate = path.with_name(f"{path.stem} ({i}){path.suffix}")
        i += 1
    return candidate


class Store:
    """Users, settings and activity log. Each user has a random data key,
    wrapped with a key derived from the password; the vault uses the data key."""

    def __init__(self, folder=DATA_DIR):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)
        self.path = self.folder / "db.json"
        self.db = {"settings": dict(DEFAULTS), "users": {}, "log": []}
        if self.path.exists():
            self.db.update(json.loads(self.path.read_text(encoding="utf-8")))
        self.settings = {**DEFAULTS, **self.db["settings"]}
        self.db["settings"] = self.settings

    def save(self):
        write_safely(self.path, json.dumps(self.db, ensure_ascii=False, indent=1).encode("utf-8"))

    def log(self, user, action, detail=""):
        self.db["log"].append([datetime.now().strftime("%Y-%m-%d %H:%M:%S"), user, action, detail])
        del self.db["log"][:-500]
        self.save()

    @staticmethod
    def check_password(password):
        if len(password) < 8:
            raise AppError("short_pw")

    def _wrap(self, record, password, data_key):
        salt = os.urandom(16)
        record["salt"] = salt.hex()
        record["key"] = seal(data_key, derive_key(password, salt)).hex()

    def add_user(self, name, password, role="user", perms=PERMS):
        name = name.strip()
        if not name:
            raise AppError("need_name")
        if name.casefold() in self.db["users"]:
            raise AppError("user_exists")
        self.check_password(password)
        record = {"name": name, "id": secrets.token_hex(8), "role": role, "perms": list(perms)}
        self._wrap(record, password, os.urandom(32))
        self.db["users"][name.casefold()] = record
        self.save()

    def login(self, name, password):
        record = self.db["users"].get(name.strip().casefold())
        if record is None:
            raise AppError("bad_login")
        try:
            key = unseal(bytes.fromhex(record["key"]), derive_key(password, bytes.fromhex(record["salt"])))
        except InvalidTag:
            raise AppError("bad_login") from None
        return record, key

    def change_password(self, name, old, new):
        self.check_password(new)
        record, key = self.login(name, old)
        self._wrap(record, new, key)
        self.save()

    def can(self, record, perm):
        return record["role"] == "admin" or perm in record["perms"]

    def delete_user(self, name):
        record = self.db["users"].pop(name.casefold())
        self.save()
        self.vault_path(record).unlink(missing_ok=True)

    def vault_path(self, record):
        return self.folder / f"vault_{record['id']}.bin"

    def load_vault(self, record, key):
        path = self.vault_path(record)
        if not path.exists():
            return []
        return json.loads(unseal(path.read_bytes(), key))

    def save_vault(self, record, key, items):
        write_safely(self.vault_path(record), seal(json.dumps(items).encode("utf-8"), key))


SIGNATURES = [
    (b"MZ", "Windows EXE", {".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".pyd", ".efi", ".mui"}),
    (b"\x7fELF", "Linux ELF", {"", ".so", ".bin", ".o", ".elf"}),
    (b"%PDF", "PDF", {".pdf"}),
    (b"\x89PNG", "PNG", {".png"}),
    (b"\xff\xd8\xff", "JPEG", {".jpg", ".jpeg"}),
    (b"PK\x03\x04", "ZIP / Office", {".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk", ".odt", ".ods", ".epub", ".whl"}),
]
RISKY = {".exe", ".scr", ".bat", ".cmd", ".vbs", ".js", ".ps1", ".msi", ".jar", ".com", ".hta", ".lnk"}
DECOYS = {".pdf", ".doc", ".docx", ".jpg", ".png", ".txt", ".mp4"}


def scan_file(path):
    path = Path(path)
    sha, counts, size, head = hashlib.sha256(), Counter(), 0, b""
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            head = head or chunk[:16]
            sha.update(chunk)
            if size < 8 << 20:
                counts.update(chunk)
            size += len(chunk)
    total = sum(counts.values())
    entropy = -sum(n / total * math.log2(n / total) for n in counts.values()) if total else 0.0
    ext = path.suffix.lower()
    kind, notes, level = "-", [], 0
    for magic, name, allowed in SIGNATURES:
        if head.startswith(magic):
            kind = name
            if ext not in allowed:
                notes.append("n_mismatch")
                level = 2 if magic in (b"MZ", b"\x7fELF") else 1
            break
    parts = [s.lower() for s in path.suffixes]
    if len(parts) >= 2 and parts[-1] in RISKY and parts[-2] in DECOYS:
        notes.append("n_double")
        level = 2
    elif ext in RISKY:
        notes.append("n_exec")
        level = max(level, 1)
    if entropy > 7.5 and kind in ("-", "Windows EXE"):
        notes.append("n_entropy")
        level = max(level, 1)
    return {"path": str(path), "name": path.name, "size": size, "kind": kind,
            "sha": sha.hexdigest(), "entropy": entropy, "level": level, "notes": notes}


def strength(pw):
    pool = (26 * any(c.islower() for c in pw) + 26 * any(c.isupper() for c in pw)
            + 10 * any(c.isdigit() for c in pw) + 32 * any(not c.isalnum() for c in pw))
    bits = int(len(pw) * math.log2(pool)) if pool else 0
    if any(w in pw.lower() for w in ("password", "1234", "qwerty", "admin")):
        bits = min(bits, 25)
    return bits, "weak" if bits < 45 else "medium" if bits < 70 else "strong"


def generate_password(length=18):
    groups = [string.ascii_lowercase, string.ascii_uppercase, string.digits, "!@#$%&*?-_"]
    chars = [secrets.choice(g) for g in groups]
    chars += [secrets.choice("".join(groups)) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def report_csv(results, translate):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["file", "status", "type", "size", "sha256", "notes"])
    for r in results:
        row = [r["path"], translate(f"level{r['level']}"), r["kind"], r["size"], r["sha"],
               " | ".join(translate(n) for n in r["notes"])]
        # stop spreadsheet programs from running a file name as a formula
        writer.writerow(["'" + v if str(v).startswith(("=", "+", "-", "@")) and v != "-" else v for v in row])
    return out.getvalue().encode("utf-8-sig")


# =====================================================================  TEXT
T = {
    "app_sub": ("منصة الحماية التعليمية", "Educational security suite"),
    "dash": ("لوحة التحكم", "Dashboard"), "scan": ("فحص الملفات", "File Scanner"),
    "crypto": ("التشفير", "Encryption"), "vault": ("كلمات المرور", "Password Vault"),
    "users": ("المستخدمون والصلاحيات", "Users & Access"), "activity": ("سجل النشاط", "Activity Log"),
    "settings": ("الإعدادات", "Settings"), "logout": ("تسجيل الخروج", "Sign out"),
    "username": ("اسم المستخدم", "Username"), "password": ("كلمة المرور", "Password"),
    "confirm_pw": ("تأكيد كلمة المرور", "Confirm password"), "signin": ("دخول", "Sign in"),
    "create_admin": ("إنشاء حساب المدير", "Create administrator"),
    "first_run": ("أول تشغيل: أنشئ حساب المدير. إذا نسيت كلمته لا يمكن استرجاع بياناته.",
                  "First run: create the admin account. A forgotten password cannot be recovered."),
    "bad_login": ("اسم المستخدم أو كلمة المرور خاطئة", "Wrong username or password"),
    "locked_out": ("محاولات كثيرة، انتظر 30 ثانية", "Too many attempts, wait 30 seconds"),
    "short_pw": ("كلمة المرور يجب أن تكون 8 أحرف على الأقل", "Password must be at least 8 characters"),
    "mismatch": ("كلمتا المرور غير متطابقتين", "Passwords do not match"),
    "need_name": ("اكتب اسم المستخدم", "Enter a username"), "user_exists": ("الاسم مستخدم مسبقاً", "Username already exists"),
    "role": ("الدور", "Role"), "role_admin": ("مدير", "Administrator"), "role_user": ("مستخدم", "User"),
    "welcome": ("أهلاً", "Welcome"), "st_scans": ("عمليات الفحص", "Scans"),
    "st_crypto": ("عمليات التشفير", "Encryptions"), "st_vault": ("كلمات محفوظة", "Saved passwords"),
    "st_weak": ("كلمات ضعيفة", "Weak passwords"), "recent": ("آخر النشاطات", "Recent activity"),
    "scan_file": ("فحص ملف", "Scan file"), "scan_folder": ("فحص مجلد", "Scan folder"),
    "export": ("تصدير تقرير", "Export report"), "stop": ("إيقاف", "Stop"),
    "choose": ("اختر ملفاً أو مجلداً", "Choose a file or folder"), "scanning": ("جارٍ الفحص...", "Scanning..."),
    "done": ("اكتمل: {} ملف، تعذرت قراءة {}", "Done: {} files, {} unreadable"),
    "limit": (" (توقف عند 2000)", " (stopped at 2000)"),
    "file": ("الملف", "File"), "status": ("الحالة", "Status"), "type": ("النوع", "Type"), "notes": ("الملاحظات", "Notes"),
    "level0": ("سليم ظاهرياً", "Looks OK"), "level1": ("انتبه", "Caution"), "level2": ("مشبوه", "Suspicious"),
    "n_mismatch": ("الامتداد لا يطابق المحتوى", "Extension does not match content"),
    "n_double": ("امتداد مزدوج خادع", "Deceptive double extension"),
    "n_exec": ("ملف قابل للتنفيذ", "Executable file"), "n_entropy": ("عشوائية عالية", "High entropy"),
    "disclaimer": ("مؤشرات أولية فقط، ولا يغني عن برنامج مكافحة الفيروسات.",
                   "Basic indicators only; not a replacement for antivirus software."),
    "crypt_pw": ("كلمة مرور التشفير", "Encryption password"),
    "crypt_hint": ("AES-256-GCM. إذا نسيت كلمة المرور لا يمكن استرجاع البيانات.",
                   "AES-256-GCM. Data cannot be recovered without the password."),
    "enc_text": ("تشفير النص", "Encrypt text"), "dec_text": ("فك تشفير النص", "Decrypt text"),
    "enc_file": ("تشفير ملف", "Encrypt file"), "dec_file": ("فك تشفير ملف", "Decrypt file"),
    "copy": ("نسخ", "Copy"), "clear": ("مسح", "Clear"), "saved_to": ("تم الحفظ في", "Saved to"),
    "too_big": ("الحد الأقصى 200MB", "Maximum size is 200MB"),
    "not_encrypted": ("ليست بيانات مشفرة بهذا البرنامج", "Not data encrypted by this app"),
    "bad_decrypt": ("كلمة المرور خاطئة أو البيانات تغيّرت", "Wrong password or modified data"),
    "site": ("الموقع", "Website"), "login_name": ("الحساب", "Account"), "search": ("بحث", "Search"),
    "save": ("حفظ", "Save"), "new": ("جديد", "New"), "delete": ("حذف", "Delete"),
    "generate": ("توليد", "Generate"), "show": ("إظهار / إخفاء", "Show / hide"),
    "copy_pw": ("نسخ كلمة المرور", "Copy password"), "strength": ("القوة", "Strength"),
    "weak": ("ضعيفة", "Weak"), "medium": ("متوسطة", "Medium"), "strong": ("قوية", "Strong"),
    "need_site": ("اكتب الموقع وكلمة المرور", "Enter website and password"),
    "select_row": ("اختر سطراً من القائمة أولاً", "Select a row first"),
    "confirm_delete": ("هل تريد حذف {}؟", "Delete {}?"),
    "copied": ("تم النسخ، تُمسح الحافظة بعد {} ثانية", "Copied; clipboard clears in {} seconds"),
    "saved": ("تم الحفظ", "Saved"), "perms": ("الصلاحيات", "Permissions"),
    "add_user": ("إضافة مستخدم", "Add user"), "update_perms": ("تحديث صلاحيات المحدد", "Update selected"),
    "not_self": ("لا يمكنك تعديل أو حذف حسابك من هنا", "You cannot change or delete your own account here"),
    "delete_user_q": ("حذف المستخدم {} وكل كلمات المرور المحفوظة له؟", "Delete user {} and all their saved passwords?"),
    "denied": ("ليست لديك صلاحية", "Access denied"),
    "time": ("الوقت", "Time"), "action": ("العملية", "Action"), "detail": ("التفاصيل", "Details"),
    "a_login": ("تسجيل دخول", "Signed in"), "a_logout": ("تسجيل خروج", "Signed out"),
    "a_fail": ("محاولة دخول فاشلة", "Failed sign-in"), "a_scan": ("فحص", "Scan"),
    "a_encrypt": ("تشفير", "Encrypt"), "a_decrypt": ("فك تشفير", "Decrypt"),
    "a_vault": ("تعديل الخزنة", "Vault changed"), "a_user": ("إدارة المستخدمين", "User management"),
    "a_password": ("تغيير كلمة المرور", "Password changed"),
    "language": ("اللغة", "Language"), "font_size": ("حجم الخط", "Font size"),
    "lock_min": ("القفل التلقائي (دقائق)", "Auto-lock (minutes)"),
    "clip_sec": ("مسح الحافظة (ثوانٍ)", "Clear clipboard (seconds)"),
    "apply": ("تطبيق", "Apply"), "change_pw": ("تغيير كلمة المرور", "Change password"),
    "old_pw": ("الحالية", "Current"), "new_pw": ("الجديدة", "New"),
    "import_old": ("استيراد خزنة الإصدار السابق", "Import previous version's vault"),
    "old_master": ("الكلمة الرئيسية القديمة", "Old master password"),
    "imported": ("تم استيراد {} سجل", "Imported {} entries"),
    "admin_only": ("الإعدادات العامة يغيرها المدير فقط", "Only an administrator can change general settings"),
    "error": ("خطأ", "Error"), "failed": ("تعذر إتمام العملية", "The operation failed"),
}

# =====================================================================  UI
BG, SIDE, PANEL, FIELD = "#0a0f18", "#0f1724", "#141e2e", "#1e2a3f"
TEXT, MUTED, ACCENT, WARN, DANGER = "#edf3fc", "#8fa2bf", "#3ddcab", "#ffc857", "#ff6b81"


class App(tk.Tk):
    def __init__(self, folder=DATA_DIR):
        super().__init__()
        self.store = Store(folder)
        self.lang = self.store.settings["lang"]
        self.title("SecureGuard Pro")
        w, h = min(1180, self.winfo_screenwidth() - 60), min(760, self.winfo_screenheight() - 100)
        self.geometry(f"{w}x{h}")
        self.minsize(min(980, w), min(660, h))
        self.configure(bg=BG)
        self.user = self.key = None
        self.items, self.results = [], []
        self.jobs, self.scan_id, self.scanning = queue.Queue(), 0, False
        self.scan_status = None
        self.failures, self.blocked_until = 0, 0.0
        self.session, self.current, self.secret_copy = 0, "dash", None
        self.last_activity = time.monotonic()
        self.root_frame = None
        self.apply_style()
        self.bind_all("<Any-KeyPress>", self.touch, add="+")
        self.bind_all("<Any-ButtonPress>", self.touch, add="+")
        self.bind_all("<Motion>", self.touch, add="+")
        self.bind_all("<Control-KeyPress>", self.arabic_shortcuts, add="+")
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.render()
        self.after(100, self.poll)
        self.after(2000, self.auto_lock)

    # ---------- helpers
    def t(self, key):
        return T[key][0 if self.lang == "ar" else 1] if key in T else key

    @property
    def start(self):
        return "right" if self.lang == "ar" else "left"

    @property
    def end(self):
        return "left" if self.lang == "ar" else "right"

    @property
    def side_anchor(self):
        return "e" if self.lang == "ar" else "w"

    def apply_style(self):
        size = int(self.store.settings["size"])
        self.f = ("Segoe UI", size)
        self.fb = ("Segoe UI", size, "bold")
        self.fh = ("Segoe UI", size + 9, "bold")
        self.fn = ("Segoe UI", size + 14, "bold")
        self.mono = ("Consolas", size - 1)
        s = ttk.Style(self)
        s.theme_use("clam")
        line = tkfont.Font(font=self.f).metrics("linespace")
        s.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=TEXT, font=self.f,
                    rowheight=int(line) + 12, borderwidth=0)
        s.configure("Treeview.Heading", background=FIELD, foreground=MUTED, font=self.fb, relief="flat", padding=6)
        s.map("Treeview", background=[("selected", "#27507a")])
        s.map("Treeview.Heading", background=[("active", FIELD)])
        s.configure("Vertical.TScrollbar", background=FIELD, troughcolor=PANEL, borderwidth=0, arrowcolor=TEXT)

    def arabic_shortcuts(self, event):
        """Keeps Ctrl+C/V/X working on Windows while the Arabic keyboard is active."""
        action = {67: "<<Copy>>", 86: "<<Paste>>", 88: "<<Cut>>"}.get(event.keycode)
        if sys.platform == "win32" and action and event.keysym.lower() not in ("c", "v", "x"):
            event.widget.event_generate(action)

    def button(self, parent, text, command, kind="normal"):
        bg, fg, hover = {"normal": (FIELD, TEXT, "#2c3d5c"), "primary": (ACCENT, "#06251c", "#6ee7c2"),
                         "danger": ("#3a1f2b", DANGER, "#53293a")}[kind]
        b = tk.Button(parent, text=text, command=command, font=self.fb, relief="flat", bd=0, padx=14, pady=6,
                      cursor="hand2", bg=bg, fg=fg, activebackground=hover, activeforeground=fg)
        b.bind("<Enter>", lambda e: b.configure(bg=hover))
        b.bind("<Leave>", lambda e: b.configure(bg=bg))
        return b

    def label(self, parent, text, muted=False, font=None, color=None):
        return tk.Label(parent, text=text, bg=parent["bg"], fg=color or (MUTED if muted else TEXT),
                        font=font or self.f, anchor=self.side_anchor,
                        justify=self.start)

    def entry(self, parent, secret=False, width=26):
        return tk.Entry(parent, show="●" if secret else "", width=width, font=self.f, bg=FIELD, fg=TEXT,
                        insertbackground=TEXT, relief="flat", justify=self.start, highlightthickness=1,
                        highlightbackground=FIELD, highlightcolor=ACCENT, disabledbackground=PANEL)

    def row(self, parent, pady=4):
        frame = tk.Frame(parent, bg=parent["bg"])
        frame.pack(fill="x", pady=pady)
        return frame

    def field(self, parent, title, secret=False, width=26):
        r = self.row(parent)
        lab = self.label(r, self.t(title))
        lab.configure(width=20)
        lab.pack(side=self.start)
        e = self.entry(r, secret, width)
        e.pack(side=self.start, padx=8, ipady=4)
        return e

    def card(self, parent):
        return tk.Frame(parent, bg=PANEL, padx=16, pady=12)

    def table(self, parent, columns, height=8):
        box = tk.Frame(parent, bg=PANEL)
        if self.lang == "ar":
            columns = columns[::-1]
        tree = ttk.Treeview(box, columns=[c[0] for c in columns], show="headings", selectmode="browse", height=height)
        for key, width in columns:
            tree.heading(key, text=self.t(key), anchor=self.side_anchor)
            tree.column(key, width=width, minwidth=80, anchor=self.side_anchor)
        bar = ttk.Scrollbar(box, command=tree.yview)
        tree.configure(yscrollcommand=bar.set)
        bar.pack(side=self.end, fill="y")
        tree.pack(side=self.start, fill="both", expand=True)
        return box, tree

    def insert(self, tree, values, **kw):
        """values are given in reading order; reversed for Arabic."""
        return tree.insert("", "end", values=values[::-1] if self.lang == "ar" else values, **kw)

    def info(self, message):
        messagebox.showinfo("SecureGuard", message, parent=self)

    def warn(self, message):
        messagebox.showwarning("SecureGuard", message, parent=self)

    def ask(self, message):
        return messagebox.askyesno("SecureGuard", message, parent=self)

    def report_callback_exception(self, exc, value, tb):
        message = self.t(str(value)) if isinstance(value, AppError) else f"{self.t('failed')}\n{value}"
        messagebox.showerror(self.t("error"), message, parent=self)

    def allowed(self, perm):
        if not self.user or not self.store.can(self.user, perm):
            raise AppError("denied")
        return self.session

    def log(self, action, detail=""):
        self.store.log(self.user["name"], action, detail)

    # ---------- session
    def render(self):
        if self.root_frame:
            self.root_frame.destroy()
        self.root_frame = tk.Frame(self, bg=BG)
        self.root_frame.pack(fill="both", expand=True)
        if self.user:
            self.build_main()
        else:
            self.build_login()

    def set_language(self, lang):
        self.lang = self.store.settings["lang"] = lang
        self.store.save()
        self.render()

    def build_login(self):
        first = not self.store.db["users"]
        box = tk.Frame(self.root_frame, bg=PANEL, padx=36, pady=28)
        box.place(relx=0.5, rely=0.5, anchor="center")
        for text, font, color in (("🛡", ("Segoe UI Emoji", 38), ACCENT), ("SecureGuard Pro", self.fh, TEXT),
                                  (self.t("app_sub"), self.f, MUTED)):
            tk.Label(box, text=text, font=font, fg=color, bg=PANEL).pack()
        if first:
            tk.Label(box, text=self.t("first_run"), font=self.f, fg=WARN, bg=PANEL, wraplength=420).pack(pady=8)
        entries = []
        for key in ("username", "password") + (("confirm_pw",) if first else ()):
            self.label(box, self.t(key), muted=True).pack(fill="x", pady=(8, 2))
            e = self.entry(box, secret=key != "username", width=34)
            e.pack(ipady=6)
            entries.append(e)

        def submit(_event=None):
            name, password = entries[0].get().strip(), entries[1].get()
            if first:
                if password != entries[2].get():
                    raise AppError("mismatch")
                self.store.add_user(name, password, "admin")
            self.sign_in(name, password)

        for e in entries:
            e.bind("<Return>", submit)
        self.button(box, self.t("create_admin" if first else "signin"), submit, "primary").pack(fill="x", pady=16)
        other = "en" if self.lang == "ar" else "ar"
        self.button(box, "English" if other == "en" else "العربية", lambda: self.set_language(other)).pack()
        entries[0].focus_set()

    def sign_in(self, name, password):
        if time.monotonic() < self.blocked_until:
            raise AppError("locked_out")
        try:
            record, key = self.store.login(name, password)
        except AppError:
            self.failures += 1
            self.store.log(name[:40], "a_fail")
            if self.failures >= 5:
                self.failures, self.blocked_until = 0, time.monotonic() + 30
            raise
        items = self.store.load_vault(record, key)
        self.failures = 0
        self.user, self.key, self.items = record, key, items
        self.current = "dash"
        self.touch()
        self.log("a_login")
        self.render()

    def logout(self):
        if not self.user:
            return
        self.log("a_logout")
        self.clear_clipboard()
        self.session += 1
        self.scan_id += 1
        self.scanning, self.scan_status = False, None
        self.user = self.key = None
        self.items, self.results = [], []
        self.render()

    def close(self):
        self.clear_clipboard()
        self.destroy()

    def touch(self, _event=None):
        self.last_activity = time.monotonic()

    def auto_lock(self):
        limit = int(self.store.settings["lock_min"]) * 60
        if self.user and not self.scanning and time.monotonic() - self.last_activity > limit:
            self.logout()
        self.after(2000, self.auto_lock)

    def copy(self, text, secret=False):
        self.clipboard_clear()
        self.clipboard_append(text)
        if secret:
            self.secret_copy = text
            self.after(int(self.store.settings["clip_sec"]) * 1000, self.clear_clipboard)

    def clear_clipboard(self):
        try:
            if self.secret_copy and self.clipboard_get() == self.secret_copy:
                self.clipboard_clear()
                self.clipboard_append("")
        except tk.TclError:
            pass
        self.secret_copy = None

    # ---------- main window
    def build_main(self):
        side = tk.Frame(self.root_frame, bg=SIDE, width=250)
        side.pack(side=self.start, fill="y")
        side.pack_propagate(False)
        tk.Label(side, text="🛡 SecureGuard", font=self.fh, fg=ACCENT, bg=SIDE).pack(pady=(20, 4))
        tk.Label(side, text=f"{self.user['name']}  •  {self.t('role_' + self.user['role'])}",
                 font=self.f, fg=MUTED, bg=SIDE).pack(pady=(0, 14))
        self.main = tk.Frame(self.root_frame, bg=BG, padx=20, pady=14)
        self.main.pack(side=self.start, fill="both", expand=True)

        admin = self.user["role"] == "admin"
        visible = ["dash"] + [p for p in PERMS if self.store.can(self.user, p)]
        visible += (["users"] if admin else []) + ["activity", "settings"]
        self.nav = {}
        for key in visible:
            b = tk.Button(side, text=self.t(key), font=self.fb, relief="flat", bd=0, pady=8, padx=18,
                          anchor=self.side_anchor, cursor="hand2", activebackground=FIELD,
                          activeforeground=TEXT, command=lambda k=key: self.show(k))
            b.pack(fill="x", padx=10, pady=2)
            self.nav[key] = b
        self.button(side, self.t("logout"), self.logout, "danger").pack(side="bottom", fill="x", padx=14, pady=16)
        self.pages = {}
        self.show(self.current if self.current in visible else "dash")

    def show(self, key):
        self.current = key
        for name, b in self.nav.items():
            b.configure(bg=FIELD if name == key else SIDE, fg=ACCENT if name == key else TEXT)
        for page in self.pages.values():
            page.pack_forget()
        # pages with data are rebuilt so they are always current
        if key in self.pages and key in ("dash", "users", "activity"):
            self.pages.pop(key).destroy()
        if key not in self.pages:
            page = tk.Frame(self.main, bg=BG)
            self.label(page, self.t(key), font=self.fh).pack(fill="x", pady=(0, 10))
            getattr(self, "page_" + key)(page)
            self.pages[key] = page
        self.pages[key].pack(fill="both", expand=True)

    def my_log(self):
        rows = self.store.db["log"]
        if self.user["role"] != "admin":
            rows = [r for r in rows if r[1] == self.user["name"]]
        return rows[::-1]

    def log_table(self, parent, rows, height):
        box, tree = self.table(parent, [("time", 190), ("username", 140), ("action", 180), ("detail", 260)], height)
        for when, who, action, detail in rows:
            self.insert(tree, (when, who, self.t(action), detail))
        box.pack(fill="both", expand=True, pady=6)

    # ---------- dashboard
    def page_dash(self, page):
        self.label(page, f"{self.t('welcome')}، {self.user['name']}" if self.lang == "ar"
                   else f"{self.t('welcome')}, {self.user['name']}", muted=True).pack(fill="x")
        mine = [r for r in self.store.db["log"] if r[1] == self.user["name"]]
        weak = sum(strength(i["pw"])[1] == "weak" for i in self.items)
        cards = self.row(page, 12)
        for title, value, color in (("st_scans", sum(r[2] == "a_scan" for r in mine), ACCENT),
                                    ("st_crypto", sum(r[2] == "a_encrypt" for r in mine), "#6ab7ff"),
                                    ("st_vault", len(self.items), "#c69cff"),
                                    ("st_weak", weak, DANGER if weak else ACCENT)):
            c = self.card(cards)
            c.pack(side=self.start, expand=True, fill="x", padx=5)
            tk.Label(c, text=str(value), font=self.fn, fg=color, bg=PANEL).pack()
            tk.Label(c, text=self.t(title), font=self.f, fg=MUTED, bg=PANEL).pack()
        self.label(page, self.t("recent"), font=self.fb).pack(fill="x", pady=(8, 0))
        self.log_table(page, self.my_log()[:8], 8)

    # ---------- scanner
    def page_scan(self, page):
        top = self.row(page)
        for text, cmd, kind in (("scan_file", self.pick_file, "primary"), ("scan_folder", self.pick_folder, "normal"),
                                ("stop", self.stop_scan, "normal"), ("export", self.export_report, "normal")):
            self.button(top, self.t(text), cmd, kind).pack(side=self.start, padx=4)
        self.status_label = self.label(top, "", muted=True)
        self.status_label.pack(side=self.end)
        self.update_status()
        box, self.scan_tree = self.table(page, [("file", 230), ("status", 120), ("type", 130), ("notes", 320)])
        box.pack(fill="both", expand=True, pady=8)
        for level, color in enumerate((ACCENT, WARN, DANGER)):
            self.scan_tree.tag_configure(str(level), foreground=color)
        self.scan_tree.bind("<<TreeviewSelect>>", self.show_details)
        self.details = tk.Text(page, height=4, font=self.mono, bg=PANEL, fg=TEXT, relief="flat", padx=10, pady=8)
        self.details.pack(fill="x")
        self.details.configure(state="disabled")
        self.label(page, self.t("disclaimer"), muted=True).pack(fill="x", pady=4)
        for i, result in enumerate(self.results):
            self.add_result(i, result)

    def update_status(self):
        if self.scanning:
            text = self.t("scanning")
        elif self.scan_status:
            done, failed, limited = self.scan_status
            text = self.t("done").format(done, failed) + (self.t("limit") if limited else "")
        else:
            text = self.t("choose")
        self.status_label.configure(text=text)

    def pick_file(self):
        session = self.allowed("scan")
        path = filedialog.askopenfilename(parent=self)
        if path and session == self.session:
            self.start_scan(Path(path))

    def pick_folder(self):
        session = self.allowed("scan")
        path = filedialog.askdirectory(parent=self)
        if path and session == self.session:
            self.start_scan(Path(path))

    def start_scan(self, target):
        self.allowed("scan")
        if self.scanning:
            return
        self.scanning, self.scan_status = True, None
        self.scan_id += 1
        self.results = []
        self.scan_tree.delete(*self.scan_tree.get_children())
        self.set_details("")
        self.update_status()
        self.log("a_scan", target.name or str(target))
        threading.Thread(target=self.scan_worker, args=(target, self.scan_id), daemon=True).start()

    def stop_scan(self):
        if self.scanning:
            self.scan_id += 1
            self.scanning = False
            self.scan_status = (len(self.results), 0, False)
            self.update_status()

    def scan_worker(self, target, scan_id):
        """Background thread: never touches widgets."""
        files = [target] if target.is_file() else (Path(d) / n for d, _, names in os.walk(target) for n in names)
        done = failed = 0
        limited = False
        for path in files:
            if scan_id != self.scan_id:
                return
            if done + failed >= 2000:
                limited = True
                break
            try:
                if not path.is_file():
                    continue
                self.jobs.put((scan_id, "item", scan_file(path)))
                done += 1
            except OSError:
                failed += 1
        self.jobs.put((scan_id, "done", (done, failed, limited)))

    def poll(self):
        for _ in range(100):
            try:
                scan_id, kind, data = self.jobs.get_nowait()
            except queue.Empty:
                break
            if scan_id != self.scan_id or not self.user:
                continue
            if kind == "item":
                self.results.append(data)
                if "scan" in self.pages:
                    self.add_result(len(self.results) - 1, data)
            else:
                self.scanning, self.scan_status = False, data
                self.touch()
                if "scan" in self.pages:
                    self.update_status()
        self.after(100, self.poll)

    def add_result(self, index, r):
        notes = " • ".join(self.t(n) for n in r["notes"]) or "-"
        self.insert(self.scan_tree, (r["name"], self.t(f"level{r['level']}"), r["kind"], notes),
                    iid=str(index), tags=(str(r["level"]),))

    def set_details(self, text):
        self.details.configure(state="normal")
        self.details.delete("1.0", "end")
        self.details.insert("1.0", text)
        self.details.configure(state="disabled")

    def show_details(self, _event=None):
        selected = self.scan_tree.selection()
        if selected:
            r = self.results[int(selected[0])]
            self.set_details(f"Path:    {r['path']}\nSize:    {r['size']:,} bytes\n"
                             f"SHA-256: {r['sha']}\nEntropy: {r['entropy']:.2f} / 8")

    def export_report(self):
        session = self.allowed("scan")
        if not self.results:
            return
        path = filedialog.asksaveasfilename(parent=self, defaultextension=".csv", filetypes=[("CSV", "*.csv")],
                                            initialfile="scan_report.csv")
        if path and session == self.session:
            write_safely(path, report_csv(self.results, self.t))
            self.info(f"{self.t('saved_to')}:\n{path}")

    # ---------- encryption
    def page_crypto(self, page):
        self.enc_pw = self.field(page, "crypt_pw", secret=True, width=34)
        self.label(page, self.t("crypt_hint"), muted=True).pack(fill="x")
        self.text_box = tk.Text(page, height=10, font=self.f, bg=PANEL, fg=TEXT, insertbackground=TEXT,
                                relief="flat", padx=10, pady=8, wrap="char", undo=True)
        self.text_box.pack(fill="both", expand=True, pady=8)
        r = self.row(page)
        for text, cmd, kind in (("enc_text", self.encrypt_text, "primary"), ("dec_text", self.decrypt_text, "normal"),
                                ("copy", lambda: self.copy(self.text_box.get("1.0", "end-1c")), "normal"),
                                ("clear", lambda: self.replace_text(""), "normal")):
            self.button(r, self.t(text), cmd, kind).pack(side=self.start, padx=4)
        r = self.row(page, 10)
        self.button(r, self.t("enc_file"), self.encrypt_file, "primary").pack(side=self.start, padx=4)
        self.button(r, self.t("dec_file"), self.decrypt_file).pack(side=self.start, padx=4)

    def crypt_password(self, new):
        password = self.enc_pw.get()
        if new or not password:
            Store.check_password(password)
        return password

    def replace_text(self, value):
        self.text_box.delete("1.0", "end")
        self.text_box.insert("1.0", value)

    def encrypt_text(self):
        self.allowed("crypto")
        data = self.text_box.get("1.0", "end-1c")
        if data:
            self.replace_text(encrypt_bytes(data.encode("utf-8"), self.crypt_password(True)).hex())
            self.log("a_encrypt", "text")

    def decrypt_text(self):
        self.allowed("crypto")
        data = "".join(self.text_box.get("1.0", "end").split())
        if not data:
            return
        try:
            blob = bytes.fromhex(data)
        except ValueError:
            raise AppError("not_encrypted") from None
        self.replace_text(decrypt_bytes(blob, self.crypt_password(False)).decode("utf-8"))
        self.log("a_decrypt", "text")

    def pick_for_crypto(self):
        session = self.allowed("crypto")
        path = filedialog.askopenfilename(parent=self)
        if not path or session != self.session:
            return None
        if os.path.getsize(path) > MAX_ENCRYPT:
            raise AppError("too_big")
        return Path(path)

    def encrypt_file(self):
        password = self.crypt_password(True)
        path = self.pick_for_crypto()
        if path:
            out = free_name(path.with_name(path.name + ".sg"))
            write_safely(out, encrypt_bytes(path.read_bytes(), password))
            self.log("a_encrypt", path.name)
            self.info(f"{self.t('saved_to')}:\n{out}")

    def decrypt_file(self):
        password = self.crypt_password(False)
        path = self.pick_for_crypto()
        if path:
            data = decrypt_bytes(path.read_bytes(), password)
            name = path.stem if path.suffix == ".sg" else path.name + ".decrypted"
            out = free_name(path.with_name(name))
            write_safely(out, data)
            self.log("a_decrypt", path.name)
            self.info(f"{self.t('saved_to')}:\n{out}")

    # ---------- vault
    def page_vault(self, page):
        form = self.card(page)
        form.pack(fill="x")
        self.v_site = self.field(form, "site", width=36)
        self.v_user = self.field(form, "login_name", width=36)
        self.v_pw = self.field(form, "password", secret=True, width=36)
        self.v_pw.bind("<KeyRelease>", lambda e: self.update_meter())
        self.meter = tk.Label(form, text="", font=self.fb, bg=PANEL, fg=MUTED)
        self.meter.pack(fill="x")
        r = self.row(form)
        for text, cmd, kind in (("save", self.save_item, "primary"), ("new", self.clear_form, "normal"),
                                ("generate", self.fill_generated, "normal"), ("show", self.toggle_pw, "normal")):
            self.button(r, self.t(text), cmd, kind).pack(side=self.start, padx=4)
        r = self.row(page, 8)
        self.label(r, self.t("search")).pack(side=self.start)
        self.v_search = self.entry(r, width=30)
        self.v_search.pack(side=self.start, padx=8, ipady=3)
        self.v_search.bind("<KeyRelease>", lambda e: self.refresh_vault())
        self.vault_msg = self.label(r, "", muted=True)
        self.vault_msg.pack(side=self.end)
        r = tk.Frame(page, bg=BG)
        r.pack(side="bottom", fill="x", pady=4)
        self.button(r, self.t("copy_pw"), self.copy_item, "primary").pack(side=self.start, padx=4)
        self.button(r, self.t("delete"), self.delete_item, "danger").pack(side=self.start, padx=4)
        box, self.vault_tree = self.table(page, [("site", 300), ("login_name", 260), ("strength", 120)], 4)
        box.pack(fill="both", expand=True)
        self.vault_tree.bind("<<TreeviewSelect>>", lambda e: self.load_item())
        self.editing = None
        self.refresh_vault()

    def refresh_vault(self):
        query = self.v_search.get().strip().casefold()
        self.vault_tree.delete(*self.vault_tree.get_children())
        for i, item in enumerate(self.items):
            if query in (item["site"] + " " + item["user"]).casefold():
                self.insert(self.vault_tree, (item["site"], item["user"], self.t(strength(item["pw"])[1])), iid=str(i))

    def selected_item(self):
        selected = self.vault_tree.selection()
        if not selected:
            raise AppError("select_row")
        return int(selected[0])

    def set_entry(self, entry, value):
        entry.delete(0, "end")
        entry.insert(0, value)

    def load_item(self):
        if self.vault_tree.selection():
            self.editing = self.selected_item()
            item = self.items[self.editing]
            for e, k in ((self.v_site, "site"), (self.v_user, "user"), (self.v_pw, "pw")):
                self.set_entry(e, item[k])
            self.v_pw.configure(show="●")
            self.update_meter()

    def clear_form(self):
        self.editing = None
        self.vault_tree.selection_set(())
        for e in (self.v_site, self.v_user, self.v_pw):
            e.delete(0, "end")
        self.v_pw.configure(show="●")
        self.update_meter()

    def commit_vault(self, items, detail):
        self.store.save_vault(self.user, self.key, items)  # save first, then update memory
        self.items = items
        self.log("a_vault", detail)
        self.clear_form()
        self.refresh_vault()
        self.vault_msg.configure(text=self.t("saved"))

    def save_item(self):
        self.allowed("vault")
        item = {"site": self.v_site.get().strip(), "user": self.v_user.get().strip(), "pw": self.v_pw.get()}
        if not item["site"] or not item["pw"]:
            raise AppError("need_site")
        items = list(self.items)
        if self.editing is None:
            items.append(item)
        else:
            items[self.editing] = item
        self.commit_vault(items, item["site"])

    def delete_item(self):
        session = self.allowed("vault")
        i = self.selected_item()
        site = self.items[i]["site"]
        if self.ask(self.t("confirm_delete").format(site)) and session == self.session:
            self.commit_vault(self.items[:i] + self.items[i + 1:], site)

    def copy_item(self):
        self.allowed("vault")
        self.copy(self.items[self.selected_item()]["pw"], secret=True)
        self.vault_msg.configure(text=self.t("copied").format(self.store.settings["clip_sec"]))

    def update_meter(self):
        pw = self.v_pw.get()
        bits, name = strength(pw)
        color = {"weak": DANGER, "medium": WARN, "strong": ACCENT}[name]
        self.meter.configure(text=f"{self.t('strength')}: {self.t(name)} ({bits} bit)" if pw else "", fg=color)

    def fill_generated(self):
        self.set_entry(self.v_pw, generate_password())
        self.update_meter()

    def toggle_pw(self):
        self.v_pw.configure(show="" if self.v_pw.cget("show") else "●")

    # ---------- users and permissions
    def require_admin(self):
        if not self.user or self.user["role"] != "admin":
            raise AppError("denied")

    def page_users(self, page):
        self.require_admin()
        form = self.card(page)
        form.pack(fill="x")
        self.u_name = self.field(form, "username")
        self.u_pw = self.field(form, "password", secret=True)
        r = self.row(form)
        self.label(r, self.t("perms"), muted=True).pack(side=self.start, padx=6)
        self.u_perms = {}
        for perm in PERMS:
            var = tk.BooleanVar(self, True)
            self.u_perms[perm] = var
            tk.Checkbutton(r, text=self.t(perm), variable=var, font=self.f, bg=PANEL, fg=TEXT, selectcolor=FIELD,
                           activebackground=PANEL, activeforeground=TEXT).pack(side=self.start, padx=8)
        r = self.row(form)
        self.button(r, self.t("add_user"), self.add_user, "primary").pack(side=self.start, padx=4)
        self.button(r, self.t("update_perms"), self.update_perms).pack(side=self.start, padx=4)
        self.button(r, self.t("delete"), self.delete_user, "danger").pack(side=self.start, padx=4)
        box, self.users_tree = self.table(page, [("username", 200), ("role", 150), ("perms", 420)], 6)
        box.pack(fill="both", expand=True, pady=8)
        self.users_tree.bind("<<TreeviewSelect>>", lambda e: self.load_user())
        for key, u in self.store.db["users"].items():
            perms = [self.t(p) for p in PERMS if self.store.can(u, p)]
            self.insert(self.users_tree, (u["name"], self.t("role_" + u["role"]), " • ".join(perms) or "-"), iid=key)

    def checked_perms(self):
        return [p for p, var in self.u_perms.items() if var.get()]

    def selected_user(self):
        selected = self.users_tree.selection()
        if not selected:
            raise AppError("select_row")
        if selected[0] == self.user["name"].casefold():
            raise AppError("not_self")
        return selected[0]

    def load_user(self):
        selected = self.users_tree.selection()
        if selected:
            record = self.store.db["users"][selected[0]]
            for perm, var in self.u_perms.items():
                var.set(self.store.can(record, perm))

    def add_user(self):
        self.require_admin()
        name = self.u_name.get().strip()
        self.store.add_user(name, self.u_pw.get(), "user", self.checked_perms())
        self.log("a_user", "+ " + name)
        self.show("users")

    def update_perms(self):
        self.require_admin()
        key = self.selected_user()
        self.store.db["users"][key]["perms"] = self.checked_perms()
        self.log("a_user", "~ " + key)
        self.show("users")

    def delete_user(self):
        self.require_admin()
        session, key = self.session, self.selected_user()
        if self.ask(self.t("delete_user_q").format(key)) and session == self.session:
            self.store.delete_user(key)
            self.log("a_user", "- " + key)
            self.show("users")

    # ---------- activity and settings
    def page_activity(self, page):
        self.log_table(page, self.my_log(), 16)

    def page_settings(self, page):
        admin = self.user["role"] == "admin"
        general = self.card(page)
        general.pack(fill="x")
        choices = {"lang": ("language", ("ar", "en")), "size": ("font_size", (10, 11, 12, 13, 14)),
                   "lock_min": ("lock_min", (1, 3, 5, 10, 30)), "clip_sec": ("clip_sec", (10, 20, 30, 60))}
        self.s_vars = {}
        for key, (title, values) in choices.items():
            r = self.row(general, 2)
            lab = self.label(r, self.t(title))
            lab.configure(width=24)
            lab.pack(side=self.start)
            var = tk.StringVar(self, str(self.store.settings[key]))
            self.s_vars[key] = var
            for value in values:
                text = {"ar": "العربية", "en": "English"}.get(value, str(value))
                tk.Radiobutton(r, text=text, value=str(value), variable=var, font=self.f, bg=PANEL, fg=TEXT,
                               selectcolor=FIELD, activebackground=PANEL, activeforeground=TEXT,
                               state="normal" if admin else "disabled").pack(side=self.start, padx=5)
        r = self.row(general)
        if admin:
            self.button(r, self.t("apply"), self.apply_settings, "primary").pack(side=self.start)
        else:
            self.label(r, self.t("admin_only"), muted=True).pack(side=self.start)

        security = self.card(page)
        security.pack(fill="x", pady=10)
        self.label(security, self.t("change_pw"), font=self.fb).pack(fill="x")
        self.p_old = self.field(security, "old_pw", secret=True)
        self.p_new = self.field(security, "new_pw", secret=True)
        self.p_again = self.field(security, "confirm_pw", secret=True)
        r = self.row(security)
        self.button(r, self.t("change_pw"), self.change_password, "primary").pack(side=self.start)

        if OLD_VAULT.exists() and self.store.can(self.user, "vault"):
            old = self.card(page)
            old.pack(fill="x")
            self.p_import = self.field(old, "old_master", secret=True)
            r = self.row(old)
            self.button(r, self.t("import_old"), self.import_old).pack(side=self.start)

    def apply_settings(self):
        self.require_admin()
        for key, var in self.s_vars.items():
            self.store.settings[key] = var.get() if key == "lang" else int(var.get())
        self.store.save()
        self.lang = self.store.settings["lang"]
        self.apply_style()
        # defer: the button that was clicked is destroyed by the redraw
        self.after(1, self.render)

    def change_password(self):
        if self.p_new.get() != self.p_again.get():
            raise AppError("mismatch")
        self.store.change_password(self.user["name"], self.p_old.get(), self.p_new.get())
        self.log("a_password")
        for e in (self.p_old, self.p_new, self.p_again):
            e.delete(0, "end")
        self.info(self.t("saved"))

    def import_old(self):
        self.allowed("vault")
        old = json.loads(decrypt_bytes(OLD_VAULT.read_bytes(), self.p_import.get()))
        new = [i for i in old if i not in self.items]
        items = self.items + new
        self.store.save_vault(self.user, self.key, items)
        self.items = items
        self.p_import.delete(0, "end")
        self.log("a_vault", f"import {len(new)}")
        if "vault" in self.pages:
            self.refresh_vault()
        self.info(self.t("imported").format(len(new)))


if __name__ == "__main__":
    if sys.platform == "win32":
        try:  # sharp text on high-DPI screens
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except (AttributeError, OSError):
            pass
    app = App()
    if sys.platform == "win32":
        app.state("zoomed")  # start maximized
    app.mainloop()
