"""
HASEC Client — Tkinter desktop application.

Users log in with username/password. The client automatically reads this
machine's hardware identifiers (hostname, MAC address, BIOS serial) and
sends them to the HASEC server alongside the login request. The server
decides whether this device is approved, pending, or denied.

UI notes:
  - Two modes: "Sign in" and "Create account" (create account asks you to
    re-enter the password and checks that both match).
  - Network calls run in a background thread so the window never freezes.
"""
import queue
import threading
import tkinter as tk
import webbrowser

import requests

import hardware_id

DEFAULT_SERVER = "http://127.0.0.1:5000"
MIN_PASSWORD_LEN = 6      # only enforced when creating an account
WIN_W = 460


def normalize_url(url):
    """Make sure the server URL has a scheme (default https) and no trailing slash."""
    url = (url or "").strip().rstrip("/")
    if url and not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url

# ── Palette ─────────────────────────────────────────────────────────────
BG        = "#0d1020"   # window background (ink)
CARD      = "#161a30"   # panels
INPUT     = "#0f1226"   # text fields
BORDER    = "#2a3050"
BORDER_HI = "#8b5cf6"   # focused field
TEXT      = "#eef0ff"
MUTED     = "#8b91b8"
ACCENT    = "#8b5cf6"   # violet
ACCENT_HI = "#a07cff"
ACCENT_DK = "#6d3fe0"
TEAL      = "#22d3ee"
OK        = "#34d399"
WARN      = "#fbbf24"
ERR       = "#fb7185"

FONT      = "Segoe UI"
MONO      = "Consolas"


def _hex_to_rgb(h):
    h = h.lstrip("#")
    return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))


def _lerp_color(c1, c2, t):
    a, b = _hex_to_rgb(c1), _hex_to_rgb(c2)
    return "#%02x%02x%02x" % tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))


# ── Small custom widgets (plain tk widgets look the same on every OS) ───
class FlatButton(tk.Label):
    def __init__(self, master, text, command, bg=ACCENT, hover=ACCENT_HI,
                 fg="white", font=(FONT, 11, "bold"), **kw):
        super().__init__(master, text=text, bg=bg, fg=fg, font=font,
                         cursor="hand2", pady=10, **kw)
        self._bg, self._hover, self._cmd = bg, hover, command
        self._disabled = False
        self.bind("<Enter>", lambda e: self._paint(self._hover))
        self.bind("<Leave>", lambda e: self._paint(self._bg))
        self.bind("<Button-1>", lambda e: self._click())

    def _paint(self, color):
        if not self._disabled:
            self.config(bg=color)

    def _click(self):
        if not self._disabled and self._cmd:
            self._cmd()

    def set_text(self, text):
        self.config(text=text)

    def set_disabled(self, disabled):
        self._disabled = disabled
        self.config(bg="#3a3f63" if disabled else self._bg,
                    cursor="arrow" if disabled else "hand2")


class Field(tk.Frame):
    """Label + bordered entry that lights up when focused."""

    def __init__(self, master, label, variable, secret=False):
        super().__init__(master, bg=CARD)
        tk.Label(self, text=label, bg=CARD, fg=MUTED,
                 font=(FONT, 9), anchor="w").pack(fill="x", pady=(0, 4))
        self.border = tk.Frame(self, bg=BORDER, padx=1, pady=1)
        self.border.pack(fill="x")
        inner = tk.Frame(self.border, bg=INPUT)
        inner.pack(fill="x")
        self.secret = secret
        self.entry = tk.Entry(inner, textvariable=variable, bg=INPUT, fg=TEXT,
                              insertbackground=TEXT, relief="flat", bd=0,
                              highlightthickness=0, font=(FONT, 11),
                              show="•" if secret else "")
        self.entry.pack(fill="x", padx=12, pady=9)
        self.entry.bind("<FocusIn>", lambda e: self.border.config(bg=BORDER_HI))
        self.entry.bind("<FocusOut>", lambda e: self.border.config(bg=BORDER))

    def reveal(self, show):
        if self.secret:
            self.entry.config(show="" if show else "•")

    def set_border(self, color):
        self.border.config(bg=color)


# ── Main window ─────────────────────────────────────────────────────────
class HasecClient(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("HASEC Client")
        self.resizable(False, False)
        self.configure(bg=BG)

        self.hw = hardware_id.get_fingerprint()

        self.mode = "login"        # "login" or "register"
        self.show_pw = False
        self.show_server = False
        self.busy = False
        self._results = queue.Queue()

        self.server_var = tk.StringVar(value=DEFAULT_SERVER)
        self.user_var = tk.StringVar()
        self.pass_var = tk.StringVar()
        self.confirm_var = tk.StringVar()
        self.pass_var.trace_add("write", lambda *_: self._check_match())
        self.confirm_var.trace_add("write", lambda *_: self._check_match())

        self._build_ui()
        self._apply_mode()
        self.bind("<Return>", lambda e: self._primary_action())
        self.after(80, self._poll_results)

    # ── UI construction ────────────────────────────────────────────────
    def _build_ui(self):
        # Gradient header
        header = tk.Canvas(self, width=WIN_W, height=104, bd=0,
                           highlightthickness=0, bg=BG)
        header.pack(fill="x")
        for x in range(WIN_W):
            header.create_line(x, 0, x, 104,
                               fill=_lerp_color("#5b21b6", "#0891b2", x / WIN_W))
        header.create_text(WIN_W // 2, 40, text="🔐  HASEC", fill="white",
                           font=(FONT, 22, "bold"))
        header.create_text(WIN_W // 2, 74,
                           text="Hardware-Assisted Security Enforcement Controller",
                           fill="#e0e7ff", font=(FONT, 9))

        outer = tk.Frame(self, bg=BG, padx=22, pady=18)
        outer.pack(fill="both", expand=True)

        # Card
        card = tk.Frame(outer, bg=CARD, padx=22, pady=20,
                        highlightthickness=1, highlightbackground=BORDER)
        card.pack(fill="x")

        # Mode tabs
        tabs = tk.Frame(card, bg=INPUT, padx=3, pady=3)
        tabs.pack(fill="x", pady=(0, 18))
        self.tab_login = tk.Label(tabs, text="Sign in", font=(FONT, 10, "bold"),
                                  cursor="hand2", pady=7)
        self.tab_reg = tk.Label(tabs, text="Create account", font=(FONT, 10, "bold"),
                                cursor="hand2", pady=7)
        self.tab_login.pack(side="left", expand=True, fill="x")
        self.tab_reg.pack(side="left", expand=True, fill="x")
        self.tab_login.bind("<Button-1>", lambda e: self._set_mode("login"))
        self.tab_reg.bind("<Button-1>", lambda e: self._set_mode("register"))

        # Fields
        self.user_field = Field(card, "Username", self.user_var)
        self.user_field.pack(fill="x", pady=(0, 12))

        self.pass_field = Field(card, "Password", self.pass_var, secret=True)
        self.pass_field.pack(fill="x", pady=(0, 12))

        # Confirm password (only shown in "Create account" mode)
        self.confirm_wrap = tk.Frame(card, bg=CARD)
        self.confirm_field = Field(self.confirm_wrap, "Re-enter password",
                                   self.confirm_var, secret=True)
        self.confirm_field.pack(fill="x")
        self.match_label = tk.Label(self.confirm_wrap, text="", bg=CARD,
                                    font=(FONT, 9), anchor="w")
        self.match_label.pack(fill="x", pady=(4, 0))

        # Options row
        opts = tk.Frame(card, bg=CARD)
        opts.pack(fill="x", pady=(0, 14))
        self.show_btn = tk.Label(opts, text="👁  Show password", bg=CARD, fg=MUTED,
                                 font=(FONT, 9), cursor="hand2")
        self.show_btn.pack(side="left")
        self.show_btn.bind("<Button-1>", lambda e: self._toggle_show())
        self.server_btn = tk.Label(opts, text="⚙  Server", bg=CARD, fg=MUTED,
                                   font=(FONT, 9), cursor="hand2")
        self.server_btn.pack(side="right")
        self.server_btn.bind("<Button-1>", lambda e: self._toggle_server())

        # Server URL (hidden until toggled)
        self.server_wrap = tk.Frame(card, bg=CARD)
        self.server_field = Field(self.server_wrap, "Server URL", self.server_var)
        self.server_field.pack(fill="x", pady=(0, 14))

        # Primary button
        self.primary_btn = FlatButton(card, "Request access", self._primary_action)
        self.primary_btn.pack(fill="x")
        self.primary_anchor = self.primary_btn

        # Status banner
        self.status_wrap = tk.Frame(outer, bg=CARD, highlightthickness=1,
                                    highlightbackground=BORDER)
        self.status_wrap.pack(fill="x", pady=(14, 0))
        self.status_bar = tk.Frame(self.status_wrap, bg=MUTED, width=4)
        self.status_bar.pack(side="left", fill="y")
        self.status_label = tk.Label(self.status_wrap, text="", bg=CARD, fg=MUTED,
                                     font=(FONT, 10), wraplength=WIN_W - 100,
                                     justify="left", anchor="w", padx=12, pady=10)
        self.status_label.pack(side="left", fill="x", expand=True)
        self._set_status("info", "Enter your credentials to request access.")

        # Device info
        dev = tk.Frame(outer, bg=CARD, padx=16, pady=12,
                       highlightthickness=1, highlightbackground=BORDER)
        dev.pack(fill="x", pady=(14, 0))
        tk.Label(dev, text="This device", bg=CARD, fg=TEXT,
                 font=(FONT, 10, "bold"), anchor="w").pack(fill="x", pady=(0, 6))
        fp = self.hw["fingerprint"]
        rows = [
            ("Hostname", self.hw["hostname"]),
            ("MAC", self.hw["mac_address"]),
            ("BIOS serial", self.hw["bios_serial"]),
            ("Fingerprint", f"{fp[:8]}…{fp[-8:]}"),
        ]
        for name, value in rows:
            r = tk.Frame(dev, bg=CARD)
            r.pack(fill="x", pady=1)
            tk.Label(r, text=name, bg=CARD, fg=MUTED, font=(FONT, 9),
                     width=11, anchor="w").pack(side="left")
            tk.Label(r, text=value, bg=CARD, fg=TEAL, font=(MONO, 9),
                     anchor="w").pack(side="left")

    # ── Mode / toggles ─────────────────────────────────────────────────
    def _set_mode(self, mode):
        if self.busy or mode == self.mode:
            return
        self.mode = mode
        self.confirm_var.set("")
        self._apply_mode()

    def _apply_mode(self):
        if self.mode == "login":
            self.tab_login.config(bg=ACCENT, fg="white")
            self.tab_reg.config(bg=INPUT, fg=MUTED)
            self.confirm_wrap.pack_forget()
            self.primary_btn.set_text("Request access")
            self._set_status("info", "Enter your credentials to request access.")
        else:
            self.tab_reg.config(bg=ACCENT, fg="white")
            self.tab_login.config(bg=INPUT, fg=MUTED)
            self.confirm_wrap.pack(fill="x", pady=(0, 12), after=self.pass_field)
            self.primary_btn.set_text("Create account")
            self._set_status(
                "info",
                f"Choose a password ({MIN_PASSWORD_LEN}+ characters) and re-enter it to confirm.")
        self._check_match()
        self._fit_window()

    def _fit_window(self):
        self.update_idletasks()
        self.geometry(f"{WIN_W}x{self.winfo_reqheight()}")

    def _toggle_show(self):
        self.show_pw = not self.show_pw
        self.pass_field.reveal(self.show_pw)
        self.confirm_field.reveal(self.show_pw)
        self.show_btn.config(text="🙈  Hide password" if self.show_pw else "👁  Show password")

    def _toggle_server(self):
        self.show_server = not self.show_server
        if self.show_server:
            self.server_wrap.pack(fill="x", before=self.primary_anchor)
        else:
            self.server_wrap.pack_forget()
        self._fit_window()

    def _check_match(self):
        """Live feedback under the re-enter field."""
        if self.mode != "register":
            return
        pw, cf = self.pass_var.get(), self.confirm_var.get()
        if not cf:
            self.match_label.config(text="")
            self.confirm_field.set_border(BORDER)
        elif pw == cf:
            self.match_label.config(text="✓ Passwords match", fg=OK)
            self.confirm_field.set_border(OK)
        else:
            self.match_label.config(text="✗ Passwords don't match yet", fg=ERR)
            self.confirm_field.set_border(ERR)

    # ── Status banner ──────────────────────────────────────────────────
    def _set_status(self, kind, text):
        color = {"info": MUTED, "success": OK, "warn": WARN, "error": ERR}[kind]
        icon = {"info": "ℹ", "success": "✅", "warn": "⏳", "error": "⛔"}[kind]
        self.status_bar.config(bg=color)
        self.status_label.config(text=f"{icon}  {text}", fg=TEXT if kind == "info" else color)
        self._fit_window()

    # ── Actions ────────────────────────────────────────────────────────
    def _primary_action(self):
        if self.busy:
            return
        if self.mode == "login":
            self.request_access()
        else:
            self.register()

    def request_access(self):
        username = self.user_var.get().strip()
        password = self.pass_var.get()
        if not username or not password:
            self._set_status("error", "Enter your username and password first.")
            return

        server = normalize_url(self.server_var.get())
        payload = {"username": username, "password": password, **self.hw}

        def call():
            return requests.post(f"{server}/api/access-request", json=payload, timeout=8)

        def done(data):
            status = data.get("status")
            message = data.get("message", "")
            if status == "granted":
                token = data.get("token")
                if token:
                    webbrowser.open(f"{server}/portal/sso?token={token}")
                    message += " Opening your file portal in the browser..."
                self._set_status("success", message)
            elif status == "pending_device":
                self._set_status("warn", message)
            else:  # denied_device, bad credentials, etc.
                self._set_status("error", message)

        self._run(call, done)

    def register(self):
        username = self.user_var.get().strip()
        password = self.pass_var.get()
        confirm = self.confirm_var.get()

        if not username or not password:
            self._set_status("error", "Enter a username and password first.")
            return
        if len(password) < MIN_PASSWORD_LEN:
            self._set_status("error", f"Password must be at least {MIN_PASSWORD_LEN} characters.")
            return
        if password != confirm:
            self._set_status("error", "Passwords don't match. Re-enter the same password.")
            self.confirm_field.entry.focus_set()
            return

        server = normalize_url(self.server_var.get())

        def call():
            return requests.post(f"{server}/api/register",
                                 json={"username": username, "password": password},
                                 timeout=8)

        def done(data):
            if data.get("ok"):
                # Account created — go back to sign in with the username filled in
                self.pass_var.set("")
                self.confirm_var.set("")
                self.mode = "login"
                self._apply_mode()
                self._set_status("success",
                                 data.get("message", "Account created.") +
                                 " Sign in to request access for this device.")
            else:
                self._set_status("error", data.get("message", "Could not create account."))

        self._run(call, done)

    # ── Background request plumbing ────────────────────────────────────
    def _run(self, call, on_done):
        self._set_busy(True)

        def worker():
            try:
                resp = call()
                try:
                    data = resp.json()
                except ValueError:
                    data = {"message": f"Unexpected server response (HTTP {resp.status_code})."}
                self._results.put((on_done, data, None))
            except requests.RequestException as e:
                self._results.put((on_done, None, e))

        threading.Thread(target=worker, daemon=True).start()

    def _poll_results(self):
        try:
            while True:
                on_done, data, err = self._results.get_nowait()
                self._set_busy(False)
                if err is not None:
                    self._set_status("error", f"Could not reach server: {err}")
                else:
                    on_done(data)
        except queue.Empty:
            pass
        self.after(80, self._poll_results)

    def _set_busy(self, busy):
        self.busy = busy
        self.primary_btn.set_disabled(busy)
        if busy:
            self.primary_btn.set_text("Please wait…")
        else:
            self.primary_btn.set_text("Request access" if self.mode == "login" else "Create account")


if __name__ == "__main__":
    app = HasecClient()
    app.mainloop()
