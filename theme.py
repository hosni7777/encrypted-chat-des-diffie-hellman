import tkinter as tk

BACKGROUND = "#0f172a"
PANEL = "#1e293b"
CARD = "#162033"
INPUT = "#334155"
TEXT = "#e2e8f0"
MUTED = "#94a3b8"
ACCENT = "#14b8a6"
ACCENT_HOVER = "#0d9488"
GREEN = "#22c55e"
RED = "#ef4444"
PURPLE = "#c084fc"
YELLOW = "#fbbf24"
BLUE = "#38bdf8"

FONT = "Segoe UI"
MONO = "Consolas"

AVATAR_COLORS = ["#f97316", "#8b5cf6", "#ec4899", "#0ea5e9", "#22c55e", "#eab308", "#ef4444"]


def make_button(parent, text, command, color=ACCENT, hover=ACCENT_HOVER):
    button = tk.Button(parent, text=text, command=command, bg=color, fg="white",
                       activebackground=hover, activeforeground="white",
                       disabledforeground=MUTED, relief="flat", bd=0, cursor="hand2",
                       font=(FONT, 10, "bold"), padx=16, pady=6)

    def mouse_in(event):
        if button["state"] != "disabled":
            button.config(bg=hover)

    def mouse_out(event):
        if button["state"] != "disabled":
            button.config(bg=color)

    button.bind("<Enter>", mouse_in)
    button.bind("<Leave>", mouse_out)
    return button


def make_entry(parent, width=None):
    entry = tk.Entry(parent, bg=INPUT, fg=TEXT, insertbackground=TEXT, relief="flat",
                     font=(FONT, 11), highlightthickness=2, highlightbackground=INPUT,
                     highlightcolor=ACCENT, disabledbackground=PANEL, disabledforeground=MUTED)
    if width:
        entry.config(width=width)
    return entry


def make_label(parent, text, size=10, color=TEXT, bold=False, background=BACKGROUND):
    weight = "bold" if bold else "normal"
    return tk.Label(parent, text=text, bg=background, fg=color, font=(FONT, size, weight))


def avatar_color(name):
    return AVATAR_COLORS[sum(ord(letter) for letter in name) % len(AVATAR_COLORS)]


def make_avatar(parent, name, size=38, background=PANEL):
    canvas = tk.Canvas(parent, width=size, height=size, bg=background, highlightthickness=0)
    canvas.create_oval(2, 2, size - 2, size - 2, fill=avatar_color(name), outline="")
    canvas.create_text(size / 2, size / 2, text=name[:1].upper(), fill="white",
                       font=(FONT, size // 3, "bold"))
    return canvas
