# colors and fonts used by the server and client windows, so they look the same

import tkinter as tk  # ui

BACKGROUND = "#0f172a"  # ui - dark blue, main background
PANEL = "#1e293b"  # ui - sidebars and top bar
CARD = "#162033"  # ui - chat area
INPUT = "#334155"  # ui - text boxes
TEXT = "#e2e8f0"  # ui
MUTED = "#94a3b8"  # ui
ACCENT = "#14b8a6"  # ui - teal, buttons and my messages
ACCENT_HOVER = "#0d9488"  # ui
GREEN = "#22c55e"  # ui
RED = "#ef4444"  # ui
PURPLE = "#c084fc"  # ui - private messages
YELLOW = "#fbbf24"  # ui - encrypted data
BLUE = "#38bdf8"  # ui

FONT = "Segoe UI"  # ui
MONO = "Consolas"  # ui

AVATAR_COLORS = ["#f97316", "#8b5cf6", "#ec4899", "#0ea5e9", "#22c55e", "#eab308", "#ef4444"]  # ui


def make_button(parent, text, command, color=ACCENT, hover=ACCENT_HOVER):  # ui
    button = tk.Button(parent, text=text, command=command, bg=color, fg="white",  # ui
                       activebackground=hover, activeforeground="white",  # ui
                       disabledforeground=MUTED, relief="flat", bd=0, cursor="hand2",  # ui
                       font=(FONT, 10, "bold"), padx=16, pady=6)  # ui

    # change color when the mouse is on the button
    def mouse_in(event):  # ui
        if button["state"] != "disabled":  # ui
            button.config(bg=hover)  # ui

    def mouse_out(event):  # ui
        if button["state"] != "disabled":  # ui
            button.config(bg=color)  # ui

    button.bind("<Enter>", mouse_in)  # ui
    button.bind("<Leave>", mouse_out)  # ui
    return button  # ui


def make_entry(parent, width=None):  # ui
    entry = tk.Entry(parent, bg=INPUT, fg=TEXT, insertbackground=TEXT, relief="flat",  # ui
                     font=(FONT, 11), highlightthickness=2, highlightbackground=INPUT,  # ui
                     highlightcolor=ACCENT, disabledbackground=PANEL, disabledforeground=MUTED)  # ui
    if width:  # ui
        entry.config(width=width)  # ui
    return entry  # ui


def make_label(parent, text, size=10, color=TEXT, bold=False, background=BACKGROUND):  # ui
    weight = "bold" if bold else "normal"  # ui
    return tk.Label(parent, text=text, bg=background, fg=color, font=(FONT, size, weight))  # ui


def avatar_color(name):  # ui
    # same name -> always the same color
    return AVATAR_COLORS[sum(ord(letter) for letter in name) % len(AVATAR_COLORS)]  # ui


def make_avatar(parent, name, size=38, background=PANEL):  # ui
    # a colored circle with the first letter of the name
    canvas = tk.Canvas(parent, width=size, height=size, bg=background, highlightthickness=0)  # ui
    canvas.create_oval(2, 2, size - 2, size - 2, fill=avatar_color(name), outline="")  # ui
    canvas.create_text(size / 2, size / 2, text=name[:1].upper(), fill="white",  # ui
                       font=(FONT, size // 3, "bold"))  # ui
    return canvas  # ui
