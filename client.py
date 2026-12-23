import queue
import socket
import threading
import tkinter as tk
from datetime import datetime
from tkinter import messagebox

import diffie_hellman
import modified_des
import network_helper
from theme import *

EVERYONE = "Everyone"


class ClientWindow:
    def __init__(self, root):
        self.root = root
        self.root.title("Secure Chat")
        self.root.configure(bg=BACKGROUND)
        self.connection = None
        self.key = None
        self.username = None
        self.events = queue.Queue()

        self.private_keys = {}
        self.waiting_private_keys = {}
        self.waiting_messages = {}
        self.online_users = []
        self.list_names = []

        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self.show_login_screen()


    def show_login_screen(self):
        self.root.resizable(False, False)
        self.login_frame = tk.Frame(self.root, bg=BACKGROUND)
        self.login_frame.pack(fill="both", expand=True)

        card = tk.Frame(self.login_frame, bg=PANEL, padx=32, pady=28)
        card.pack(padx=36, pady=36)

        make_label(card, "🔒", size=30, color=ACCENT, background=PANEL).pack()
        make_label(card, "Secure Chat", size=20, bold=True, background=PANEL).pack()
        make_label(card, "Diffie-Hellman + Modified DES", size=9, color=MUTED,
                   background=PANEL).pack(pady=(0, 18))

        self.username_entry = self.add_login_field(card, "Username", "")
        self.address_entry = self.add_login_field(card, "Server IP", "127.0.0.1")
        self.port_entry = self.add_login_field(card, "Port", "5000")

        connect_button = make_button(card, "Connect", self.connect)
        connect_button.pack(fill="x", pady=(16, 0), ipady=3)

        self.username_entry.focus()
        self.root.bind("<Return>", lambda event: self.connect())

    def add_login_field(self, parent, title, default_value):
        make_label(parent, title, size=9, color=MUTED, background=PANEL).pack(anchor="w")
        entry = make_entry(parent, width=28)
        entry.insert(0, default_value)
        entry.pack(fill="x", pady=(2, 10), ipady=5)
        return entry

    def connect(self):
        username = self.username_entry.get().strip()
        address = self.address_entry.get().strip()
        if not username:
            messagebox.showwarning("Missing username", "Please enter a username.")
            return
        try:
            port = int(self.port_entry.get())
        except ValueError:
            messagebox.showerror("Error", "The port must be a number.")
            return

        try:
            connection = socket.create_connection((address, port), timeout=10)

            # Step 1: Diffie-Hellman key exchange with the server
            private_key = diffie_hellman.create_private_key()
            public_key = diffie_hellman.create_public_key(private_key)
            network_helper.send_plain(connection, {"type": "key_exchange",
                                                   "public_key": str(public_key)})
            reply = network_helper.receive_plain(connection)
            server_public_key = int(reply["public_key"])
            shared_secret = diffie_hellman.calculate_shared_secret(server_public_key, private_key)
            key = diffie_hellman.derive_des_key(shared_secret)

            network_helper.send_encrypted(connection, {"type": "join", "username": username}, key)
            answer, _ = network_helper.receive_encrypted(connection, key)
            connection.settimeout(None)
        except (OSError, ConnectionError, ValueError, KeyError) as error:
            messagebox.showerror("Connection failed", f"Could not connect to the server:\n{error}")
            return

        if answer.get("type") == "error":
            connection.close()
            messagebox.showerror("Connection refused", answer.get("text", "Error"))
            return

        self.connection = connection
        self.key = key
        self.username = username
        self.show_chat_screen()
        self.write_system(f"Secure key created with the server using Diffie-Hellman. "
                          f"DES key = {key.hex().upper()}")
        self.write_system(answer.get("text", ""))

        threading.Thread(target=self.receive_messages, daemon=True).start()
        self.check_events()


    def show_chat_screen(self):
        self.login_frame.destroy()
        self.root.unbind("<Return>")
        self.root.title(f"Secure Chat - {self.username}")
        self.root.geometry("900x600")
        self.root.resizable(True, True)
        self.root.minsize(700, 450)

        top = tk.Frame(self.root, bg=PANEL, padx=14, pady=10)
        top.pack(fill="x")
        make_avatar(top, self.username).pack(side="left")
        names = tk.Frame(top, bg=PANEL, padx=10)
        names.pack(side="left")
        make_label(names, self.username, size=12, bold=True, background=PANEL).pack(anchor="w")
        self.status_label = make_label(names, "● Connected  ·  encrypted with Modified DES",
                                       size=9, color=GREEN, background=PANEL)
        self.status_label.pack(anchor="w")

        self.show_encrypted = tk.BooleanVar(self.root, value=False)
        tk.Checkbutton(top, text="Show encrypted data", variable=self.show_encrypted,
                       bg=PANEL, fg=TEXT, selectcolor=INPUT, activebackground=PANEL,
                       activeforeground=TEXT, font=(FONT, 10), bd=0,
                       cursor="hand2").pack(side="right")

        sidebar = tk.Frame(self.root, bg=PANEL, width=210, padx=10, pady=10)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)
        self.online_label = make_label(sidebar, "ONLINE", size=9, color=MUTED, bold=True,
                                       background=PANEL)
        self.online_label.pack(anchor="w", pady=(0, 6))
        self.users_list = tk.Listbox(sidebar, bg=PANEL, fg=TEXT, font=(FONT, 11), bd=0,
                                     highlightthickness=0, selectbackground=INPUT,
                                     selectforeground="white", activestyle="none",
                                     exportselection=False, cursor="hand2")
        self.users_list.pack(fill="both", expand=True)
        self.users_list.bind("<<ListboxSelect>>", self.change_receiver)
        hint = make_label(sidebar, "Click a name to send a private message. "
                                   "🔒 means end-to-end key is ready.",
                          size=8, color=MUTED, background=PANEL)
        hint.config(wraplength=185, justify="left")
        hint.pack(anchor="w", pady=(6, 0))

        bottom = tk.Frame(self.root, bg=BACKGROUND, padx=14, pady=12)
        bottom.pack(side="bottom", fill="x")
        self.receiver_label = tk.Label(bottom, text=f"To: {EVERYONE}", bg=INPUT, fg=ACCENT,
                                       font=(FONT, 9, "bold"), padx=10, pady=6)
        self.receiver_label.pack(side="left")
        self.message_entry = make_entry(bottom)
        self.message_entry.pack(side="left", fill="x", expand=True, padx=8, ipady=6)
        self.message_entry.bind("<Return>", lambda event: self.send_message())
        make_button(bottom, "Send ➤", self.send_message).pack(side="right")

        self.chat_box = tk.Text(self.root, bg=CARD, fg=TEXT, font=(FONT, 11), bd=0,
                                highlightthickness=0, wrap="word", padx=18, pady=12,
                                state="disabled", cursor="arrow")
        self.chat_box.pack(fill="both", expand=True)
        self.chat_box.tag_config("name_me", foreground=ACCENT, font=(FONT, 10, "bold"), spacing1=10)
        self.chat_box.tag_config("name_other", foreground=BLUE, font=(FONT, 10, "bold"), spacing1=10)
        self.chat_box.tag_config("name_private", foreground=PURPLE, font=(FONT, 10, "bold"), spacing1=10)
        self.chat_box.tag_config("badge", foreground=PURPLE, font=(FONT, 8, "bold"))
        self.chat_box.tag_config("time", foreground=MUTED, font=(FONT, 8))
        self.chat_box.tag_config("body", foreground=TEXT, font=(FONT, 11))
        self.chat_box.tag_config("system", foreground=MUTED, font=(FONT, 9, "italic"),
                                 justify="center", spacing1=6, spacing3=2)
        self.chat_box.tag_config("encrypted", foreground=YELLOW, font=(MONO, 8), spacing1=2)

        self.message_entry.focus()
        self.receiver = EVERYONE
        self.update_user_list([])

    def update_user_list(self, usernames):
        for name in list(self.private_keys) + list(self.waiting_private_keys):
            if name not in usernames:
                self.private_keys.pop(name, None)
                self.waiting_private_keys.pop(name, None)
                self.waiting_messages.pop(name, None)

        self.online_users = [name for name in usernames if name != self.username]
        self.show_user_list()

    def show_user_list(self):
        self.list_names = [EVERYONE] + self.online_users
        self.users_list.delete(0, "end")
        self.users_list.insert("end", "  #  Everyone")
        self.users_list.itemconfig(0, fg=ACCENT)
        for name in self.online_users:
            icon = "🔒" if name in self.private_keys else "●"
            self.users_list.insert("end", f"  {icon}  {name}")
        self.online_label.config(text=f"ONLINE  —  {len(self.online_users) + 1}")

        if self.receiver not in self.list_names:
            self.receiver = EVERYONE
            self.receiver_label.config(text=f"To: {EVERYONE}", fg=ACCENT)
        self.users_list.selection_set(self.list_names.index(self.receiver))

    def change_receiver(self, event):
        selection = self.users_list.curselection()
        if selection:
            self.receiver = self.list_names[selection[0]]
            color = ACCENT if self.receiver == EVERYONE else PURPLE
            self.receiver_label.config(text=f"To: {self.receiver}", fg=color)
            self.message_entry.focus()


    def insert_text(self, parts):
        self.chat_box.config(state="normal")
        for text, tag in parts:
            self.chat_box.insert("end", text, tag)
        self.chat_box.see("end")
        self.chat_box.config(state="disabled")

    def write_message(self, name, text, style):
        time_now = datetime.now().strftime("%H:%M")
        parts = [(name, "name_" + style)]
        if style == "private":
            parts.append(("   🔒 PRIVATE", "badge"))
        parts.append(("   " + time_now + "\n", "time"))
        parts.append((text + "\n", "body"))
        self.insert_text(parts)

    def write_system(self, text):
        self.insert_text([(text + "\n", "system")])

    def write_encrypted(self, encrypted):
        if self.show_encrypted.get():
            self.insert_text([("encrypted: " + encrypted.hex().upper() + "\n", "encrypted")])


    def send_to_server(self, message):
        try:
            return network_helper.send_encrypted(self.connection, message, self.key)
        except OSError:
            self.write_system("Could not send, the connection is closed.")
            return None

    def send_message(self):
        text = self.message_entry.get().strip()
        if not text:
            return
        self.message_entry.delete(0, "end")

        if self.receiver == EVERYONE:
            encrypted = self.send_to_server({"type": "group_message", "text": text})
            if encrypted:
                self.write_message("You", text, "me")
                self.write_encrypted(encrypted)
        else:
            self.write_message(f"You → {self.receiver}", text, "private")
            self.send_private_message(self.receiver, text)


    def send_private_message(self, receiver, text):
        if receiver in self.private_keys:
            self.send_private_now(receiver, text)
            return

        self.waiting_messages.setdefault(receiver, []).append(text)
        if receiver not in self.waiting_private_keys:
            self.start_key_exchange(receiver)

    def start_key_exchange(self, other_user):
        self.write_system(f"Creating a secret key with {other_user} using Diffie-Hellman...")
        private_key = diffie_hellman.create_private_key()
        self.waiting_private_keys[other_user] = private_key
        public_key = diffie_hellman.create_public_key(private_key)
        self.send_to_server({"type": "key_request", "to": other_user,
                             "public_key": str(public_key)})

    def received_key_request(self, other_user, their_public_key):
        if other_user in self.waiting_private_keys and self.username < other_user:
            # both of us started at the same time, the smaller name wins
            return
        self.waiting_private_keys.pop(other_user, None)

        private_key = diffie_hellman.create_private_key()
        public_key = diffie_hellman.create_public_key(private_key)
        self.send_to_server({"type": "key_reply", "to": other_user,
                             "public_key": str(public_key)})

        shared_secret = diffie_hellman.calculate_shared_secret(their_public_key, private_key)
        self.save_private_key(other_user, diffie_hellman.derive_des_key(shared_secret))

    def received_key_reply(self, other_user, their_public_key):
        private_key = self.waiting_private_keys.pop(other_user, None)
        if private_key is None:
            return
        shared_secret = diffie_hellman.calculate_shared_secret(their_public_key, private_key)
        self.save_private_key(other_user, diffie_hellman.derive_des_key(shared_secret))

    def save_private_key(self, other_user, key):
        self.private_keys[other_user] = key
        self.write_system(f"🔒 Secret key with {other_user} is ready. Only you and {other_user} "
                          f"have it, the server does not.")
        self.write_system(f"Security code with {other_user}: {diffie_hellman.security_code(key)}  "
                          f"(must be the same in {other_user}'s window)")
        self.show_user_list()

        for text in self.waiting_messages.pop(other_user, []):
            self.send_private_now(other_user, text)

    def send_private_now(self, receiver, text):
        key = self.private_keys[receiver]
        encrypted_text = modified_des.encrypt_message(text.encode("utf-8"), key)
        if self.send_to_server({"type": "private_message", "to": receiver,
                                "encrypted_text": encrypted_text.hex()}):
            self.write_encrypted(encrypted_text)

    def received_private_message(self, sender, encrypted_text):
        key = self.private_keys.get(sender)
        if key is None:
            self.write_system(f"Private message from {sender} could not be read (no key).")
            return
        try:
            encrypted_bytes = bytes.fromhex(encrypted_text)
            text = modified_des.decrypt_message(encrypted_bytes, key).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            self.write_system(f"Private message from {sender} could not be decrypted.")
            return
        self.write_message(f"{sender} → You", text, "private")
        self.write_encrypted(encrypted_bytes)

    def receive_messages(self):
        try:
            while True:
                message, encrypted = network_helper.receive_encrypted(self.connection, self.key)
                self.events.put(("message", message, encrypted))
        except (ConnectionError, OSError, ValueError):
            self.events.put(("disconnected", None, None))

    def check_events(self):
        while not self.events.empty():
            kind, message, encrypted = self.events.get()
            if kind == "disconnected":
                self.write_system("Disconnected from the server.")
                self.status_label.config(text="● Disconnected", fg=RED)
                return
            self.show_message(message, encrypted)
        self.root.after(100, self.check_events)

    def show_message(self, message, encrypted):
        kind = message.get("type")
        sender = str(message.get("from", "?"))
        try:
            if kind == "user_list":
                self.update_user_list(message.get("users", []))
            elif kind == "chat":
                self.write_message(sender, message.get("text", ""), "other")
                self.write_encrypted(encrypted)
            elif kind == "private_message":
                self.received_private_message(sender, message.get("encrypted_text", ""))
            elif kind == "key_request":
                self.received_key_request(sender, int(message["public_key"]))
            elif kind == "key_reply":
                self.received_key_reply(sender, int(message["public_key"]))
            elif kind in ("system", "welcome", "error"):
                self.write_system(message.get("text", ""))
        except (ValueError, KeyError):
            self.write_system(f"Received a wrong message from {sender}.")

    def close(self):
        if self.connection:
            self.connection.close()
        self.root.destroy()


if __name__ == "__main__":
    window = tk.Tk()
    ClientWindow(window)
    window.mainloop()
