# Chat client
# does Diffie-Hellman with the server when connecting (for group messages),
# and another Diffie-Hellman with each user for private messages
# run it more than once to have more clients

import queue
import socket
import threading
import tkinter as tk  # ui
from datetime import datetime  # ui
from tkinter import messagebox  # ui

import diffie_hellman
import modified_des
import network_helper
from theme import *  # ui

EVERYONE = "Everyone"


class ClientWindow:
    def __init__(self, root):
        self.root = root  # ui
        self.root.title("Secure Chat")  # ui
        self.root.configure(bg=BACKGROUND)  # ui
        self.connection = None
        self.key = None
        self.username = None
        self.events = queue.Queue()       # the receiving thread puts messages here

        # End-to-end encryption for private messages
        self.private_keys = {}            # username -> DES key shared ONLY with that user
        self.waiting_private_keys = {}    # username -> my Diffie-Hellman private key (waiting for reply)
        self.waiting_messages = {}        # username -> messages waiting until the key is ready
        self.online_users = []
        self.list_names = []              # names in the same order as the list on the left

        self.root.protocol("WM_DELETE_WINDOW", self.close)  # ui
        self.show_login_screen()  # ui

    # Login screen

    def show_login_screen(self):  # ui
        self.root.resizable(False, False)  # ui
        self.login_frame = tk.Frame(self.root, bg=BACKGROUND)  # ui
        self.login_frame.pack(fill="both", expand=True)  # ui

        # the window takes the size of the card
        card = tk.Frame(self.login_frame, bg=PANEL, padx=32, pady=28)  # ui
        card.pack(padx=36, pady=36)  # ui

        make_label(card, "🔒", size=30, color=ACCENT, background=PANEL).pack()  # ui
        make_label(card, "Secure Chat", size=20, bold=True, background=PANEL).pack()  # ui
        make_label(card, "Diffie-Hellman + Modified DES", size=9, color=MUTED,  # ui
                   background=PANEL).pack(pady=(0, 18))  # ui

        self.username_entry = self.add_login_field(card, "Username", "")  # ui
        self.address_entry = self.add_login_field(card, "Server IP", "127.0.0.1")  # ui
        self.port_entry = self.add_login_field(card, "Port", "5000")  # ui

        connect_button = make_button(card, "Connect", self.connect)  # ui
        connect_button.pack(fill="x", pady=(16, 0), ipady=3)  # ui

        self.username_entry.focus()  # ui
        self.root.bind("<Return>", lambda event: self.connect())  # ui

    def add_login_field(self, parent, title, default_value):  # ui
        make_label(parent, title, size=9, color=MUTED, background=PANEL).pack(anchor="w")  # ui
        entry = make_entry(parent, width=28)  # ui
        entry.insert(0, default_value)  # ui
        entry.pack(fill="x", pady=(2, 10), ipady=5)  # ui
        return entry  # ui

    def connect(self):
        username = self.username_entry.get().strip()  # ui
        address = self.address_entry.get().strip()  # ui
        if not username:
            messagebox.showwarning("Missing username", "Please enter a username.")  # ui
            return
        try:
            port = int(self.port_entry.get())  # ui
        except ValueError:
            messagebox.showerror("Error", "The port must be a number.")  # ui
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

            # Step 2: send our username, encrypted
            network_helper.send_encrypted(connection, {"type": "join", "username": username}, key)
            answer, _ = network_helper.receive_encrypted(connection, key)
            connection.settimeout(None)
        except (OSError, ConnectionError, ValueError, KeyError) as error:
            messagebox.showerror("Connection failed", f"Could not connect to the server:\n{error}")  # ui
            return

        if answer.get("type") == "error":
            connection.close()
            messagebox.showerror("Connection refused", answer.get("text", "Error"))  # ui
            return

        self.connection = connection
        self.key = key
        self.username = username
        self.show_chat_screen()  # ui
        self.write_system(f"Secure key created with the server using Diffie-Hellman. "  # ui
                          f"DES key = {key.hex().upper()}")  # ui
        self.write_system(answer.get("text", ""))  # ui

        # Step 3: a separate thread listens for messages from the server
        threading.Thread(target=self.receive_messages, daemon=True).start()
        self.check_events()

    # Chat screen

    def show_chat_screen(self):  # ui
        self.login_frame.destroy()  # ui
        self.root.unbind("<Return>")  # ui
        self.root.title(f"Secure Chat - {self.username}")  # ui
        self.root.geometry("900x600")  # ui
        self.root.resizable(True, True)  # ui
        self.root.minsize(700, 450)  # ui

        # top bar
        top = tk.Frame(self.root, bg=PANEL, padx=14, pady=10)  # ui
        top.pack(fill="x")  # ui
        make_avatar(top, self.username).pack(side="left")  # ui
        names = tk.Frame(top, bg=PANEL, padx=10)  # ui
        names.pack(side="left")  # ui
        make_label(names, self.username, size=12, bold=True, background=PANEL).pack(anchor="w")  # ui
        self.status_label = make_label(names, "● Connected  ·  encrypted with Modified DES",  # ui
                                       size=9, color=GREEN, background=PANEL)  # ui
        self.status_label.pack(anchor="w")  # ui

        self.show_encrypted = tk.BooleanVar(self.root, value=False)  # ui
        tk.Checkbutton(top, text="Show encrypted data", variable=self.show_encrypted,  # ui
                       bg=PANEL, fg=TEXT, selectcolor=INPUT, activebackground=PANEL,  # ui
                       activeforeground=TEXT, font=(FONT, 10), bd=0,  # ui
                       cursor="hand2").pack(side="right")  # ui

        # left side: online users
        sidebar = tk.Frame(self.root, bg=PANEL, width=210, padx=10, pady=10)  # ui
        sidebar.pack(side="left", fill="y")  # ui
        sidebar.pack_propagate(False)  # ui
        self.online_label = make_label(sidebar, "ONLINE", size=9, color=MUTED, bold=True,  # ui
                                       background=PANEL)  # ui
        self.online_label.pack(anchor="w", pady=(0, 6))  # ui
        self.users_list = tk.Listbox(sidebar, bg=PANEL, fg=TEXT, font=(FONT, 11), bd=0,  # ui
                                     highlightthickness=0, selectbackground=INPUT,  # ui
                                     selectforeground="white", activestyle="none",  # ui
                                     exportselection=False, cursor="hand2")  # ui
        self.users_list.pack(fill="both", expand=True)  # ui
        self.users_list.bind("<<ListboxSelect>>", self.change_receiver)  # ui
        hint = make_label(sidebar, "Click a name to send a private message. "  # ui
                                   "🔒 means end-to-end key is ready.",  # ui
                          size=8, color=MUTED, background=PANEL)  # ui
        hint.config(wraplength=185, justify="left")  # ui
        hint.pack(anchor="w", pady=(6, 0))  # ui

        # bottom: message box
        bottom = tk.Frame(self.root, bg=BACKGROUND, padx=14, pady=12)  # ui
        bottom.pack(side="bottom", fill="x")  # ui
        self.receiver_label = tk.Label(bottom, text=f"To: {EVERYONE}", bg=INPUT, fg=ACCENT,  # ui
                                       font=(FONT, 9, "bold"), padx=10, pady=6)  # ui
        self.receiver_label.pack(side="left")  # ui
        self.message_entry = make_entry(bottom)  # ui
        self.message_entry.pack(side="left", fill="x", expand=True, padx=8, ipady=6)  # ui
        self.message_entry.bind("<Return>", lambda event: self.send_message())  # ui
        make_button(bottom, "Send ➤", self.send_message).pack(side="right")  # ui

        # middle: chat messages
        self.chat_box = tk.Text(self.root, bg=CARD, fg=TEXT, font=(FONT, 11), bd=0,  # ui
                                highlightthickness=0, wrap="word", padx=18, pady=12,  # ui
                                state="disabled", cursor="arrow")  # ui
        self.chat_box.pack(fill="both", expand=True)  # ui
        self.chat_box.tag_config("name_me", foreground=ACCENT, font=(FONT, 10, "bold"), spacing1=10)  # ui
        self.chat_box.tag_config("name_other", foreground=BLUE, font=(FONT, 10, "bold"), spacing1=10)  # ui
        self.chat_box.tag_config("name_private", foreground=PURPLE, font=(FONT, 10, "bold"), spacing1=10)  # ui
        self.chat_box.tag_config("badge", foreground=PURPLE, font=(FONT, 8, "bold"))  # ui
        self.chat_box.tag_config("time", foreground=MUTED, font=(FONT, 8))  # ui
        self.chat_box.tag_config("body", foreground=TEXT, font=(FONT, 11))  # ui
        self.chat_box.tag_config("system", foreground=MUTED, font=(FONT, 9, "italic"),  # ui
                                 justify="center", spacing1=6, spacing3=2)  # ui
        self.chat_box.tag_config("encrypted", foreground=YELLOW, font=(MONO, 8), spacing1=2)  # ui

        self.message_entry.focus()  # ui
        self.receiver = EVERYONE  # ui
        self.update_user_list([])  # ui

    def update_user_list(self, usernames):
        # forget the private keys of users who left
        for name in list(self.private_keys) + list(self.waiting_private_keys):
            if name not in usernames:
                self.private_keys.pop(name, None)
                self.waiting_private_keys.pop(name, None)
                self.waiting_messages.pop(name, None)

        self.online_users = [name for name in usernames if name != self.username]
        self.show_user_list()  # ui

    def show_user_list(self):  # ui
        self.list_names = [EVERYONE] + self.online_users  # ui
        self.users_list.delete(0, "end")  # ui
        self.users_list.insert("end", "  #  Everyone")  # ui
        self.users_list.itemconfig(0, fg=ACCENT)  # ui
        for name in self.online_users:  # ui
            icon = "🔒" if name in self.private_keys else "●"  # ui
            self.users_list.insert("end", f"  {icon}  {name}")  # ui
        self.online_label.config(text=f"ONLINE  —  {len(self.online_users) + 1}")  # ui

        # keep the same receiver selected if he is still online
        if self.receiver not in self.list_names:  # ui
            self.receiver = EVERYONE  # ui
            self.receiver_label.config(text=f"To: {EVERYONE}", fg=ACCENT)  # ui
        self.users_list.selection_set(self.list_names.index(self.receiver))  # ui

    def change_receiver(self, event):  # ui
        selection = self.users_list.curselection()  # ui
        if selection:  # ui
            self.receiver = self.list_names[selection[0]]  # ui
            color = ACCENT if self.receiver == EVERYONE else PURPLE  # ui
            self.receiver_label.config(text=f"To: {self.receiver}", fg=color)  # ui
            self.message_entry.focus()  # ui

    # writing in the chat box

    def insert_text(self, parts):  # ui
        # parts = list of (text, tag)
        self.chat_box.config(state="normal")  # ui
        for text, tag in parts:  # ui
            self.chat_box.insert("end", text, tag)  # ui
        self.chat_box.see("end")  # ui
        self.chat_box.config(state="disabled")  # ui

    def write_message(self, name, text, style):  # ui
        # style is "me", "other" or "private"
        time_now = datetime.now().strftime("%H:%M")  # ui
        parts = [(name, "name_" + style)]  # ui
        if style == "private":  # ui
            parts.append(("   🔒 PRIVATE", "badge"))  # ui
        parts.append(("   " + time_now + "\n", "time"))  # ui
        parts.append((text + "\n", "body"))  # ui
        self.insert_text(parts)  # ui

    def write_system(self, text):  # ui
        self.insert_text([(text + "\n", "system")])  # ui

    def write_encrypted(self, encrypted):  # ui
        if self.show_encrypted.get():  # ui
            self.insert_text([("encrypted: " + encrypted.hex().upper() + "\n", "encrypted")])  # ui

    # Sending and receiving

    def send_to_server(self, message):
        # encrypted with the key we share with the server
        try:
            return network_helper.send_encrypted(self.connection, message, self.key)
        except OSError:
            self.write_system("Could not send, the connection is closed.")  # ui
            return None

    def send_message(self):
        text = self.message_entry.get().strip()  # ui
        if not text:
            return
        self.message_entry.delete(0, "end")  # ui

        if self.receiver == EVERYONE:
            encrypted = self.send_to_server({"type": "group_message", "text": text})
            if encrypted:
                self.write_message("You", text, "me")  # ui
                self.write_encrypted(encrypted)  # ui
        else:
            self.write_message(f"You → {self.receiver}", text, "private")  # ui
            self.send_private_message(self.receiver, text)

    # private messages (end-to-end)

    def send_private_message(self, receiver, text):
        if receiver in self.private_keys:
            self.send_private_now(receiver, text)
            return

        # no key with this user yet: keep the message and create a key first
        self.waiting_messages.setdefault(receiver, []).append(text)
        if receiver not in self.waiting_private_keys:
            self.start_key_exchange(receiver)

    def start_key_exchange(self, other_user):
        # Diffie-Hellman step 1: send my public key to the other user (through the server)
        self.write_system(f"Creating a secret key with {other_user} using Diffie-Hellman...")  # ui
        private_key = diffie_hellman.create_private_key()
        self.waiting_private_keys[other_user] = private_key
        public_key = diffie_hellman.create_public_key(private_key)
        self.send_to_server({"type": "key_request", "to": other_user,
                             "public_key": str(public_key)})

    def received_key_request(self, other_user, their_public_key):
        # Diffie-Hellman step 2: the other user started, we answer with our public key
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
        # Diffie-Hellman step 3: the other user answered, we can compute the key too
        private_key = self.waiting_private_keys.pop(other_user, None)
        if private_key is None:
            return
        shared_secret = diffie_hellman.calculate_shared_secret(their_public_key, private_key)
        self.save_private_key(other_user, diffie_hellman.derive_des_key(shared_secret))

    def save_private_key(self, other_user, key):
        self.private_keys[other_user] = key
        self.write_system(f"🔒 Secret key with {other_user} is ready. Only you and {other_user} "  # ui
                          f"have it, the server does not.")  # ui
        self.write_system(f"Security code with {other_user}: {diffie_hellman.security_code(key)}  "  # ui
                          f"(must be the same in {other_user}'s window)")  # ui
        self.show_user_list()  # ui

        # now send the messages that were waiting for the key
        for text in self.waiting_messages.pop(other_user, []):
            self.send_private_now(other_user, text)

    def send_private_now(self, receiver, text):
        key = self.private_keys[receiver]
        encrypted_text = modified_des.encrypt_message(text.encode("utf-8"), key)
        if self.send_to_server({"type": "private_message", "to": receiver,
                                "encrypted_text": encrypted_text.hex()}):
            self.write_encrypted(encrypted_text)  # ui

    def received_private_message(self, sender, encrypted_text):
        key = self.private_keys.get(sender)
        if key is None:
            self.write_system(f"Private message from {sender} could not be read (no key).")  # ui
            return
        try:
            encrypted_bytes = bytes.fromhex(encrypted_text)
            text = modified_des.decrypt_message(encrypted_bytes, key).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            self.write_system(f"Private message from {sender} could not be decrypted.")  # ui
            return
        self.write_message(f"{sender} → You", text, "private")  # ui
        self.write_encrypted(encrypted_bytes)  # ui

    def receive_messages(self):
        # runs in its own thread
        try:
            while True:
                message, encrypted = network_helper.receive_encrypted(self.connection, self.key)
                self.events.put(("message", message, encrypted))
        except (ConnectionError, OSError, ValueError):
            self.events.put(("disconnected", None, None))

    def check_events(self):  # ui
        # Tkinter must only be changed from the main thread
        while not self.events.empty():  # ui
            kind, message, encrypted = self.events.get()  # ui
            if kind == "disconnected":  # ui
                self.write_system("Disconnected from the server.")  # ui
                self.status_label.config(text="● Disconnected", fg=RED)  # ui
                return  # ui
            self.show_message(message, encrypted)  # ui
        self.root.after(100, self.check_events)  # ui

    def show_message(self, message, encrypted):
        kind = message.get("type")
        sender = str(message.get("from", "?"))
        try:
            if kind == "user_list":
                self.update_user_list(message.get("users", []))
            elif kind == "chat":                       # group message
                self.write_message(sender, message.get("text", ""), "other")  # ui
                self.write_encrypted(encrypted)  # ui
            elif kind == "private_message":            # end-to-end message
                self.received_private_message(sender, message.get("encrypted_text", ""))
            elif kind == "key_request":
                self.received_key_request(sender, int(message["public_key"]))
            elif kind == "key_reply":
                self.received_key_reply(sender, int(message["public_key"]))
            elif kind in ("system", "welcome", "error"):
                self.write_system(message.get("text", ""))  # ui
        except (ValueError, KeyError):
            self.write_system(f"Received a wrong message from {sender}.")  # ui

    def close(self):
        if self.connection:
            self.connection.close()
        self.root.destroy()  # ui


if __name__ == "__main__":
    window = tk.Tk()  # ui
    ClientWindow(window)  # ui
    window.mainloop()  # ui
