import queue
import socket
import threading
import tkinter as tk
from datetime import datetime
from tkinter import messagebox

import diffie_hellman
import network_helper
from theme import *


class ChatServer:
    def __init__(self, log):
        self.log = log
        self.clients = {}
        self.clients_lock = threading.Lock()
        self.server_socket = None
        self.running = False


    def start(self, port):
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind(("0.0.0.0", port))
        self.server_socket.listen()
        self.running = True
        threading.Thread(target=self.accept_clients, daemon=True).start()
        self.log("system", f"Server started on port {port}. Waiting for clients...")

    def stop(self):
        self.running = False
        if self.server_socket:
            self.server_socket.close()
        with self.clients_lock:
            for client in self.clients.values():
                client["connection"].close()

    def accept_clients(self):
        while self.running:
            try:
                connection, address = self.server_socket.accept()
            except OSError:
                break
            threading.Thread(target=self.handle_client,
                             args=(connection, address), daemon=True).start()


    def handle_client(self, connection, address):
        username = None
        try:
            request = network_helper.receive_plain(connection)
            client_public_key = int(request["public_key"])

            server_private_key = diffie_hellman.create_private_key()
            server_public_key = diffie_hellman.create_public_key(server_private_key)
            network_helper.send_plain(connection, {"type": "key_exchange",
                                                   "public_key": str(server_public_key)})

            shared_secret = diffie_hellman.calculate_shared_secret(client_public_key,
                                                                   server_private_key)
            key = diffie_hellman.derive_des_key(shared_secret)
            self.log("security", f"Key exchange with {address[0]}:{address[1]} done. "
                                 f"DES key = {key.hex().upper()}")

            message, _ = network_helper.receive_encrypted(connection, key)
            username = str(message.get("username", "")).strip()

            with self.clients_lock:
                if not username or username == "Everyone" or len(username) > 20:
                    error = "Invalid username."
                elif username in self.clients:
                    error = "This username is already used."
                else:
                    error = None
                    self.clients[username] = {"connection": connection, "key": key,
                                              "send_lock": threading.Lock()}
            if error:
                network_helper.send_encrypted(connection, {"type": "error", "text": error}, key)
                username = None
                return

            self.send_to_user(username, {"type": "welcome",
                                         "text": f"Welcome {username}! Your connection is encrypted."})
            self.log("system", f"{username} joined the chat.")
            self.send_to_everyone({"type": "system", "text": f"{username} joined the chat."},
                                  except_user=username)
            self.send_user_list()

            while True:
                message, encrypted = network_helper.receive_encrypted(connection, key)
                self.handle_message(username, message, encrypted)

        except (ConnectionError, OSError, ValueError, KeyError):
            pass
        finally:
            connection.close()
            if username:
                with self.clients_lock:
                    self.clients.pop(username, None)
                self.log("system", f"{username} left the chat.")
                self.send_to_everyone({"type": "system", "text": f"{username} left the chat."})
                self.send_user_list()

    def handle_message(self, sender, message, encrypted):
        kind = message.get("type")
        receiver = str(message.get("to", ""))

        if kind == "group_message":
            # Group messages use the server keys, so the server can read them
            text = str(message.get("text", ""))
            if not text:
                return
            self.log("encrypted", f"From {sender} to Everyone | encrypted: {encrypted.hex().upper()}")
            self.log("message", f"{sender} -> Everyone: {text}")
            self.send_to_everyone({"type": "chat", "from": sender, "text": text},
                                  except_user=sender)

        elif kind == "private_message":
            # encrypted with the users' own key, we can't read it, just forward
            encrypted_text = str(message.get("encrypted_text", ""))
            self.log("encrypted", f"From {sender} to {receiver} | end-to-end encrypted: "
                                  f"{encrypted_text.upper()}")
            self.log("message", f"{sender} -> {receiver}: private message "
                                f"(the server does NOT have the key, it cannot read it)")
            self.forward(sender, receiver, {"type": "private_message", "from": sender,
                                            "encrypted_text": encrypted_text})

        elif kind in ("key_request", "key_reply"):
            self.log("security", f"{sender} -> {receiver}: forwarding Diffie-Hellman public key "
                                 f"({kind.replace('_', ' ')})")
            self.forward(sender, receiver, {"type": kind, "from": sender,
                                            "public_key": str(message.get("public_key", ""))})

    def forward(self, sender, receiver, message):
        found = self.send_to_user(receiver, message)
        if not found:
            self.send_to_user(sender, {"type": "system",
                                       "text": f"{receiver} is not online anymore."})


    def send_to_user(self, username, message):
        with self.clients_lock:
            client = self.clients.get(username)
        if client is None:
            return False
        try:
            with client["send_lock"]:
                network_helper.send_encrypted(client["connection"], message, client["key"])
        except OSError:
            pass
        return True

    def send_to_everyone(self, message, except_user=None):
        with self.clients_lock:
            usernames = list(self.clients.keys())
        for username in usernames:
            if username != except_user:
                self.send_to_user(username, message)

    def send_user_list(self):
        with self.clients_lock:
            usernames = sorted(self.clients.keys())
        self.log("users", usernames)
        self.send_to_everyone({"type": "user_list", "users": usernames})


class ServerWindow:
    def __init__(self, root):
        self.root = root
        self.root.title("Secure Chat - Server")
        self.root.geometry("1000x620")
        self.root.minsize(800, 450)
        self.root.configure(bg=BACKGROUND)
        self.events = queue.Queue()
        self.server = ChatServer(self.add_event)

        top = tk.Frame(root, bg=PANEL, padx=16, pady=12)
        top.pack(fill="x")
        titles = tk.Frame(top, bg=PANEL)
        titles.pack(side="left")
        make_label(titles, "🖥  Secure Chat Server", size=15, bold=True, background=PANEL).pack(anchor="w")
        make_label(titles, "TCP + threading  ·  Diffie-Hellman  ·  Modified DES", size=9,
                   color=MUTED, background=PANEL).pack(anchor="w")

        self.start_button = make_button(top, "▶  Start Server", self.start_server,
                                        color="#16a34a", hover="#15803d")
        self.start_button.pack(side="right")
        self.port_entry = make_entry(top, width=7)
        self.port_entry.insert(0, "5000")
        self.port_entry.pack(side="right", padx=8, ipady=4)
        make_label(top, "Port", color=MUTED, background=PANEL).pack(side="right")
        self.status_label = make_label(top, "●  Stopped", size=10, color=RED, bold=True,
                                       background=PANEL)
        self.status_label.pack(side="right", padx=20)

        sidebar = tk.Frame(root, bg=PANEL, width=220, padx=12, pady=12)
        sidebar.pack(side="right", fill="y")
        sidebar.pack_propagate(False)
        self.online_label = make_label(sidebar, "ONLINE USERS  —  0", size=9, color=MUTED,
                                       bold=True, background=PANEL)
        self.online_label.pack(anchor="w", pady=(0, 6))
        self.users_list = tk.Listbox(sidebar, bg=PANEL, fg=TEXT, font=(FONT, 11), bd=0,
                                     highlightthickness=0, selectbackground=PANEL,
                                     selectforeground=TEXT, activestyle="none")
        self.users_list.pack(fill="both", expand=True)

        legend = tk.Frame(root, bg=BACKGROUND, padx=16, pady=8)
        legend.pack(side="bottom", fill="x")
        for text, color in (("● system", BLUE), ("● key exchange", PURPLE),
                            ("● encrypted data", YELLOW), ("● message", TEXT)):
            make_label(legend, text, size=9, color=color).pack(side="left", padx=(0, 16))

        make_label(root, "  SERVER LOG  (what the server receives)", size=9, color=MUTED,
                   bold=True).pack(anchor="w", padx=12, pady=(10, 4))
        self.log_box = tk.Text(root, bg=CARD, fg=TEXT, font=(MONO, 10), bd=0,
                               highlightthickness=0, wrap="word", padx=14, pady=10,
                               state="disabled", cursor="arrow")
        self.log_box.pack(fill="both", expand=True, padx=(12, 12))
        self.log_box.tag_config("time", foreground=MUTED)
        self.log_box.tag_config("system", foreground=BLUE)
        self.log_box.tag_config("security", foreground=PURPLE)
        self.log_box.tag_config("encrypted", foreground=YELLOW, font=(MONO, 9))
        self.log_box.tag_config("message", foreground=TEXT, font=(MONO, 10, "bold"))

        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self.check_events()

    def add_event(self, kind, content):
        self.events.put((kind, content))

    def check_events(self):
        while not self.events.empty():
            kind, content = self.events.get()
            if kind == "users":
                self.show_users(content)
            else:
                self.write_log(content, kind)
        self.root.after(100, self.check_events)

    def show_users(self, usernames):
        self.users_list.delete(0, "end")
        for index, username in enumerate(usernames):
            self.users_list.insert("end", f"  ●  {username}")
            self.users_list.itemconfig(index, fg=avatar_color(username))
        self.online_label.config(text=f"ONLINE USERS  —  {len(usernames)}")

    def write_log(self, text, tag):
        time_now = datetime.now().strftime("%H:%M:%S")
        self.log_box.config(state="normal")
        self.log_box.insert("end", time_now + "  ", "time")
        self.log_box.insert("end", text + "\n", tag)
        self.log_box.see("end")
        self.log_box.config(state="disabled")

    def start_server(self):
        try:
            port = int(self.port_entry.get())
            self.server.start(port)
        except ValueError:
            messagebox.showerror("Error", "The port must be a number.")
            return
        except OSError as error:
            messagebox.showerror("Error", f"Could not start the server:\n{error}")
            return
        self.start_button.config(state="disabled", text="Running", bg=INPUT)
        self.port_entry.config(state="disabled")
        self.status_label.config(text=f"●  Running on port {port}", fg=GREEN)

    def close(self):
        self.server.stop()
        self.root.destroy()


if __name__ == "__main__":
    window = tk.Tk()
    ServerWindow(window)
    window.mainloop()
