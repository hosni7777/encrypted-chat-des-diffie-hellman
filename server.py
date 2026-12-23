import queue
import socket
import threading
import tkinter as tk  # ui
from datetime import datetime  # ui
from tkinter import messagebox  # ui

import diffie_hellman
import network_helper
from theme import *  # ui


class ChatServer:
    def __init__(self, log):
        self.log = log  # ui - function used to write in the window
        self.clients = {}                 # username -> {"connection", "key", "send_lock"}
        self.clients_lock = threading.Lock()
        self.server_socket = None
        self.running = False

    # starting and stopping

    def start(self, port):
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind(("0.0.0.0", port))  # ui
        self.server_socket.listen()
        self.running = True
        threading.Thread(target=self.accept_clients, daemon=True).start()
        self.log("system", f"Server started on port {port}. Waiting for clients...")  # ui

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
                break                     # server socket was closed
            # one new thread for every client
            threading.Thread(target=self.handle_client,
                             args=(connection, address), daemon=True).start()

    # one client

    def handle_client(self, connection, address):
        username = None
        try:
            # Step 1: Diffie-Hellman key exchange
            request = network_helper.receive_plain(connection)
            client_public_key = int(request["public_key"])

            server_private_key = diffie_hellman.create_private_key()
            server_public_key = diffie_hellman.create_public_key(server_private_key)
            network_helper.send_plain(connection, {"type": "key_exchange",
                                                   "public_key": str(server_public_key)})

            shared_secret = diffie_hellman.calculate_shared_secret(client_public_key,
                                                                   server_private_key)
            key = diffie_hellman.derive_des_key(shared_secret)
            self.log("security", f"Key exchange with {address[0]}:{address[1]} done. "  # ui
                                 f"DES key = {key.hex().upper()}")  # ui

            # Step 2: the client tells us its username (already encrypted)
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
            self.log("system", f"{username} joined the chat.")  # ui
            self.send_to_everyone({"type": "system", "text": f"{username} joined the chat."},
                                  except_user=username)
            self.send_user_list()

            # Step 3: receive messages until the client leaves
            while True:
                message, encrypted = network_helper.receive_encrypted(connection, key)
                self.handle_message(username, message, encrypted)

        except (ConnectionError, OSError, ValueError, KeyError):
            pass                          # client disconnected or sent bad data
        finally:
            connection.close()
            if username:
                with self.clients_lock:
                    self.clients.pop(username, None)
                self.log("system", f"{username} left the chat.")  # ui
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
            self.log("encrypted", f"From {sender} to Everyone | encrypted: {encrypted.hex().upper()}")  # ui
            self.log("message", f"{sender} -> Everyone: {text}")  # ui
            self.send_to_everyone({"type": "chat", "from": sender, "text": text},
                                  except_user=sender)

        elif kind == "private_message":
            # encrypted with the users' own key, we can't read it, just forward
            encrypted_text = str(message.get("encrypted_text", ""))
            self.log("encrypted", f"From {sender} to {receiver} | end-to-end encrypted: "  # ui
                                  f"{encrypted_text.upper()}")  # ui
            self.log("message", f"{sender} -> {receiver}: private message "  # ui
                                f"(the server does NOT have the key, it cannot read it)")  # ui
            self.forward(sender, receiver, {"type": "private_message", "from": sender,
                                            "encrypted_text": encrypted_text})

        elif kind in ("key_request", "key_reply"):
            # Diffie-Hellman between two users, we only pass the public keys
            self.log("security", f"{sender} -> {receiver}: forwarding Diffie-Hellman public key "  # ui
                                 f"({kind.replace('_', ' ')})")  # ui
            self.forward(sender, receiver, {"type": kind, "from": sender,
                                            "public_key": str(message.get("public_key", ""))})

    def forward(self, sender, receiver, message):
        found = self.send_to_user(receiver, message)
        if not found:
            self.send_to_user(sender, {"type": "system",
                                       "text": f"{receiver} is not online anymore."})

    # sending

    def send_to_user(self, username, message):
        with self.clients_lock:
            client = self.clients.get(username)
        if client is None:
            return False
        try:
            with client["send_lock"]:     # two threads must not write at the same time
                network_helper.send_encrypted(client["connection"], message, client["key"])
        except OSError:
            pass
        return True

    def send_to_everyone(self, message, except_user=None):
        with self.clients_lock:
            usernames = list(self.clients.keys())
        for username in usernames:
            if username != except_user:
                # each user gets the message encrypted with HIS OWN key
                self.send_to_user(username, message)

    def send_user_list(self):
        with self.clients_lock:
            usernames = sorted(self.clients.keys())
        self.log("users", usernames)  # ui
        self.send_to_everyone({"type": "user_list", "users": usernames})


# Server window

class ServerWindow:  # ui
    def __init__(self, root):  # ui
        self.root = root  # ui
        self.root.title("Secure Chat - Server")  # ui
        self.root.geometry("1000x620")  # ui
        self.root.minsize(800, 450)  # ui
        self.root.configure(bg=BACKGROUND)  # ui
        self.events = queue.Queue()  # ui - threads put events here, the window reads them
        self.server = ChatServer(self.add_event)  # ui

        # top bar
        top = tk.Frame(root, bg=PANEL, padx=16, pady=12)  # ui
        top.pack(fill="x")  # ui
        titles = tk.Frame(top, bg=PANEL)  # ui
        titles.pack(side="left")  # ui
        make_label(titles, "🖥  Secure Chat Server", size=15, bold=True, background=PANEL).pack(anchor="w")  # ui
        make_label(titles, "TCP + threading  ·  Diffie-Hellman  ·  Modified DES", size=9,  # ui
                   color=MUTED, background=PANEL).pack(anchor="w")  # ui

        self.start_button = make_button(top, "▶  Start Server", self.start_server,  # ui
                                        color="#16a34a", hover="#15803d")  # ui
        self.start_button.pack(side="right")  # ui
        self.port_entry = make_entry(top, width=7)  # ui
        self.port_entry.insert(0, "5000")  # ui
        self.port_entry.pack(side="right", padx=8, ipady=4)  # ui
        make_label(top, "Port", color=MUTED, background=PANEL).pack(side="right")  # ui
        self.status_label = make_label(top, "●  Stopped", size=10, color=RED, bold=True,  # ui
                                       background=PANEL)  # ui
        self.status_label.pack(side="right", padx=20)  # ui

        # right side: online users
        sidebar = tk.Frame(root, bg=PANEL, width=220, padx=12, pady=12)  # ui
        sidebar.pack(side="right", fill="y")  # ui
        sidebar.pack_propagate(False)  # ui
        self.online_label = make_label(sidebar, "ONLINE USERS  —  0", size=9, color=MUTED,  # ui
                                       bold=True, background=PANEL)  # ui
        self.online_label.pack(anchor="w", pady=(0, 6))  # ui
        self.users_list = tk.Listbox(sidebar, bg=PANEL, fg=TEXT, font=(FONT, 11), bd=0,  # ui
                                     highlightthickness=0, selectbackground=PANEL,  # ui
                                     selectforeground=TEXT, activestyle="none")  # ui
        self.users_list.pack(fill="both", expand=True)  # ui

        # legend under the log, explains the colors
        legend = tk.Frame(root, bg=BACKGROUND, padx=16, pady=8)  # ui
        legend.pack(side="bottom", fill="x")  # ui
        for text, color in (("● system", BLUE), ("● key exchange", PURPLE),  # ui
                            ("● encrypted data", YELLOW), ("● message", TEXT)):  # ui
            make_label(legend, text, size=9, color=color).pack(side="left", padx=(0, 16))  # ui

        # middle: the log
        make_label(root, "  SERVER LOG  (what the server receives)", size=9, color=MUTED,  # ui
                   bold=True).pack(anchor="w", padx=12, pady=(10, 4))  # ui
        self.log_box = tk.Text(root, bg=CARD, fg=TEXT, font=(MONO, 10), bd=0,  # ui
                               highlightthickness=0, wrap="word", padx=14, pady=10,  # ui
                               state="disabled", cursor="arrow")  # ui
        self.log_box.pack(fill="both", expand=True, padx=(12, 12))  # ui
        self.log_box.tag_config("time", foreground=MUTED)  # ui
        self.log_box.tag_config("system", foreground=BLUE)  # ui
        self.log_box.tag_config("security", foreground=PURPLE)  # ui
        self.log_box.tag_config("encrypted", foreground=YELLOW, font=(MONO, 9))  # ui
        self.log_box.tag_config("message", foreground=TEXT, font=(MONO, 10, "bold"))  # ui

        self.root.protocol("WM_DELETE_WINDOW", self.close)  # ui
        self.check_events()  # ui

    def add_event(self, kind, content):  # ui
        # called from any thread
        self.events.put((kind, content))  # ui

    def check_events(self):  # ui
        # tkinter only works from the main thread so we check the queue every 100ms
        while not self.events.empty():  # ui
            kind, content = self.events.get()  # ui
            if kind == "users":  # ui
                self.show_users(content)  # ui
            else:
                self.write_log(content, kind)  # ui
        self.root.after(100, self.check_events)  # ui

    def show_users(self, usernames):  # ui
        self.users_list.delete(0, "end")  # ui
        for index, username in enumerate(usernames):  # ui
            self.users_list.insert("end", f"  ●  {username}")  # ui
            self.users_list.itemconfig(index, fg=avatar_color(username))  # ui
        self.online_label.config(text=f"ONLINE USERS  —  {len(usernames)}")  # ui

    def write_log(self, text, tag):  # ui
        time_now = datetime.now().strftime("%H:%M:%S")  # ui
        self.log_box.config(state="normal")  # ui
        self.log_box.insert("end", time_now + "  ", "time")  # ui
        self.log_box.insert("end", text + "\n", tag)  # ui
        self.log_box.see("end")  # ui
        self.log_box.config(state="disabled")  # ui

    def start_server(self):  # ui
        try:  # ui
            port = int(self.port_entry.get())  # ui
            self.server.start(port)  # ui
        except ValueError:  # ui
            messagebox.showerror("Error", "The port must be a number.")  # ui
            return  # ui
        except OSError as error:  # ui
            messagebox.showerror("Error", f"Could not start the server:\n{error}")  # ui
            return  # ui
        self.start_button.config(state="disabled", text="Running", bg=INPUT)  # ui
        self.port_entry.config(state="disabled")  # ui
        self.status_label.config(text=f"●  Running on port {port}", fg=GREEN)  # ui

    def close(self):  # ui
        self.server.stop()  # ui
        self.root.destroy()  # ui


if __name__ == "__main__":
    window = tk.Tk()  # ui
    ServerWindow(window)  # ui
    window.mainloop()  # ui
