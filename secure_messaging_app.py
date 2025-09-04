import tkinter as tk
from tkinter import scrolledtext, messagebox
import socket
import threading
import configparser
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet
import struct
import queue
import time
import sys
import os

class SecureMessagingApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Secure Messaging App")

        # Load configuration
        self.config = configparser.ConfigParser()
        cfg_path = 'config.ini'
        if not os.path.exists(cfg_path):
            messagebox.showerror("Configuration missing", f"{cfg_path} not found.")
            self.root.destroy()
            return
        self.config.read(cfg_path)

        # message queue for thread-safe GUI updates
        self.gui_queue = queue.Queue()

        # Load keys
        self.private_key = None
        self.peer_public_key = None
        self.load_keys()

        # Networking variables
        self.listening_socket = None
        self.connection = None            # active peer socket
        self.connected = False            # True when a peer socket is active
        self.listening = False            # True while listener loop runs
        self.connection_lock = threading.Lock()

        # Create GUI
        self.create_gui()

        # Start listener
        self.start_listening()

        # Start GUI queue processor
        self.root.after(100, self.process_gui_queue)

    def load_keys(self):
        try:
            my_priv_path = self.config['KEYS']['my_private_key']
            peer_pub_path = self.config['KEYS']['peer_public_key']

            with open(my_priv_path, 'rb') as f:
                self.private_key = serialization.load_pem_private_key(
                    f.read(), password=None, backend=default_backend()
                )

            with open(peer_pub_path, 'rb') as f:
                self.peer_public_key = serialization.load_pem_public_key(
                    f.read(), backend=default_backend()
                )
        except Exception as e:
            # Queue the error to GUI
            self.enqueue_message("System", f"Error loading keys: {e}")

    def create_gui(self):
        # Connection frame
        connection_frame = tk.Frame(self.root)
        connection_frame.pack(pady=10)

        self.connect_button = tk.Button(
            connection_frame,
            text="Connect",
            command=self.connect_to_peer,
            width=10
        )
        self.connect_button.pack(side=tk.LEFT, padx=5)

        self.disconnect_button = tk.Button(
            connection_frame,
            text="Disconnect",
            command=self.disconnect,
            state=tk.DISABLED,
            width=10
        )
        self.disconnect_button.pack(side=tk.LEFT, padx=5)

        # Status label
        self.status_label = tk.Label(self.root, text="Status: Disconnected", fg="red")
        self.status_label.pack(pady=5)

        # Message display area
        self.message_display = scrolledtext.ScrolledText(
            self.root,
            width=60,
            height=18,
            state=tk.DISABLED,
            wrap=tk.WORD
        )
        self.message_display.pack(pady=10, padx=10, fill=tk.BOTH, expand=True)

        # Message input frame
        input_frame = tk.Frame(self.root)
        input_frame.pack(pady=10, fill=tk.X, padx=10)

        self.message_input = tk.Entry(input_frame, width=40)
        self.message_input.pack(side=tk.LEFT, padx=5, fill=tk.X, expand=True)
        self.message_input.bind("<Return>", lambda event: self.send_message())

        self.send_button = tk.Button(
            input_frame,
            text="Send",
            command=self.send_message,
            state=tk.DISABLED
        )
        self.send_button.pack(side=tk.LEFT, padx=5)

    # ---- GUI queue helpers ----
    def enqueue_message(self, sender, message):
        self.gui_queue.put((sender, message))

    def process_gui_queue(self):
        try:
            while True:
                sender, message = self.gui_queue.get_nowait()
                self.message_display.config(state=tk.NORMAL)
                self.message_display.insert(tk.END, f"{sender}: {message}\n")
                self.message_display.config(state=tk.DISABLED)
                self.message_display.see(tk.END)
        except queue.Empty:
            pass
        # schedule next run
        self.root.after(100, self.process_gui_queue)

    # ---- Listening logic ----
    def start_listening(self):
        if self.listening:
            return
        port = int(self.config['NETWORK'].get('listening_port', '5000'))
        try:
            self.listening_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.listening_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            # Try to enable keepalive on listen socket as a best-effort
            try:
                self.listening_socket.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            except Exception:
                pass
            self.listening_socket.bind(('0.0.0.0', port))
            self.listening_socket.listen(1)
            self.listening_socket.settimeout(1.0)  # accept timeout to allow clean shutdown
            self.listening = True

            self.enqueue_message("System", f"Listening on port {port}...")
            t = threading.Thread(target=self._listen_loop, daemon=True)
            t.start()
        except Exception as e:
            self.enqueue_message("System", f"Error setting up listener: {e}")

    def _listen_loop(self):
        while self.listening:
            try:
                conn, addr = self.listening_socket.accept()
                # If we're already connected, reject the new connection
                if self.connected:
                    try:
                        conn.close()
                    except:
                        pass
                    continue

                # set some socket options for reliability
                try:
                    conn.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                except Exception:
                    pass
                # no global timeout here; receive thread will set timeouts

                self.connection = conn
                self.connected = True
                self.safe_update_ui_connected_state()
                self.enqueue_message("System", f"Connected to {addr[0]}:{addr[1]}")

                # start receive thread
                r = threading.Thread(target=self.receive_messages, daemon=True)
                r.start()
            except socket.timeout:
                continue
            except OSError:
                # likely listening_socket closed
                break
            except Exception as e:
                self.enqueue_message("System", f"Listener error: {e}")
                time.sleep(0.5)
        # cleanup if we exit loop
        self.listening = False

    # ---- Connect to peer (active) ----
    def connect_to_peer(self):
        if self.connected:
            self.enqueue_message("System", "Already connected.")
            return

        peer_ip = self.config['NETWORK'].get('peer_ip', '').strip()
        peer_port = int(self.config['NETWORK'].get('peer_port', '0'))
        if not peer_ip or not peer_port:
            self.enqueue_message("System", "Peer IP/port not configured.")
            return

        self.enqueue_message("System", f"Attempting to connect to {peer_ip}:{peer_port}...")
        t = threading.Thread(target=self._connect_worker, args=(peer_ip, peer_port), daemon=True)
        t.start()

    def _connect_worker(self, peer_ip, peer_port):
        try:
            conn_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            conn_socket.settimeout(10)  # timeout for connect only
            # set keepalive
            try:
                conn_socket.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            except Exception:
                pass

            conn_socket.connect((peer_ip, peer_port))
            # after connect, remove connect timeout
            conn_socket.settimeout(None)

            with self.connection_lock:
                # if already connected by incoming connection, close this one
                if self.connected:
                    try:
                        conn_socket.close()
                    except:
                        pass
                    self.enqueue_message("System", "Incoming connection already active; new connection closed.")
                    return

                self.connection = conn_socket
                self.connected = True

            self.safe_update_ui_connected_state()
            self.enqueue_message("System", f"Connected to {peer_ip}:{peer_port}")

            # start receive thread
            r = threading.Thread(target=self.receive_messages, daemon=True)
            r.start()

        except Exception as e:
            self.enqueue_message("System", f"Connection failed: {e}")

    # ---- Send/receive and cleanup ----
    def send_message(self):
        if not self.connected or not self.connection:
            self.enqueue_message("System", "Not connected to any peer")
            return

        message = self.message_input.get().strip()
        if not message:
            return

        # run send in background to avoid blocking GUI
        t = threading.Thread(target=self._send_worker, args=(message,), daemon=True)
        t.start()

    def _send_worker(self, message):
        try:
            # Generate AES (Fernet) key for message
            aes_key = Fernet.generate_key()  # urlsafe base64 44 bytes
            fernet = Fernet(aes_key)
            encrypted_message = fernet.encrypt(message.encode())

            # encrypt AES key with peer public key
            if not self.peer_public_key:
                raise RuntimeError("Peer public key not loaded.")

            encrypted_aes_key = self.peer_public_key.encrypt(
                aes_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )

            with self.connection_lock:
                if not self.connected or not self.connection:
                    raise RuntimeError("Connection lost before sending")

                # send lengths then payloads
                self._send_all(struct.pack('>I', len(encrypted_aes_key)))
                self._send_all(encrypted_aes_key)
                self._send_all(struct.pack('>I', len(encrypted_message)))
                self._send_all(encrypted_message)

            # update UI
            self.enqueue_message("You", message)
            # clear entry on main thread
            self.root.after(0, lambda: self.message_input.delete(0, tk.END))

        except Exception as e:
            self.enqueue_message("System", f"Error sending message: {e}")
            self.safe_close_connection()

    def _send_all(self, data: bytes):
        """Send all bytes, raising if socket closed."""
        totalsent = 0
        while totalsent < len(data):
            try:
                sent = self.connection.send(data[totalsent:])
                if sent == 0:
                    raise RuntimeError("socket connection broken")
                totalsent += sent
            except (socket.timeout, BlockingIOError):
                continue

    def receive_messages(self):
        """
        Loop that receives messages from an established connection.
        It uses per-receive timeouts to avoid blocking forever so we can shut down cleanly.
        """
        # set receive timeout so the thread can notice flags periodically
        try:
            self.connection.settimeout(1.0)
        except Exception:
            pass

        while True:
            if not self.connected or not self.connection:
                break
            try:
                # read AES key length
                aes_len_data = self.recv_all(4)
                if aes_len_data is None:
                    break
                aes_len = struct.unpack('>I', aes_len_data)[0]

                encrypted_aes_key = self.recv_all(aes_len)
                if encrypted_aes_key is None:
                    break

                msg_len_data = self.recv_all(4)
                if msg_len_data is None:
                    break
                msg_len = struct.unpack('>I', msg_len_data)[0]

                encrypted_message = self.recv_all(msg_len)
                if encrypted_message is None:
                    break

                # decrypt AES key and message
                aes_key = self.private_key.decrypt(
                    encrypted_aes_key,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None
                    )
                )
                fernet = Fernet(aes_key)
                decrypted_message = fernet.decrypt(encrypted_message).decode()

                self.enqueue_message("Peer", decrypted_message)

            except socket.timeout:
                # just loop back and check connected flag
                continue
            except Exception as e:
                # Only show error if connection was still considered active
                if self.connected:
                    self.enqueue_message("System", f"Error receiving message: {e}")
                break

        # if we exit receive loop, treat as connection closed
        if self.connected:
            self.enqueue_message("System", "Connection closed by peer or error occurred")
        self.safe_close_connection()

    def recv_all(self, length):
        """Receive exactly length bytes or None if connection closed."""
        data = b''
        start_time = time.time()
        while len(data) < length:
            try:
                remaining = length - len(data)
                chunk = self.connection.recv(remaining)
                if not chunk:
                    return None
                data += chunk
            except socket.timeout:
                # allow periodic checks; if connection flag cleared, return None
                if not self.connected:
                    return None
                continue
            except Exception:
                return None
            # small safety: prevent infinite loop (shouldn't happen)
            if time.time() - start_time > 60:
                return None
        return data

    def safe_close_connection(self):
        with self.connection_lock:
            try:
                if self.connection:
                    try:
                        self.connection.shutdown(socket.SHUT_RDWR)
                    except Exception:
                        pass
                    try:
                        self.connection.close()
                    except Exception:
                        pass
                self.connection = None
            finally:
                self.connected = False
                # update UI on main thread
                self.safe_update_ui_connected_state()

    def disconnect(self):
        """
        User-initiated disconnect: close active connection but keep listening socket open.
        """
        self.enqueue_message("System", "Disconnecting...")
        self.safe_close_connection()
        # don't touch listening_socket: keep listener running

    def safe_update_ui_connected_state(self):
        # Ensure UI updates happen on main thread
        def _update():
            if self.connected:
                self.connect_button.config(state=tk.DISABLED)
                self.disconnect_button.config(state=tk.NORMAL)
                self.send_button.config(state=tk.NORMAL)
                self.status_label.config(text="Status: Connected", fg="green")
            else:
                self.connect_button.config(state=tk.NORMAL)
                self.disconnect_button.config(state=tk.DISABLED)
                self.send_button.config(state=tk.DISABLED)
                self.status_label.config(text="Status: Disconnected", fg="red")
        try:
            self.root.after(0, _update)
        except Exception:
            pass

    def on_closing(self):
        # stop listener
        self.listening = False
        try:
            if self.listening_socket:
                try:
                    self.listening_socket.close()
                except:
                    pass
                self.listening_socket = None
        except Exception:
            pass

        # close active connection
        self.safe_close_connection()

        # close window
        try:
            self.root.destroy()
        except Exception:
            pass


if __name__ == "__main__":
    root = tk.Tk()
    app = SecureMessagingApp(root)
    root.protocol("WM_DELETE_WINDOW", app.on_closing)
    root.mainloop()