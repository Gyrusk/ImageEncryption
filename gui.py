import tkinter as tk
from tkinter import filedialog, messagebox, ttk, simpledialog
from PIL import Image, ImageTk
import os
import threading
import time
from process_flow import HybridEncryptor
from analysis import Analyzer, ExecutionTimer
from transmission import SecureTransmitter, SecureReceiver
from key_exchange import DiffieHellmanConfig
import utils
import socket

# Theme Colors
BG_COLOR = "#0D0D0D"
HEADER_BG = "#0B3D91" 
ACCENT_COLOR = "#00BFFF"
TEXT_COLOR = "#E0FFFF" # Light Cyan
PANEL_BG = "#1A1A1A"
SUCCESS_COLOR = "#00FF7F"
ERROR_COLOR = "#FF4500"

class AESChaosGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("AESCryptChaos - Secure Hybrid Transmission System")
        self.root.geometry("1200x850")
        self.root.configure(bg=BG_COLOR)
        
        # Logic Modules
        self.encryptor = HybridEncryptor()
        self.transmitter = SecureTransmitter()
        self.receiver = None
        self.dh = DiffieHellmanConfig()
        
        # Data State
        self.current_image_path = None
        self.encrypted_data_dict = None # Stores {data, iv, shape, etc}
        self.received_data_packet = None
        self.decrypted_vis_path = None
        self.use_shared_secret = False
        
        self.setup_styles()
        self.setup_ui()
        
    def setup_styles(self):
        style = ttk.Style()
        style.theme_use('clam')
        style.configure("TNotebook", background=BG_COLOR, borderwidth=0)
        style.configure("TNotebook.Tab", background=HEADER_BG, foreground=TEXT_COLOR, padding=[20, 10], font=("Helvetica", 12))
        style.map("TNotebook.Tab", background=[("selected", ACCENT_COLOR)], foreground=[("selected", BG_COLOR)])
        
        style.configure("TFrame", background=BG_COLOR)
        style.configure("TLabelframe", background=BG_COLOR, foreground=ACCENT_COLOR)
        style.configure("TLabelframe.Label", background=BG_COLOR, foreground=ACCENT_COLOR, font=("Orbitron", 12))

    def setup_ui(self):
        # Header
        header = tk.Frame(self.root, bg=HEADER_BG, height=80)
        header.pack(fill=tk.X, side=tk.TOP)
        tk.Label(header, text="AESCryptChaos", font=("Orbitron", 28, "bold"), bg=HEADER_BG, fg=ACCENT_COLOR).pack(pady=(10,0))
        tk.Label(header, text="Hybrid Encryption | Secure Transmission | Diffie-Hellman Key Exchange", font=("Helvetica", 10), bg=HEADER_BG, fg="white").pack(pady=(0,10))
        
        # Notebook (Tabs)
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
        
        # Tab 1: Key Exchange (First, as users need keys first)
        self.tab_keys = tk.Frame(self.notebook, bg=BG_COLOR)
        self.notebook.add(self.tab_keys, text="  1. Secure Key Exchange  ")
        self.setup_key_tab()
        
        # Tab 2: Local Encryption
        self.tab_local = tk.Frame(self.notebook, bg=BG_COLOR)
        self.notebook.add(self.tab_local, text="  2. Local Encryption Analysis  ")
        self.setup_local_tab()
        
        # Tab 3: Secure Transmission
        self.tab_network = tk.Frame(self.notebook, bg=BG_COLOR)
        self.notebook.add(self.tab_network, text="  3. Secure Image Transmission  ")
        self.setup_network_tab()
        
        # Status Bar
        self.status_var = tk.StringVar(value="System Ready")
        status_bar = tk.Label(self.root, textvariable=self.status_var, bg=PANEL_BG, fg=TEXT_COLOR, font=("Consolas", 10), anchor="w", padx=10)
        status_bar.pack(fill=tk.X, side=tk.BOTTOM)

    # --- Key Exchange Tab ---
    def setup_key_tab(self):
        self.tab_keys.columnconfigure(0, weight=1)
        self.tab_keys.columnconfigure(1, weight=1)
        
        # My Keys Frame
        f1 = ttk.LabelFrame(self.tab_keys, text=" STEP 1: MY IDENTITY ")
        f1.grid(row=0, column=0, padx=20, pady=20, sticky="nsew")
        
        tk.Button(f1, text="GENERATE KEYS", command=self.generate_dh_keys, bg=ACCENT_COLOR, fg=BG_COLOR, font=("bold")).pack(pady=20)
        tk.Label(f1, text="My Public Key:", bg=BG_COLOR, fg="white").pack()
        self.txt_my_pub = tk.Text(f1, height=4, width=40, bg=PANEL_BG, fg=SUCCESS_COLOR)
        self.txt_my_pub.pack(pady=5, padx=10)
        
        # Partner Keys Frame
        f2 = ttk.LabelFrame(self.tab_keys, text=" STEP 2: PARTNER IDENTITY ")
        f2.grid(row=0, column=1, padx=20, pady=20, sticky="nsew")
        
        tk.Label(f2, text="Enter Partner's Public Key:", bg=BG_COLOR, fg="white").pack(pady=(20, 5))
        self.txt_other_pub = tk.Text(f2, height=4, width=40, bg="white", fg="black")
        self.txt_other_pub.pack(pady=5, padx=10)
        
        tk.Button(f2, text="COMPUTE SHARED SECRET", command=self.compute_shared_secret, bg=ACCENT_COLOR, fg=BG_COLOR, font=("bold")).pack(pady=15)
        
        # Status
        f3 = tk.Frame(self.tab_keys, bg=BG_COLOR)
        f3.grid(row=1, column=0, columnspan=2, pady=20)
        
        self.lbl_dh_status = tk.Label(f3, text="No Shared Secret Established", font=("Helvetica", 16), bg=BG_COLOR, fg="gray")
        self.lbl_dh_status.pack()
        self.lbl_dh_hash = tk.Label(f3, text="", font=("Consolas", 10), bg=BG_COLOR, fg="gray")
        self.lbl_dh_hash.pack()
        
        # Checkbox to enforce usage
        self.chk_use_dh_var = tk.BooleanVar(value=False)
        chk = tk.Checkbutton(f3, text="Global: Use Derived Shared Keys for Encryption/Decryption", 
                             variable=self.chk_use_dh_var, bg=BG_COLOR, fg=ACCENT_COLOR, selectcolor=BG_COLOR, 
                             font=("bold"), command=self.toggle_dh_usage)
        chk.pack(pady=10)

    def generate_dh_keys(self):
        pub = self.dh.generate_keys()
        self.txt_my_pub.delete("1.0", tk.END)
        self.txt_my_pub.insert(tk.END, str(pub))
        self.status_var.set("Keys Generated. Share Public Key with partner.")

    def compute_shared_secret(self):
        try:
            other_pub_str = self.txt_other_pub.get("1.0", tk.END).strip()
            if not other_pub_str:
                messagebox.showerror("Error", "Please enter Partner's Public Key")
                return
                
            other_pub = int(other_pub_str)
            self.dh.compute_shared_secret(other_pub)
            
            # Derive and update
            x0, y0 = self.dh.derive_chaos_params()
            self.encryptor.update_params(x0, y0)
            
            fingerprint = self.dh.get_shared_secret_hash_hex()[:16]
            self.lbl_dh_status.config(text="✅ Secure Connection Established", fg=SUCCESS_COLOR)
            self.lbl_dh_hash.config(text=f"Secret Fingerprint: {fingerprint}...")
            
            # Auto-enable usage
            self.chk_use_dh_var.set(True)
            self.toggle_dh_usage()
            
            messagebox.showinfo("Success", f"Shared Secret Computed!\n\nDerived Chaotic Keys:\nx0: {x0:.8f}\ny0: {y0:.8f}")
            
        except Exception as e:
            messagebox.showerror("Error", f"Computation Failed: {e}")

    def toggle_dh_usage(self):
        self.use_shared_secret = self.chk_use_dh_var.get()
        if self.use_shared_secret:
             if not self.dh.shared_secret:
                 messagebox.showwarning("Warning", "No shared secret computed yet!")
                 self.chk_use_dh_var.set(False)
                 self.use_shared_secret = False
             else:
                 # Ensure params are set
                 x0, y0 = self.dh.derive_chaos_params()
                 self.encryptor.update_params(x0, y0)
                 self.status_var.set("Using Shared Secret Keys.")
        else:
             # Reset to defaults? Or keep last?
             # Let's reset to defaults to be safe/clear
             self.encryptor.update_params(0.1, 0.1) 
             self.status_var.set("Using Default/Manual Keys.")

    # --- Local Tab Logic ---
    def setup_local_tab(self):
        # Grid layout
        self.tab_local.columnconfigure(0, weight=1)
        self.tab_local.columnconfigure(1, weight=1)
        self.tab_local.columnconfigure(2, weight=1)
        
        # Image Panels
        self.frm_orig = self.create_img_panel(self.tab_local, "Original Source", 0)
        self.frm_enc = self.create_img_panel(self.tab_local, "Encrypted / Cipher", 1)
        self.frm_dec = self.create_img_panel(self.tab_local, "Recovered Image", 2)
        
        # Controls (Bottom)
        ctrl_frame = tk.Frame(self.tab_local, bg=BG_COLOR)
        ctrl_frame.grid(row=2, column=0, columnspan=3, pady=20)
        
        self.btn_load = self.create_btn(ctrl_frame, "LOAD IMAGE", self.load_image_local)
        self.btn_enc_local = self.create_btn(ctrl_frame, "ENCRYPT", self.run_local_encryption, state=tk.DISABLED)
        self.btn_dec_local = self.create_btn(ctrl_frame, "DECRYPT", self.run_local_decryption, state=tk.DISABLED)
        
        self.btn_load.pack(side=tk.LEFT, padx=10)
        self.btn_enc_local.pack(side=tk.LEFT, padx=10)
        self.btn_dec_local.pack(side=tk.LEFT, padx=10)
        
        # Metrics
        self.lbl_local_metrics = tk.Label(self.tab_local, text="", bg=BG_COLOR, fg=ACCENT_COLOR, font=("Consolas", 11), justify=tk.LEFT)
        self.lbl_local_metrics.grid(row=3, column=0, columnspan=3, pady=10)

    def setup_network_tab(self):
        # Split into Sender (Left) and Receiver (Right)
        self.tab_network.columnconfigure(0, weight=1)
        self.tab_network.columnconfigure(1, weight=1)
        
        # --- Sender Section ---
        sender_frame = ttk.LabelFrame(self.tab_network, text=" SENDER MODE ")
        sender_frame.grid(row=0, column=0, padx=10, pady=10, sticky="nsew")
        
        tk.Label(sender_frame, text="Step 1: Select Image", bg=BG_COLOR, fg="white").pack(pady=5)
        tk.Button(sender_frame, text="Load Image to Send", command=self.load_image_sender, bg=PANEL_BG, fg=TEXT_COLOR).pack(pady=5)
        self.lbl_sender_img = tk.Label(sender_frame, text="No Image", bg=BG_COLOR, fg="gray")
        self.lbl_sender_img.pack()
        
        tk.Label(sender_frame, text="Destination IP:", bg=BG_COLOR, fg="white").pack(pady=(20, 5))
        self.entry_ip = tk.Entry(sender_frame, font=("Consolas", 12))
        self.entry_ip.insert(0, "127.0.0.1")
        self.entry_ip.pack()
        
        tk.Label(sender_frame, text="Port:", bg=BG_COLOR, fg="white").pack(pady=5)
        self.entry_port_send = tk.Entry(sender_frame, font=("Consolas", 12))
        self.entry_port_send.insert(0, "5000")
        self.entry_port_send.pack()
        
        tk.Label(sender_frame, text="Step 2: Secure Transmission", bg=BG_COLOR, fg="white").pack(pady=(20, 5))
        self.btn_send = self.create_btn(sender_frame, "ENCRYPT & SEND", self.encrypt_and_send, state=tk.DISABLED)
        self.btn_send.pack(pady=10)
        
        # --- Receiver Section ---
        receiver_frame = ttk.LabelFrame(self.tab_network, text=" RECEIVER MODE ")
        receiver_frame.grid(row=0, column=1, padx=10, pady=10, sticky="nsew")
        
        tk.Label(receiver_frame, text="Listening Port:", bg=BG_COLOR, fg="white").pack(pady=5)
        self.entry_port_recv = tk.Entry(receiver_frame, font=("Consolas", 12))
        self.entry_port_recv.insert(0, "5000")
        self.entry_port_recv.pack()
        
        self.btn_listen = self.create_btn(receiver_frame, "START LISTENING", self.start_listening)
        self.btn_listen.pack(pady=10)
        
        self.lbl_conn_status = tk.Label(receiver_frame, text="⚫ Disconnected", font=("Helvetica", 14), bg=BG_COLOR, fg="gray")
        self.lbl_conn_status.pack(pady=20)
        
        # Received Image Display (Preview)
        self.canvas_recv = tk.Canvas(receiver_frame, bg="black", height=200)
        self.canvas_recv.pack(fill=tk.X, padx=20)
        
        self.btn_recv_decrypt = self.create_btn(receiver_frame, "DECRYPT RECEIVED", self.recv_decrypt, state=tk.DISABLED)
        self.btn_recv_decrypt.pack(pady=20)

    # --- Helpers ---
    def create_btn(self, parent, text, cmd, state=tk.NORMAL):
        return tk.Button(parent, text=text, command=cmd, font=("Helvetica", 10, "bold"), 
                         bg=ACCENT_COLOR, fg=BG_COLOR, activebackground=HEADER_BG, relief=tk.FLAT, padx=15, pady=8, state=state)

    def create_img_panel(self, parent, title, col):
        frame = tk.Frame(parent, bg=PANEL_BG, bd=2, relief=tk.RIDGE)
        frame.grid(row=0, column=col, padx=10, sticky="nsew")
        tk.Label(frame, text=title, font=("Helvetica", 12, "bold"), bg=PANEL_BG, fg=TEXT_COLOR).pack(pady=5)
        canvas = tk.Canvas(frame, bg="black", height=300)
        canvas.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        # Store ref
        if col == 0: self.cv_orig = canvas
        elif col == 1: self.cv_enc = canvas
        elif col == 2: self.cv_dec = canvas
        return frame

    def display_img(self, canvas, path=None, data=None):
        try:
            if path:
                pil = Image.open(path)
            elif data is not None:
                pil = Image.fromarray(data)
            else:
                return
            
            w, h = 350, 300
            pil.thumbnail((w, h))
            tk_img = ImageTk.PhotoImage(pil)
            canvas.image = tk_img
            canvas.delete("all")
            canvas.create_image(w//2, h//2, image=tk_img, anchor=tk.CENTER)
        except Exception as e:
            print(f"Disp err: {e}")

    # --- Local Tab Logic ---
    def load_image_local(self):
        path = filedialog.askopenfilename()
        if path:
            self.current_image_path = path
            self.display_img(self.cv_orig, path=path)
            # Reset UI States
            self.btn_enc_local.config(state=tk.NORMAL)
            self.btn_dec_local.config(state=tk.DISABLED) # Disable Decrypt until Encrypted
            self.status_var.set(f"Loaded: {os.path.basename(path)}")
            # Clear previous results
            self.cv_enc.delete("all")
            self.cv_dec.delete("all")
            self.lbl_local_metrics.config(text="")
            self.encrypted_data_dict = None

    def run_local_encryption(self):
        # Disable buttons during processing
        self.btn_enc_local.config(state=tk.DISABLED)
        self.btn_dec_local.config(state=tk.DISABLED)
        self.status_var.set("Encrypting...")
        self.root.update()
        
        # Run in thread
        threading.Thread(target=self._local_enc_thread, daemon=True).start()

    def _local_enc_thread(self):
        try:
            out_dir = 'photos' # Use the photos directory
            if not os.path.exists(out_dir): os.makedirs(out_dir)
            
            # Use encryptor to write files
            res = self.encryptor.encrypt_image(self.current_image_path, out_dir, return_dict=True)
            
            self.encrypted_data_dict = res
            self.root.after(0, self._on_local_enc_done)
        except Exception as e:
            self.root.after(0, lambda: messagebox.showerror("Error", str(e)))
            self.root.after(0, lambda: self.btn_enc_local.config(state=tk.NORMAL))

    def _on_local_enc_done(self):
        # Enable Decrypt Button ONLY after successful encryption
        if self.encrypted_data_dict:
            self.display_img(self.cv_enc, path=self.encrypted_data_dict['visualization_path'])
            self.btn_dec_local.config(state=tk.NORMAL) # ENABLE DECRYPT
            self.btn_enc_local.config(state=tk.NORMAL)
            self.status_var.set("Encryption Complete.")
            
            # Metrics
            threading.Thread(target=self._run_metrics, daemon=True).start()

    def _run_metrics(self):
        try:
            orig = utils.load_image(self.current_image_path)
            enc = utils.load_image(self.encrypted_data_dict['visualization_path'])
            res = Analyzer.run_full_analysis(orig, enc, None)
            
            txt = f"Entropy: {res['Encrypted Entropy']:.4f}\nCorr: {res['Encrypted Correlation']:.4f}\nNPCR: {res.get('NPCR (vs Orig)', 0):.2f}%"
            self.root.after(0, lambda: self.lbl_local_metrics.config(text=txt))
        except Exception as e:
            print(f"Metrics error: {e}")

    def run_local_decryption(self):
        if not self.encrypted_data_dict:
            messagebox.showwarning("Logic Error", "No encrypted data to decrypt!")
            return
            
        self.btn_dec_local.config(state=tk.DISABLED)
        self.status_var.set("Decrypting...")
        
        threading.Thread(target=self._local_dec_thread, daemon=True).start()

    def _local_dec_thread(self):
        try:
            # We need to use decrypt_image passing the file path or buf
            # We have file path in dict
            fpath = self.encrypted_data_dict['file_path']
            shape = self.encrypted_data_dict['shape']
            key = self.encrypted_data_dict['aes_key']
            
            # Save restored image to photos dir
            base = os.path.basename(fpath).replace("_encrypted.bin", "_restored.png")
            out_path = os.path.join(os.path.dirname(fpath), base)
            
            self.encryptor.decrypt_image(fpath, out_path, shape, key, is_memory=False)
            
            # Use a helper to update UI to avoid lambda binding issues or race conditions
            self.root.after(0, self._on_local_dec_done, out_path)
            
        except Exception as e:
            self.root.after(0, lambda: messagebox.showerror("Error", str(e)))
            self.root.after(0, lambda: self.btn_dec_local.config(state=tk.NORMAL))

    def _on_local_dec_done(self, out_path):
        self.display_img(self.cv_dec, path=out_path)
        self.btn_dec_local.config(state=tk.NORMAL)
        self.status_var.set("Decryption Successful.")

    # --- Network Tab Logic ---
    def load_image_sender(self):
        path = filedialog.askopenfilename()
        if path:
            self.current_network_path = path
            self.lbl_sender_img.config(text=os.path.basename(path), fg=ACCENT_COLOR)
            self.btn_send.config(state=tk.NORMAL)

    def encrypt_and_send(self):
        ip = self.entry_ip.get()
        port = int(self.entry_port_send.get())
        
        self.btn_send.config(state=tk.DISABLED)
        self.status_var.set("Encrypting for transmission...")
        self.root.update()
        
        threading.Thread(target=self._send_thread, args=(ip, port), daemon=True).start()

    def _send_thread(self, ip, port):
        try:
            # 1. Encrypt (In-Memory)
            res = self.encryptor.encrypt_image(self.current_network_path, return_dict=True)
            
            # 2. Send
            self.root.after(0, lambda: self.status_var.set(f"Sending to {ip}:{port}..."))
            success, msg = self.transmitter.send_file(ip, port, res)
            
            self.root.after(0, lambda: self._on_send_complete(success, msg))
        except Exception as e:
            print(e)
            self.root.after(0, lambda: self._on_send_complete(False, str(e)))

    def _on_send_complete(self, success, msg):
        self.btn_send.config(state=tk.NORMAL)
        if success:
            messagebox.showinfo("Success", "Files sent successfully!")
            self.status_var.set("Transmission Complete")
        else:
            messagebox.showerror("Transmission Failed", msg)
            self.status_var.set("Transmission Failed")

    def start_listening(self):
        port = int(self.entry_port_recv.get())
        if self.receiver: self.receiver.stop()
        
        # Reset Receiver State
        self.received_data_packet = None
        self.btn_recv_decrypt.config(state=tk.DISABLED)
        self.canvas_recv.delete("all")
        
        self.receiver = SecureReceiver(port, self._on_packet_received)
        self.receiver.start()
        
        self.btn_listen.config(state=tk.DISABLED, text="LISTENING...")
        self.lbl_conn_status.config(text="🔵 Listening...", fg=ACCENT_COLOR)

    def _on_packet_received(self, data_packet):
        # Callback on thread
        self.received_data_packet = data_packet
        # Validate integrity
        
        # Verify HMAC
        is_valid = self.encryptor.verify_hmac(data_packet['encrypted_data'], data_packet['hmac'])
        
        self.root.after(0, lambda: self._handle_receive_ui(is_valid))

    def _handle_receive_ui(self, is_valid):
        # Reset listening button (optional, or keep listening? usually keep listening for next)
        # But let's allow user to restart listener if they want
        # self.btn_listen.config(state=tk.NORMAL, text="START LISTENING") 
        
        if is_valid:
            self.lbl_conn_status.config(text="🟢 Data Received & Verified", fg=SUCCESS_COLOR)
            self.btn_recv_decrypt.config(state=tk.NORMAL) # ENABLE DECRYPT
            messagebox.showinfo("Secure Receiver", "Encrypted Image Received!\nHMAC Verified: INTEGRITY OK.")
        else:
            self.lbl_conn_status.config(text="🔴 Integrity Check FAILED", fg=ERROR_COLOR)
            self.btn_recv_decrypt.config(state=tk.DISABLED) # DISABLE DECRYPT
            self.received_data_packet = None # Discard bad data
            messagebox.showwarning("Security Alert", "HMAC Mismatch! The data may have been tampered with.")

    def recv_decrypt(self):
        if not self.received_data_packet: return

        # Ask for keys if NOT using shared secret
        x0, y0 = 0.1, 0.1 # defaults
        
        if self.use_shared_secret and self.dh.shared_secret:
             # Already set in encryptor via toggle logic, but let's confirm
             # Since 'encryptor' is 'self.encryptor', just re-using it.
             # However, we need a 'Receiver' encryptor instance logic if we want to simulate separate parties in one app.
             # But here, we assume 'Self' changes role from Sender to Receiver.
             # So self.encryptor is THE engine.
             pass
        else:
            d = simpledialog.askstring("Decryption Key", "Enter x0, y0 (comma separated):", parent=self.root)
            if not d: return
            try:
                x0_s, y0_s = d.split(',')
                x0 = float(x0_s.strip())
                y0 = float(y0_s.strip())
                # Update manually
                self.encryptor.update_params(x0, y0)
            except:
                messagebox.showerror("Error", "Invalid Format")
                return

        try:
            self.status_var.set("Decrypting...")
            self.btn_recv_decrypt.config(state=tk.DISABLED)
            self.root.update()
            
            # Run in thread
            threading.Thread(target=self._recv_dec_thread, args=(self.encryptor,), daemon=True).start()
            
        except Exception as e:
            self.status_var.set("Decryption Failed")
            messagebox.showerror("Error", f"Invalid Keys: {e}")

    def _recv_dec_thread(self, core):
        try:
            out_path = "photos/received_restored.png"
            if not os.path.exists("photos"): os.makedirs("photos")
            
            # Use 'core' (which is self.encryptor)
            core.decrypt_image(self.received_data_packet['encrypted_data'], out_path, 
                                    self.received_data_packet['shape'], aes_key=None, is_memory=True)
            
            self.root.after(0, self._on_recv_dec_done, out_path)
            
        except Exception as e:
            self.root.after(0, lambda: messagebox.showerror("Error", f"Decryption Failed: {e}"))
            self.root.after(0, lambda: self.btn_recv_decrypt.config(state=tk.NORMAL))

    def _on_recv_dec_done(self, out_path):
        self.display_img(self.canvas_recv, path=out_path)
        self.status_var.set("Decryption Successful")
        messagebox.showinfo("Success", "Image Decrypted Successfully!")
        self.btn_recv_decrypt.config(state=tk.NORMAL)

if __name__ == "__main__":
    root = tk.Tk()
    app = AESChaosGUI(root)
    root.mainloop()
