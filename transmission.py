import socket
import json
import struct
import threading
import time

# Protocol Constants
HEADER_SIZE = 8 # 8 bytes for payload length
CHUNK_SIZE = 4096

class SecureTransmitter:
    def __init__(self):
        pass

    def send_file(self, host, port, protocol_data):
        """
        Sends encrypted data to the receiver.
        protocol_data dict:
        {
            'encrypted_data': bytes,
            'shape': tuple, 
            'hmac': bytes,
            'iv': bytes (embedded in enc_data usually, but if explicit)
        }
        """
        try:
            # 1. Prepare Metadata Payload
            metadata = {
                'shape': protocol_data['shape'],
                'timestamp': time.time(),
                # Encode bytes to hex for JSON
                'hmac': protocol_data['hmac'].hex(), 
                # Encrypted data is sent separately as binary, not in JSON
            }
            
            json_meta = json.dumps(metadata).encode('utf-8')
            encrypted_bytes = protocol_data['encrypted_data']
            
            # 2. Construct Packet
            # Format: [Total Length (8 bytes)] [JSON Metadata Length (4 bytes)] [JSON Metadata] [Binary Data]
            # Actually, User Prompt Suggestion: 
            # 1. Header (fixed 8 bytes length indicator) -> This likely refers to TOTAL packet length or Payload length.
            # 2. JSON Metadata
            # 3. Binary Data
            
            # Let's do:
            # [JSON Len (4 bytes)] [JSON] [Binary Data]
            # Receiver reads 4 bytes -> reads JSON -> extracts info -> reads Binary
            
            json_len = len(json_meta)
            packet = struct.pack('>I', json_len) + json_meta + encrypted_bytes
            
            # 3. Connect and Send
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.connect((host, port))
                s.sendall(packet)
                print(f"Sent {len(packet)} bytes to {host}:{port}")
                
            return True, "Transmission Successful"
        except Exception as e:
            print(f"Send failed: {e}")
            return False, str(e)

class SecureReceiver:
    def __init__(self, port, on_receive_callback):
        self.port = port
        self.callback = on_receive_callback
        self.running = False
        self.server_socket = None
        self.thread = None

    def start(self):
        self.running = True
        self.thread = threading.Thread(target=self._listen_loop)
        self.thread.daemon = True
        self.thread.start()

    def stop(self):
        self.running = False
        if self.server_socket:
            self.server_socket.close()

    def _listen_loop(self):
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.bind(('0.0.0.0', int(self.port)))
            self.server_socket.listen(1)
            print(f"Listening on port {self.port}...")
            
            while self.running:
                try:
                    conn, addr = self.server_socket.accept()
                    with conn:
                        print(f"Connected by {addr}")
                        # 1. Read JSON Length (4 bytes)
                        length_bytes = self._recv_all(conn, 4)
                        if not length_bytes: continue
                        
                        json_len = struct.unpack('>I', length_bytes)[0]
                        
                        # 2. Read JSON Metdata
                        json_bytes = self._recv_all(conn, json_len)
                        metadata = json.loads(json_bytes.decode('utf-8'))
                        
                        # 3. Read Binary Data
                        # We read until EOF? Or we should have sent length?
                        # Socket.recv(4096) in loop until empty
                        # A robust way is to include binary length in metadata or header.
                        # But simple read-all works for single file per connection.
                        binary_data = b""
                        while True:
                            chunk = conn.recv(CHUNK_SIZE)
                            if not chunk: break
                            binary_data += chunk
                            
                        # 4. Construct Result
                        result = {
                            'sender': addr,
                            'shape': tuple(metadata['shape']),
                            'timestamp': metadata['timestamp'],
                            'hmac': bytes.fromhex(metadata['hmac']),
                            'encrypted_data': binary_data
                        }
                        
                        # Trigger Callback
                        if self.callback:
                            self.callback(result)
                            
                except socket.timeout:
                    continue
                except Exception as e:
                    print(f"Connection error: {e}")
                    
        except Exception as e:
            print(f"Server error: {e}")
        finally:
            if self.server_socket: self.server_socket.close()

    def _recv_all(self, sock, n):
        data = b''
        while len(data) < n:
            packet = sock.recv(n - len(data))
            if not packet: return None
            data += packet
        return data
