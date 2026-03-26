import time
import threading
import numpy as np
from transmission import SecureTransmitter, SecureReceiver
from process_flow import HybridEncryptor
import utils
import os

def run_test():
    # Setup
    HOST = '127.0.0.1'
    PORT = 9999
    TEST_IMG = 'photos/test_gen.png'
    
    # Ensure photos directory exists
    if not os.path.exists('photos'):
        os.makedirs('photos')
    
    # Generate Test Image
    img = np.random.randint(0, 255, (200, 200, 3), dtype=np.uint8)
    utils.save_image(img, TEST_IMG)
    
    # Shared Keys for Test
    X0, Y0 = 0.1, 0.1
    
    # Event to sync
    received_event = threading.Event()
    received_storage = {}

    def on_receive(data_dict):
        print("[Receiver] Packet Received!")
        received_storage['data'] = data_dict
        received_event.set()

    # 1. Start Receiver
    print("[System] Starting Receiver...")
    receiver = SecureReceiver(PORT, on_receive)
    receiver.start()
    time.sleep(1) 

    # 2. Sender: Encrypt & Send
    print("[System] Starting Sender...")
    tr = SecureTransmitter()
    core = HybridEncryptor(X0, Y0)
    
    # Encrypt
    print("[Sender] Encrypting...")
    enc_data = core.encrypt_image(TEST_IMG, return_dict=True)
    
    # Send
    print("[Sender] Sending...")
    success, msg = tr.send_file(HOST, PORT, enc_data)
    print(f"[Sender] Status: {msg}")
    
    # 3. Wait for Receive
    print("[System] Waiting for delivery...")
    if received_event.wait(timeout=5):
        print("[System] Delivery Confirmed.")
        
        # 4. Receiver Steps: Validations
        pkt = received_storage['data']
        
        # HMAC Check
        print("[Receiver] Verifying HMAC...")
        is_valid = core.verify_hmac(pkt['encrypted_data'], pkt['hmac'])
        if is_valid:
            print(">>> HMAC VERIFICATION PASSED ✅")
        else:
            print(">>> HMAC VERIFICATION FAILED ❌")
            
        # Decrypt
        print("[Receiver] Decrypting...")
        out_path = "photos/test_received_decrypted.png"
        core.decrypt_image(pkt['encrypted_data'], out_path, pkt['shape'], aes_key=None, is_memory=True)
        
        # Compare
        orig = utils.load_image(TEST_IMG)
        rec = utils.load_image(out_path)
        
        if np.array_equal(orig, rec):
            print(">>> PIXEL MATCH CONFIRMED ✅")
            print(">>> SECURE TRANSMISSION SUCCESSFUL 🚀")
        else:
            diff = np.sum(np.abs(orig.astype(int) - rec.astype(int)))
            print(f">>> DECRYPTION MISMATCH ❌ (Diff: {diff})")
            
    else:
        print(">>> TIMEOUT: No data received ❌")

    receiver.stop()

if __name__ == "__main__":
    run_test()
