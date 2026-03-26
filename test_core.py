import numpy as np
import os
import time
from process_flow import HybridEncryptor
from analysis import Analyzer
import utils

def test_system():
    # 1. Create a dummy image (100x100 RGB)
    print("Creating dummy image...")
    img = np.random.randint(0, 256, (100, 100, 3), dtype=np.uint8)
    utils.save_image(img, "test_input.png")
    
    # 2. Initialize Encryptor
    encryptor = HybridEncryptor()
    
    # 3. Encrypt
    print("Testing Encryption...")
    start_time = time.time()
    enc_path, vis_path, key, shape = encryptor.encrypt_image("test_input.png", ".")
    enc_time = time.time() - start_time
    print(f"Encryption Time: {enc_time:.4f}s")
    
    # 4. Decrypt
    print("Testing Decryption...")
    start_time = time.time()
    encryptor.decrypt_image(enc_path, "test_decrypted.png", shape, key)
    dec_time = time.time() - start_time
    print(f"Decryption Time: {dec_time:.4f}s")
    
    # 5. Verify
    print("Verifying reconstruction...")
    orig = utils.load_image("test_input.png")
    dec = utils.load_image("test_decrypted.png")
    
    if np.array_equal(orig, dec):
        print("SUCCESS: Decrypted image matches Original exactly!")
    else:
        diff = np.sum(np.abs(orig.astype(int) - dec.astype(int)))
        print(f"FAILURE: Images differ! Total pixel difference: {diff}")

    # 6. Run Analysis
    print("Running Analysis...")
    try:
        # Load encrypted visualization for visual entropy check (or use raw bytes reshaped?)
        # Analysis usually done on the "Encrypted Image" representation.
        # Our vis_path is the one to check.
        enc_img = utils.load_image(vis_path)
        
        results = Analyzer.run_full_analysis(orig, enc_img, ".")
        for k, v in results.items():
            print(f"{k}: {v}")
            
        if results['Encrypted Entropy'] > 7.9:
            print("Entropy check PASSED (>= 7.9)")
        else:
            print(f"Entropy check WARNING ({results['Encrypted Entropy']})")
            
    except Exception as e:
        print(f"Analysis failed: {e}")

if __name__ == "__main__":
    test_system()
