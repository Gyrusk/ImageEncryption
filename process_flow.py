import numpy as np
import os
from chaos import ChaosEngine
from aes_module import AESEngine
import utils
import hmac
import hashlib
import json

class HybridEncryptor:
    def __init__(self, x0=0.1, y0=0.1, a=1.4, b=0.3):
        self.chaos = ChaosEngine(x0, y0, a, b)
        self.aes = AESEngine()
        # Derive a secret for HMAC from chaotic parameters
        self.hmac_secret = f"{x0}{y0}{a}{b}".encode('utf-8')

    def update_params(self, x0, y0):
        """Updates chaos parameters (e.g., after key exchange)."""
        # Re-init chaos engine
        self.chaos = ChaosEngine(x0, y0, self.chaos.a, self.chaos.b)
        # Update HMAC secret
        self.hmac_secret = f"{x0}{y0}{self.chaos.a}{self.chaos.b}".encode('utf-8')

    def generate_hmac(self, data):
        """Generates HMAC-SHA256 for data integrity."""
        return hmac.new(self.hmac_secret, data, hashlib.sha256).digest()

    def verify_hmac(self, data, received_hmac):
        """Verifies HMAC-SHA256."""
        calc_hmac = self.generate_hmac(data)
        return hmac.compare_digest(calc_hmac, received_hmac)
        
    def encrypt_image(self, image_path, output_dir=None, return_dict=False):
        """
        Full encryption pipeline:
        Image -> Flat Array -> Permutation -> Diffusion -> AES -> File/Dict
        """
        # 1. Load Image
        image_array = utils.load_image(image_path)
        if image_array is None:
            raise ValueError("Failed to load image")
        
        orig_shape = image_array.shape
        flat_data = utils.flatten_image(image_array)
        N = len(flat_data)

        # 2. Chaos Generation
        # Sequence for Permutation
        print("Generating Permutation Indices...")
        perm_indices = self.chaos.get_permutation_indices(N)
        
        # Sequence for Diffusion
        print("Generating Diffusion Sequence...")
        diff_seq = self.chaos.get_diffusion_sequence(N)

        # 3. Permutation Layer
        print("Applying Permutation...")
        permuted_data = flat_data[perm_indices]

        # 4. Diffusion Layer (Forward + Backward)
        print("Applying Diffusion...")
        diffused_data = np.zeros_like(permuted_data)
        
        # Forward
        prev_cipher = 0
        temp_diff = np.zeros_like(permuted_data)
        for i in range(N):
            temp_diff[i] = permuted_data[i] ^ diff_seq[i] ^ prev_cipher
            prev_cipher = temp_diff[i]
            
        # Backward
        # C_final(i) = Temp(i) ^ K(i) ^ C_final(i+1)
        # We iterate backwards from N-1 down to 0
        diffused_data = np.zeros_like(temp_diff)
        next_cipher = 0
        for i in range(N-1, -1, -1):
            diffused_data[i] = temp_diff[i] ^ diff_seq[i] ^ next_cipher
            next_cipher = diffused_data[i]

        # 5. Dynamic AES Key Generation
        print("Generating AES Key...")
        # Use a separate/extended chaotic sequence for the key to avoid correlation with diffusion map
        key_source = self.chaos.gen_aes_key_source(1000) # Get enough entropy
        aes_key = self.aes.generate_key_from_chaos(key_source)

        # 6. AES Encryption
        print("Applying AES Encryption...")
        # Convert to bytes
        diffused_bytes = diffused_data.tobytes()
        encrypted_bytes = self.aes.encrypt(diffused_bytes, aes_key)

        # 7. HMAC Generation
        hmac_val = self.generate_hmac(encrypted_bytes)

        # 8. Output Handling
        # If output_dir is provided, save files (Classic Mode)
        enc_file_path = None
        vis_path = None
        
        if output_dir:
            base_name = os.path.basename(image_path)
            name, ext = os.path.splitext(base_name)
            
            # Save Raw Encrypted Data
            enc_file_path = os.path.join(output_dir, f"{name}_encrypted.bin")
            with open(enc_file_path, 'wb') as f:
                f.write(encrypted_bytes)
                
            # Create a display version
            disp_arr = np.zeros(N, dtype=np.uint8)
            vis_len = min(N, len(encrypted_bytes))
            disp_arr[:vis_len] = np.frombuffer(encrypted_bytes[:vis_len], dtype=np.uint8)
            disp_img = utils.reshape_image(disp_arr, orig_shape)
            vis_path = os.path.join(output_dir, f"{name}_encrypted_view.png")
            utils.save_image(disp_img, vis_path)

        if return_dict:
             return {
                 'encrypted_data': encrypted_bytes,
                 'shape': orig_shape,
                 'hmac': hmac_val,
                 'aes_key': aes_key, # In a real system, this wouldn't be returned plainly, but for simulation we need it or derived it. 
                                     # Actually, receiver derives key from x0, y0. 
                                     # But if we used a random key component, we need to pass it? 
                                     # Our logic: key derived from chaos. Receiver needs chaos params.
                 'visualization_path': vis_path,
                 'file_path': enc_file_path
             }

        return enc_file_path, vis_path, aes_key, orig_shape

    def decrypt_image(self, source, output_path, shape=None, aes_key=None, is_memory=False):
        """
        Reverse pipeline:
        File/Memory -> AES Decrypt -> Reverse Diffusion -> Reverse Permutation -> Image
        """
        # 1. Load Encrypted Bytes
        encrypted_bytes = None
        if is_memory:
            encrypted_bytes = source
        else:
            with open(source, 'rb') as f:
                encrypted_bytes = f.read()
            
        N = shape[0] * shape[1] * shape[2]

        # 2. Re-generate Keys (Symmetric)
        # ideally passed or regenerated from same x0,y0
        print("Regenerating Chaos Sequences...")
        perm_indices = self.chaos.get_permutation_indices(N)
        diff_seq = self.chaos.get_diffusion_sequence(N)
        
        # If AES Key is not provided, we assume it's same session or managed externally. 
        # correct design: regenerate aes_key from chaos source using same params.
        if aes_key is None:
             key_source = self.chaos.gen_aes_key_source(1000)
             aes_key = self.aes.generate_key_from_chaos(key_source)

        # 3. AES Decryption
        print("Decrypting AES...")
        try:
            decrypted_bytes = self.aes.decrypt(encrypted_bytes, aes_key)
        except ValueError as e:
            print(f"Decryption failed: {e}")
            return False

        # Convert back to numpy array
        diffused_data = np.frombuffer(decrypted_bytes, dtype=np.uint8)
        
        if len(diffused_data) != N:
            print(f"Warning: Decrypted data length {len(diffused_data)} matches expected {N}?")
            # It should match exactly if padding handled correctly by AESEngine

        # 4. Reverse Diffusion (Reverse Backward + Reverse Forward)
        print("Reversing Diffusion...")
        temp_diff = np.zeros_like(diffused_data)
        
        # Reverse Backward
        # Forward Backward was: C(i) = T(i) ^ K(i) ^ C(i+1)
        # Reverse: T(i) = C(i) ^ K(i) ^ C(i+1)
        next_cipher = 0
        for i in range(N-1, -1, -1):
            current_val = diffused_data[i]
            temp_diff[i] = current_val ^ diff_seq[i] ^ next_cipher
            next_cipher = current_val

        # Reverse Forward
        # Forward was: T(i) = P(i) ^ K(i) ^ T(i-1)
        # Reverse: P(i) = T(i) ^ K(i) ^ T(i-1)
        
        permuted_data = np.zeros_like(temp_diff)
        prev_cipher = 0
        for i in range(N):
            current_val = temp_diff[i]
            permuted_data[i] = current_val ^ diff_seq[i] ^ prev_cipher
            prev_cipher = current_val

        # 5. Reverse Permutation
        print("Reversing Permutation...")
        # permuted_data[i] came from flat_data[perm_indices[i]]
        # So flat_data[p] = permuted_data[i] where p = perm_indices[i]
        
        restored_data = np.zeros_like(permuted_data)
        restored_data[perm_indices] = permuted_data

        # 6. Save Image
        print("Reconstructing Image...")
        restored_img = utils.reshape_image(restored_data, shape)
        utils.save_image(restored_img, output_path)
        
        return True
