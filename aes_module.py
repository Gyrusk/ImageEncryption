from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
import hashlib

class AESEngine:
    def __init__(self):
        self.block_size = AES.block_size

    def generate_key_from_chaos(self, chaos_sequence):
        """
        Generates a 128-bit AES key from a chaotic sequence.
        Uses SHA-256 hashing to strengthen the key.
        """
        # Convert chaotic sequence (float64 array) to bytes
        chaos_bytes = chaos_sequence.tobytes()
        
        # SHA-256 hash
        sha256 = hashlib.sha256()
        sha256.update(chaos_bytes)
        
        # Take first 16 bytes for AES-128 (128 bits)
        key = sha256.digest()[:16]
        return key

    def encrypt(self, data_bytes, key):
        """
        Encrypts data using AES-128 CBC mode.
        """
        iv = get_random_bytes(self.block_size)
        cipher = AES.new(key, AES.MODE_CBC, iv)
        padded_data = pad(data_bytes, self.block_size)
        encrypted_data = cipher.encrypt(padded_data)
        return iv + encrypted_data

    def decrypt(self, encrypted_data_with_iv, key):
        """
        Decrypts data using AES-128 CBC mode.
        """
        iv = encrypted_data_with_iv[:self.block_size]
        encrypted_data = encrypted_data_with_iv[self.block_size:]
        cipher = AES.new(key, AES.MODE_CBC, iv)
        padded_data = cipher.decrypt(encrypted_data)
        try:
            data = unpad(padded_data, self.block_size)
            return data
        except ValueError:
            raise ValueError("Padding error or incorrect key during decryption")
