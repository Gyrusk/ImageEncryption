import random
import hashlib
import struct

# Diffie-Hellman Parameters (RFC 3526 - 2048 bit MODP Group is overkill for demo, using smaller safe prime for speed/demo)
# For demo purposes, we use a smaller prime to keep computation instant.
# In production, use standard large primes (e.g. from `cryptography` library).
P = 0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1 # 2048-bit prime (truncated for demo code brevity, standard DH group 14 is better)
# Let's use a standard 1536-bit prime from RFC 3526 (Group 5) or similar, 
# But for python `pow(g, a, p)` to be fast in a GUI thread without lag, we might use a smaller safe prime for this prototype.
# Let's use a 512-bit prime for the prototype to ensure responsiveness.
P_DEMO = int('FCA682CE8E12CABA26EFCCF7110E526DB078B05EDECBCD1EB4A208F3AE1617AE01F35B91A47E6DF63413C5E12ED0899BCD132ACD50D99151BDC43EE737592E17', 16)
G = 2

class DiffieHellmanConfig:
    def __init__(self):
        self.p = P_DEMO
        self.g = G
        self.private_key = None
        self.public_key = None
        self.shared_secret = None
        
    def generate_keys(self):
        """Generates Private and Public Keys."""
        self.private_key = random.SystemRandom().randint(2, self.p - 2)
        self.public_key = pow(self.g, self.private_key, self.p)
        return self.public_key
    
    def compute_shared_secret(self, other_public_key):
        """Computes Shared Secret from other party's public key."""
        if not self.private_key:
             raise ValueError("Private key not generated yet.")
             
        self.shared_secret = pow(other_public_key, self.private_key, self.p)
        return self.shared_secret
        
    def derive_chaos_params(self):
        """
        Derives x0, y0, a, b from the Shared Secret.
        Use SHA-256 hash of secret to get uniform distribution bytes,
        then map to valid Henon Map parameter ranges.
        """
        if not self.shared_secret:
            return None
            
        # 1. Hash the secret
        secret_bytes = str(self.shared_secret).encode('utf-8')
        h = hashlib.sha256(secret_bytes).digest()
        
        # 2. Extract 4 values (for x0, y0, a, b) or just x0, y0
        # We need float values.
        # x0, y0 usually in range (0, 1) or specific chaotic regions.
        # Henon Map classic: x0, y0 can be anything roughly, but kept small.
        # We use struct unpack to get integers then normalize.
        
        # Take first 16 bytes (4 integers)
        ints = struct.unpack('>4I', h[:16])
        
        # Normalize to appropriate ranges
        # x0: [0, 1]
        x0 = (ints[0] / 0xFFFFFFFF) 
        # y0: [0, 1]
        y0 = (ints[1] / 0xFFFFFFFF)
        
        # a, b could be standard 1.4, 0.3 OR derived. 
        # Standard chaotic crypto often fixes a, b and varies x0, y0.
        # Let's keep a=1.4, b=0.3 fixed for stability, or vary slightly?
        # Master Prompt says "derive aes key from chaotic sequence... share chaotic parameters safely".
        # It implies x0, y0 are the secrets.
        
        return x0, y0

    def get_shared_secret_hash_hex(self):
        if not self.shared_secret: return ""
        s = str(self.shared_secret).encode('utf-8')
        return hashlib.sha256(s).hexdigest()
