import numpy as np

class ChaosEngine:
    def __init__(self, x0=0.1, y0=0.1, a=1.4, b=0.3):
        self.x0 = x0
        self.y0 = y0
        self.a = a
        self.b = b

    def henon_map(self, length):
        """
        Generates chaotic sequences x and y using 2D Henon Map.
        x(n+1) = 1 - a * x(n)^2 + y(n)
        y(n+1) = b * x(n)
        """
        x = np.zeros(length, dtype=np.float64)
        y = np.zeros(length, dtype=np.float64)
        
        x[0] = self.x0
        y[0] = self.y0
        
        for i in range(1, length):
            x[i] = 1.0 - self.a * (x[i-1]**2) + y[i-1]
            y[i] = self.b * x[i-1]
            
        return x, y

    def get_permutation_indices(self, length):
        """
        Generates permutation indices by sorting the chaotic x-sequence.
        """
        # Discard first 100 iterations to avoid transient effects (optional but recommended for chaos)
        # For strict matching of length, we generate length + 100 then slice.
        total_len = length + 100
        x, _ = self.henon_map(total_len)
        x_eff = x[100:]
        
        # Argsort gives the indices that would sort the array
        return np.argsort(x_eff)

    def get_diffusion_sequence(self, length):
        """
        Generates a key stream of integers (0-255) for diffusion.
        Uses the y-sequence normalized.
        """
        total_len = length + 100
        _, y = self.henon_map(total_len)
        y_eff = y[100:]
        
        # Normalize to 0-255 integers
        # Using a transformation to extract randomness from float structure
        # (val * 10^5) % 256 is a common technique in chaos crypto papers
        seq = (np.abs(y_eff) * 100000).astype(int) % 256
        return seq.astype(np.uint8)

    def gen_aes_key_source(self, length=32):
        """
        Generates a sequence to be used for AES key generation.
        """
        x, y = self.henon_map(length + 100)
        # Combine x and y for more entropy
        combined = x[100:] + y[100:]
        return combined
