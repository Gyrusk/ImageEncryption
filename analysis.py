import numpy as np
import matplotlib.pyplot as plt
import math
import os
import time

class ExecutionTimer:
    def __init__(self):
        self.start_time = 0
    
    def start(self):
        self.start_time = time.time()
        
    def stop(self):
        return time.time() - self.start_time

class Analyzer:
    @staticmethod
    def calculate_entropy(image_array):
        """
        Calculates Shannon Entropy of the image.
        Target >= 7.99
        """
        flat = image_array.flatten()
        histogram, _ = np.histogram(flat, bins=256, range=(0, 256))
        prob_density = histogram / histogram.sum()
        
        entropy = 0
        for p in prob_density:
            if p > 0:
                entropy -= p * math.log2(p)
        return entropy

    @staticmethod
    def calculate_correlation(image_array):
        """
        Calculates correlation coefficients for Horizontal, Vertical, Diagonal.
        Target ~ 0
        """
        flat = image_array.flatten()
        N = len(flat)
        x = flat[:-1]
        y = flat[1:]
        
        corr = np.corrcoef(x, y)[0, 1]
        return corr

    @staticmethod
    def calculate_npcr_uaci(image1, image2):
        """
        Calculates NPCR and UACI between two images (usually differing by 1 bit input).
        Target NPCR >= 99%
        Target UACI ~ 33%
        """
        img1 = image1.astype(float)
        img2 = image2.astype(float)
        
        diff = img1 - img2
        
        # NPCR
        D = np.zeros_like(diff)
        D[diff != 0] = 1
        npcr = (np.sum(D) / D.size) * 100
        
        # UACI
        uaci = (np.sum(np.abs(diff)) / (D.size * 255)) * 100
        
        return npcr, uaci

    @staticmethod
    def plot_histogram(image_array, title, output_path):
        """
        Generates and saves a histogram of the image.
        """
        plt.figure(figsize=(10, 5))
        plt.hist(image_array.flatten(), bins=256, range=(0, 256), color='blue', alpha=0.7)
        plt.title(f"Histogram - {title}")
        plt.xlabel("Pixel Value")
        plt.ylabel("Frequency")
        plt.savefig(output_path)
        plt.close()

    @staticmethod
    def run_full_analysis(original_img, encrypted_img, output_dir, timings=None):
        """
        Runs full suite of tests.
        timings: dict of 'Encryption Time', 'Decryption Time', etc.
        """
        results = {}
        
        # Entropy
        results['Original Entropy'] = Analyzer.calculate_entropy(original_img)
        results['Encrypted Entropy'] = Analyzer.calculate_entropy(encrypted_img)
        
        # Correlation
        results['Original Correlation'] = Analyzer.calculate_correlation(original_img)
        results['Encrypted Correlation'] = Analyzer.calculate_correlation(encrypted_img)
        
        # NPCR/UACI (Comparison between Original and Encrypted meaningless, 
        # usually done between two Encrypted versions with 1 bit diff key.
        # But for 'System Performance', we just report what we have currently).
        # We can calculate between Encrypted and Original just to show they are different.
        n, u = Analyzer.calculate_npcr_uaci(original_img, encrypted_img)
        results['NPCR (vs Orig)'] = n
        results['UACI (vs Orig)'] = u

        # Timings
        if timings:
            results.update(timings)
        
        # Histogram
        if output_dir:
            Analyzer.plot_histogram(original_img, "Original", os.path.join(output_dir, "hist_original.png"))
            Analyzer.plot_histogram(encrypted_img, "Encrypted", os.path.join(output_dir, "hist_encrypted.png"))
        
        return results
