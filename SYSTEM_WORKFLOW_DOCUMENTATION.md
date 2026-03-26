# Chaos-Based Image Encryption System Documentation

## System Overview

The **Chaos-Based Image Encryption System** is a robust security application designed to protect digital images using a hybrid cryptographic architecture. It combines the speed and complexity of **Chaotic Maps** (Logistic and Tent Maps) with the standard cryptographic strength of **AES-256** (Advanced Encryption Standard).

### Hybrid Architecture
The system employs a **Permutation-Diffusion-Encryption** architecture:
1.  **Chaotic Permutation (Logistic Map)**: Shuffles pixel positions to eliminate spatial correlation within the image.
2.  **Chaotic Diffusion (Tent Map)**: Modifies pixel values to spread their influence across the entire image, ensuring that a small change in the original image results in a completely different encrypted image (Avalanche Effect).
3.  **AES-256 Encryption**: Encrypts the chaotic-processed data using a standard 256-bit key in CBC mode, providing a final layer of robust security against cryptanalysis.

### Why Hybrid Encryption?
-   **Enhanced Security**: Chaotic maps provide excellent resistance against statistical attacks, while AES ensures protection against brute-force and differential attacks.
-   **Efficiency**: The combination allows for effective scrambling (via chaos) followed by standard encryption, leveraging the strengths of both approaches.

---

## Complete System Workflow

### Encryption Workflow
1.  **Input**: User selects a source Image + Enters Passphrase.
2.  **Key Generation**: Passphrase converted to 256-bit Key via PBKDF2.
3.  **Permutation**: Pixels shuffled using Logistic Map sequence.
4.  **Diffusion**: Pixel values modified using Tent Map sequence.
5.  **Encryption**: Diffused data encrypted using AES-256 (CBC Mode).
6.  **Output**: Generates Encrypted Image File.

### Decryption Workflow
1.  **Input**: User selects Encrypted Image + Enters Passphrase.
2.  **Key Generation**: Passphrase converted to 256-bit Key via PBKDF2.
3.  **Decryption**: Data decrypted using AES-256 (CBC Mode).
4.  **Reverse Diffusion**: Reverse Tent Map operation to restore pixel values.
5.  **Reverse Permutation**: Reverse Logistic Map operation to restore pixel positions.
6.  **Output**: Restores Original Image.

---

## Detailed Encryption Workflow

1.  **Image Input**: 
    -   The system reads the input image and converts it into a 2D/3D matrix of pixel values (RGB).
    
2.  **Key Derivation (PBKDF2)**:
    -   **Input**: User Passphrase + Random Salt.
    -   **Algorithm**: PBKDF2 (Password-Based Key Derivation Function 2) with HMAC-SHA256, 100,000 iterations.
    -   **Output**: A robust 256-bit AES Key.

3.  **Logistic Map Permutation**:
    -   **Function**: $x_{n+1} = r \cdot x_n \cdot (1 - x_n)$
    -   **Process**: A chaotic sequence is generated. This sequence is sorted to create an index mapping.
    -   **Action**: Pixels are rearranged according to this mapping, destroying the image's structure.

4.  **Tent Map Diffusion**:
    -   **Function**: 
        $$
        x_{n+1} = \begin{cases} \mu \cdot x_n & \text{if } x_n < 0.5 \\ \mu \cdot (1 - x_n) & \text{if } x_n \ge 0.5 \end{cases}
        $$
    -   **Process**: A chaotic sequence is generated and converted to integer values (0-255).
    -   **Action**: Each pixel is XORed (or modular added) with the generated chaotic value and the previous encrypted pixel, spreading dependency.

5.  **AES-256 CBC Encryption**:
    -   **Process**: The scrambled data is divided into 128-bit blocks.
    -   **Mode**: Cipher Block Chaining (CBC).
    -   **Action**: Each block is XORed with the previous ciphertext block before encryption, ensuring identical blocks producing different ciphertext.

6.  **Output Generation**:
    -   The final encrypted bytes are saved as a binary file or a PNG (for visualization).

---

## Detailed Decryption Workflow

1.  **AES Decryption**:
    -   The Encrypted Image is loaded.
    -   Using the correct AES Key (derived from passphrase), the AES-256 engine decrypts the data back to the "Diffused" state.

2.  **Reverse Diffusion**:
    -   The system regenerates the **same** Tent Map sequence used during encryption (using the same initial parameters).
    -   The operation is reversed (e.g., XORing again) to retrieve the "Permuted" state.

3.  **Reverse Permutation**:
    -   The system regenerates the **same** Logistic Map sequence and sort indices.
    -   The pixels are moved back to their original coordinates using the inverse of the permutation mapping.

4.  **Output Recovery**:
    -   The matrix is reconstructed into an image format and saved as the "Decrypted Image".

---

## Data Flow Architecture

| Stage | Data State | Transformation |
| :--- | :--- | :--- |
| **Stage 1** | **Raw Image (RGB Matrix)** | Loaded from disk, pixels extracted. |
| **Stage 2** | **Flattened Array** | Converted to 1D array for processing. |
| **Stage 3** | **Permuted Array** | **Logistic Map**: Positions shuffled ($i \rightarrow j$). |
| **Stage 4** | **Diffused Array** | **Tent Map**: Values altered ($P_i \oplus K_i$). |
| **Stage 5** | **Cipher Bytes** | **AES-256**: Cryptographic encryption $E_k(Block)$. |
| **Stage 6** | **Encrypted File** | Bytes saved with header/metadata. |

---

## Security Workflow Explanation

### 1. Removing Spatial Correlation (Permutation)
-   **Mechanism**: The Logistic Map generates a pseudo-random index sequence sensitive to initial conditions.
-   **Effect**: Adjacent pixels in the original image (which are usually similar in color) are scattered to far-apart locations. This makes the image look like noise and removes intelligible patterns.

### 2. Spreading Dependency (Diffusion)
-   **Mechanism**: The Tent Map modifies pixel values. The diffusion process makes each pixel depend on the chaotic key *and* the previous encrypted pixel.
-   **Effect**: A change of just 1 bit in the original image or key causes a change in $>50\%$ of the encrypted pixels (Avalanche Effect).

### 3. Cryptographic Strength (AES-256)
-   **Mechanism**: Standard AES (Advanced Encryption Standard).
-   **Effect**: Even if an attacker reverses the chaos layers (which are mathematically simpler), they still face the computationally infeasible task of breaking AES-256.

---

## Key Management Flow

### Passphrase to Key
1.  **User Input**: User provides a text passphrase.
2.  **PBKDF2 (Password-Based Key Derivation Function 2)**:
    -   **Why PBKDF2?**: It prevents Rainbow Table attacks (via Salt) and slows down Brute Force attacks (via Iterations).
    -   **Result**: A 256-bit binary key is produced.

### CBC Mode (Cipher Block Chaining)
-   **Why CBC?**: In ECB mode, identical patterns in the image (like a flat blue sky) would produce identical encrypted blocks, leaking structure. CBC makes every block depend on the previous one, hiding all patterns.
-   **IV (Initialization Vector)**: A random IV is generated for each encryption session to ensure that encrypting the same image with the same password twice yields different results.

---

## Error Handling Workflow

1.  **Wrong Password**:
    -   **Detection**: The AES decryption will output garbage data.
    -   **Result**: The downstream Reverse Diffusion/Permutation will fail to reconstruct a valid image. The system catches the exception or displays a corrupted noise image, signaling incorrect credentials.
    -   **HMAC (Optional Integration)**: An HMAC check can fail fast before decryption if the key is wrong.

2.  **File Validation**:
    -   **Check**: Ensures input is a valid image format (PNG/JPG).
    -   **Check**: Checks if the file path exists and is readable.
    -   **Check**: Verifies integrity of encrypted file header before processing.

---

## Final System Block Diagram

```mermaid
graph TD
    subgraph "Encryption Side"
        A[Input Image] --> B(Pixel Extraction)
        P[User Passphrase] -->|PBKDF2| K[256-bit AES Key]
        
        B --> C{Logistic Map Permutation}
        C --> D{Tent Map Diffusion}
        D --> E{AES-256 CBC Encryption}
        K --> E
        E --> F[Encrypted Image File]
    end

    subgraph "Decryption Side"
        F --> G{AES-256 CBC Decryption}
        K2[User Passphrase] -->|PBKDF2| K
        G --> H{Reverse Diffusion}
        H --> I{Reverse Permutation}
        I --> J[Restored Original Image]
    end
```

**Text-Based Block Diagram Representation:**

1.  **[ INPUT ]** -> Image File + Passphrase
    |
    v
2.  **[ PRE-PROCESSING ]** -> Pixel Extraction + Key Derivation (PBKDF2)
    |
    v
3.  **[ CHAOS LAYER 1 ]** -> Logistic Map Permutation (Shuffling)
    |
    v
4.  **[ CHAOS LAYER 2 ]** -> Tent Map Diffusion (Value Mixing)
    |
    v
5.  **[ ENCRYPTION LAYER ]** -> AES-256 (CBC Mode)
    |
    v
6.  **[ OUTPUT ]** -> Encrypted Image File
