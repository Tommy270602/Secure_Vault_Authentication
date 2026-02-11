import struct
import hashlib
from Crypto.Hash import HMAC, SHA512
from Crypto.Random import get_random_bytes

# Configuration Constants
N = 128       # Number of keys in the vault (n) 
M = 128       # Size of each key in bits (m) 
P = 16        # Number of keys selected for a challenge (p) 
BLOCK_SIZE = 16

def xor_bytes(a, b):
    """Utility to XOR two byte strings."""
    return bytes(x ^ y for x, y in zip(a, b))

class SecureVault:
    def __init__(self, seed_value=None):
        """
        Initialize the secure vault
        Args:
            seed_value (str): A unique identifier (e.g. Device ID) to use as a seed.
                              If provided, keys are generated deterministically so
                              Server and Device match.
                              If None, keys are fully random.
        """
        self.keys = []
        self.owner = seed_value if seed_value else "Unknown"
        
        if seed_value:
            # Deterministic generation based on the specific Device ID.
            # This ensures 'sensor_01' has different keys from 'sensor_02'.
            for i in range(N):
                # Create a unique 16-byte key for this index using SHA256
                # key[i] = First 16 bytes of SHA256("device_id_index")
                data_to_hash = f"{seed_value}_{i}".encode('utf-8')
                generated_key = hashlib.sha256(data_to_hash).digest()[:M//8]
                self.keys.append(generated_key)
        else:
            # Random generation for production use (if keys were pre-shared physically)
            self.keys = [get_random_bytes(M // 8) for _ in range(N)]

    def get_challenge_key(self, indices):
        """
        Derives a temporary key by XORing keys at specific indices.
        k = K[c1] ^ K[c2] ^ ... 
        """
        derived_key = bytes(M // 8) 
        for idx in indices:
            derived_key = xor_bytes(derived_key, self.keys[idx])
        return derived_key

    def rotate_vault(self, data_exchanged):
        """
        Updates the vault contents after a session using HMAC.
        h = HMAC(current_vault, data_exchanged) 
        new_vault = partition XOR h 
        """
        print(f"[Vault:{self.owner}]   → Rotating vault keys...")
        
        # Serialize current vault for hashing
        vault_bytes = b''.join(self.keys)
        
        # Calculate HMAC (SHA512 produces 64 bytes)
        h = HMAC.new(data_exchanged, msg=vault_bytes, digestmod=SHA512).digest()
        print(f"[Vault:{self.owner}]   → Computed HMAC-SHA512 hash")
        
        new_keys = []
        hash_len = len(h)
        key_len = M // 8
        
        for i, key in enumerate(self.keys):
            # Extract a segment of the hash to XOR with this specific key
            start = (i * key_len) % hash_len
            end = start + key_len
            if end > hash_len:
                h_segment = h[start:] + h[:end-hash_len]
            else:
                h_segment = h[start:end]
                
            new_keys.append(xor_bytes(key, h_segment))
            
        self.keys = new_keys
        print(f"[Vault:{self.owner}]   ✓ All {N} keys rotated successfully")
