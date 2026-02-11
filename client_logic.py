import os
import struct
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
from shared import N, P, BLOCK_SIZE, xor_bytes

class IoTDevice:
    def __init__(self, device_id, shared_vault):
        self.device_id = device_id
        self.vault = shared_vault
        self.session_id = os.urandom(4)
        self.temp_vars = {} 

    def create_m1(self):
        """Step 1: M1 = DeviceID || SessionID"""
        return {"device_id": self.device_id, "session_id": self.session_id}

    def process_m2_create_m3(self, m2):
        """
        Step 3: Receive M2, Generate M3.
        M3 = Enc(k1, r1 || t1 || {C2, r2}) 
        """
        c1 = m2['c1']
        r1 = m2['r1']

        # Derive k1 based on server's challenge C1
        k1 = self.vault.get_challenge_key(c1)
        print(f"[{self.device_id}]   → Derived key k1 from server's challenge C1")

        # Generate own challenge C2 and random r2 
        c2 = [x % N for x in list(get_random_bytes(P))]
        r2 = get_random_bytes(16)
        print(f"[{self.device_id}]   → Generated our challenge C2 with {len(c2)} indices")
        
        # Generate t1 (random number for session key) 
        t1 = get_random_bytes(16)
        print(f"[{self.device_id}]   → Generated random t1 for session key")

        # Store these to verify the server later
        self.temp_vars = {'t1': t1, 'r2': r2, 'c2': c2}

        # Create Payload: r1 || t1 || C2 || r2
        c2_bytes = struct.pack(f'{P}B', *c2)
        payload = r1 + t1 + c2_bytes + r2

        # Encrypt using k1
        cipher = AES.new(k1, AES.MODE_CBC)
        ciphertext = cipher.encrypt(pad(payload, BLOCK_SIZE))
        print(f"[{self.device_id}]   → Encrypted response with k1 (AES-128-CBC)")
        
        return {'iv': cipher.iv, 'ciphertext': ciphertext}

    def process_m4(self, m4):
        """
        Step 5: Verify Server.
        M4 = Enc(k2 ^ t1, r2 || t2) 
        """
        # Derive k2 from C2 (which we sent earlier)
        k2 = self.vault.get_challenge_key(self.temp_vars['c2'])
        print(f"[{self.device_id}]   → Derived key k2 from our challenge C2")
        
        # Key = k2 XOR t1
        decryption_key = xor_bytes(k2, self.temp_vars['t1'])
        print(f"[{self.device_id}]   → Computed decryption key: k2 ⊕ t1")

        cipher = AES.new(decryption_key, AES.MODE_CBC, iv=m4['iv'])
        try:
            plaintext = unpad(cipher.decrypt(m4['ciphertext']), BLOCK_SIZE)
        except ValueError:
            print(f"[{self.device_id}]   ✗ Decryption failed - authentication unsuccessful")
            return False

        # Extract r2 and t2
        received_r2 = plaintext[:16]
        received_t2 = plaintext[16:]

        # Verify r2 matches what we sent 
        if received_r2 != self.temp_vars['r2']:
            print(f"[{self.device_id}]   ✗ r2 mismatch - server authentication failed")
            return False

        print(f"[{self.device_id}]   ✓ Verified r2 - server is authentic")

        # Calculate Session Key t = t1 XOR t2 
        session_key = xor_bytes(self.temp_vars['t1'], received_t2)
        print(f"[{self.device_id}]   ✓ Session key established: t = t1 ⊕ t2")
        print(f"[{self.device_id}]   → Session key: {session_key.hex()[:16]}...")
        
        # Rotate Vault 
        self.vault.rotate_vault(session_key)
        return True
