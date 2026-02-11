import struct
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
from shared import N, P, BLOCK_SIZE, xor_bytes

class IoTServer:
    def __init__(self):
        self.devices = {} # Map device_id -> SecureVault
        self.current_session = {}

    def register_device(self, device_id, vault):
        self.devices[device_id] = vault

    def process_m1_create_m2(self, m1):
        """
        Step 2: Receive M1, Send M2.
        M2 = {C1, r1} 
        """
        device_id = m1['device_id']
        if device_id not in self.devices:
            raise Exception(f"Unknown Device: {device_id}")
        
        # Generate Challenge C1 (random indices) 
        c1 = [x % N for x in list(get_random_bytes(P))]
        r1 = get_random_bytes(16)
        
        print(f"[Server]   → Generated challenge C1 for {device_id}")
        print(f"[Server]   → Generated random nonce r1")
        
        self.current_session = {
            'device_id': device_id,
            'c1': c1,
            'r1': r1
        }
        return {'c1': c1, 'r1': r1}

    def process_m3_create_m4(self, m3):
        """
        Step 4: Receive M3, Send M4.
        """
        device_id = self.current_session['device_id']
        vault = self.devices[device_id]
        
        # Derive k1 from stored C1 
        k1 = vault.get_challenge_key(self.current_session['c1'])
        print(f"[Server]   → Derived key k1 from challenge C1")
        
        cipher = AES.new(k1, AES.MODE_CBC, iv=m3['iv'])
        try:
            plaintext = unpad(cipher.decrypt(m3['ciphertext']), BLOCK_SIZE)
            print(f"[Server]   ✓ Successfully decrypted M3 from {device_id}")
        except:
            print(f"[Server]   ✗ Decryption failed for {device_id}")
            return None

        # Parse Payload: r1 (16b) || t1 (16b) || C2 (P bytes) || r2 (16b)
        idx = 0
        r1_rec = plaintext[idx : idx+16]; idx+=16
        t1 = plaintext[idx : idx+16]; idx+=16
        c2_bytes = plaintext[idx : idx+P]; idx+=P
        c2 = list(c2_bytes)
        r2 = plaintext[idx : idx+16]

        # Verify r1 
        if r1_rec != self.current_session['r1']:
            print(f"[Server]   ✗ r1 mismatch for {device_id} - authentication failed")
            return None

        print(f"[Server]   ✓ Verified r1 - {device_id} is authentic")
        print(f"[Server]   → Received challenge C2 from {device_id}")

        # Generate t2 and Response M4
        t2 = get_random_bytes(16)
        k2 = vault.get_challenge_key(c2)
        print(f"[Server]   → Derived key k2 from {device_id}'s challenge C2")
        print(f"[Server]   → Generated random t2 for session key")
        
        # Encrypt M4 with key: k2 XOR t1 
        enc_key = xor_bytes(k2, t1)
        payload = r2 + t2
        
        cipher_resp = AES.new(enc_key, AES.MODE_CBC)
        ciphertext_resp = cipher_resp.encrypt(pad(payload, BLOCK_SIZE))
        print(f"[Server]   → Encrypted M4 with key: k2 ⊕ t1")
        
        # Calculate Session Key t = t1 XOR t2
        session_key = xor_bytes(t1, t2)
        print(f"[Server]   ✓ Session key established with {device_id}: t = t1 ⊕ t2")
        print(f"[Server]   → Session key: {session_key.hex()[:16]}...")
        
        # Rotate Vault 
        vault.rotate_vault(session_key)
        
        return {'iv': cipher_resp.iv, 'ciphertext': ciphertext_resp}
