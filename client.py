import socket
import time
import os
import sys
from shared import SecureVault
from client_logic import IoTDevice
from network_utils import to_json, from_json

# ANSI Colors for clean logging
class Colors:
    GREEN = '\033[92m'
    RESET = '\033[0m'

def log(msg):
    print(f"{Colors.GREEN}[Device:{my_id}] {msg}{Colors.RESET}", flush=True)

# Read ID from Docker environment
my_id = os.getenv("DEVICE_ID", "sensor_01")
my_vault = SecureVault(seed_value=my_id)
device = IoTDevice(my_id, my_vault)

def run_handshake():
    log("--- IoT Device Starting ---")
    time.sleep(3) 
    
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.connect(('iot-server', 5000))
        log("Connected to server")
        time.sleep(0.5) # Force log flush

        # 1. Send M1
        m1 = device.create_m1()
        log("➜ Sending M1 (Connection Request)...")
        time.sleep(0.5)
        sock.sendall(to_json(m1))

        # 2. Receive M2
        data = sock.recv(4096)
        m2 = from_json(data)
        log(f"⬅ Received M2 (Challenge C1 with {len(m2['c1'])} indices)")
        time.sleep(0.5)

        # 3. Send M3
        m3 = device.process_m2_create_m3(m2)
        log("➜ Sending M3 (Encrypted Response + C2)...")
        time.sleep(0.5)
        sock.sendall(to_json(m3))

        # 4. Receive M4
        data = sock.recv(4096)
        m4 = from_json(data)
        log("⬅ Received M4 (Response to C2)")
        
        # 5. Verify M4
        if device.process_m4(m4):
            log("✓ SUCCESS: Server authenticated successfully")
            log("✓ Secure vault rotated - ready for next session")
        else:
            log("✗ FAILED: Server authentication failed")
            
    except Exception as e:
        log(f"✗ Connection failed: {e}")
    finally:
        sock.close()
        log("Connection closed")

if __name__ == "__main__":
    run_handshake()
