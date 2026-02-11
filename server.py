import socket
import time
from shared import SecureVault
from server_logic import IoTServer
from network_utils import to_json, from_json

# ANSI Colors for clean logging
class Colors:
    FAIL = '\033[91m' # RED
    RESET = '\033[0m'

def log(msg):
    print(f"{Colors.FAIL}[Server] {msg}{Colors.RESET}", flush=True)

known_devices = ["sensor_01", "sensor_02", "sensor_03"]
server_logic = IoTServer()

for dev_id in known_devices:
    dev_vault = SecureVault(seed_value=dev_id)
    server_logic.register_device(dev_id, dev_vault)

def handle_client(conn, addr):
    device_id = "Unknown"
    try:
        # 1. Receive M1
        data = conn.recv(4096)
        if not data: return
            
        m1 = from_json(data)
        device_id = m1.get('device_id', 'Unknown')
        
        print(f"\n{'='*60}", flush=True)
        log(f"New session starting with {device_id}")
        log(f"⬅ Received M1 (Connection Request)")
        time.sleep(0.5)

        # 2. Send M2
        m2 = server_logic.process_m1_create_m2(m1)
        log(f"➜ Sending M2 (Challenge C1)")
        time.sleep(0.5)
        conn.sendall(to_json(m2))

        # 3. Receive M3
        data = conn.recv(4096)
        m3 = from_json(data)
        log(f"⬅ Received M3 (Encrypted Response)")
        time.sleep(0.5)

        # 4. Send M4
        m4 = server_logic.process_m3_create_m4(m3)
        if m4:
            log(f"➜ Sending M4 (Response to C2)")
            time.sleep(0.5)
            conn.sendall(to_json(m4))
            log(f"✓ Authentication complete for '{device_id}'")
            log(f"✓ Secure vault rotated")
        else:
            log(f"✗ Authentication FAILED for '{device_id}'")
            
    except Exception as e:
        log(f"✗ Error handling {device_id}: {e}")
    finally:
        print(f"{'='*60}\n", flush=True)
        conn.close()

# Start Server
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(('0.0.0.0', 5000))
sock.listen(5)

log("--- IoT Authentication Server Started ---")
log(f"Listening on port 5000")

while True:
    conn, addr = sock.accept()
    handle_client(conn, addr)
