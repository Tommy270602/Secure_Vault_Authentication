import json
import base64

def to_json(data_dict):
    """Recursively converts bytes in a dict to base64 strings for JSON."""
    clean_dict = {}
    for k, v in data_dict.items():
        if isinstance(v, bytes):
            clean_dict[k] = base64.b64encode(v).decode('utf-8')
        elif isinstance(v, list): 
            clean_dict[k] = v
        else:
            clean_dict[k] = v
    return json.dumps(clean_dict).encode('utf-8')

def from_json(json_bytes):
    """Parses JSON and converts base64 strings back to bytes."""
    try:
        data_dict = json.loads(json_bytes.decode('utf-8'))
        restored_dict = {}
        # Keys known to contain binary data in the protocol
        binary_fields = ['iv', 'ciphertext', 'r1', 'r2', 't1', 't2', 'session_id']
        
        for k, v in data_dict.items():
            if k in binary_fields and isinstance(v, str):
                restored_dict[k] = base64.b64decode(v)
            else:
                restored_dict[k] = v
        return restored_dict
    except Exception as e:
        print(f"JSON Decode Error: {e}")
        return {}