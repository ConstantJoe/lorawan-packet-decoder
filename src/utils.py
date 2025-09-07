def hex_to_bytes(hex_string):
    """Convert a hexadecimal string to a byte array."""
    return bytes.fromhex(hex_string)

def bytes_to_hex(byte_array):
    """Convert a byte array back to a hexadecimal string."""
    return byte_array.hex()