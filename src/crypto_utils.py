from Crypto.Cipher import AES
from Crypto.Hash import CMAC

def decrypt_frmpayload(frmpayload: bytes, key: bytes, dev_addr: bytes, fcnt: int, direction: str) -> bytes:
    """
    LoRaWAN AES-128 ECB decryption as per spec.
    """
    if not frmpayload or not key or not dev_addr or fcnt is None:
        return frmpayload
    cipher = AES.new(key, AES.MODE_ECB)
    direction_flag = 0 if direction == 'uplink' else 1
    out = bytearray()
    num_blocks = (len(frmpayload) + 15) // 16
    for i in range(1, num_blocks + 1):
        block = bytearray(16)
        block[0] = 0x01
        block[1:5] = b'\x00' * 4
        block[5] = direction_flag
        block[6:10] = dev_addr
        block[10:14] = fcnt.to_bytes(4, 'little')
        block[14] = 0x00
        block[15] = i
        s = cipher.encrypt(bytes(block))
        start = (i - 1) * 16
        end = min(i * 16, len(frmpayload))
        chunk = frmpayload[start:end]
        out += bytes([a ^ b for a, b in zip(chunk, s[:end - start])])
    return bytes(out)

def validate_mic(packet_bytes: bytes, key: bytes, dev_addr: bytes, fcnt: int, direction: str) -> tuple:
    """
    LoRaWAN MIC validation using AES-CMAC as per spec.
    Returns (is_valid, calculated_mic_bytes)
    """
    if not key or not dev_addr or fcnt is None:
        return (False, None)
    direction_flag = 0 if direction == 'uplink' else 1
    b0 = bytearray(16)
    b0[0] = 0x49
    b0[1:5] = b'\x00' * 4
    b0[5] = direction_flag
    b0[6:10] = dev_addr
    b0[10:14] = fcnt.to_bytes(4, 'little')
    b0[14] = 0x00
    b0[15] = len(packet_bytes) - 4
    cobj = CMAC.new(key, ciphermod=AES)
    cobj.update(b0)
    cobj.update(packet_bytes[:-4])
    mic = cobj.digest()[:4]
    is_valid = mic == packet_bytes[-4:]
    return (is_valid, mic)

def decrypt_join_accept(packet_bytes: bytes, app_key: bytes) -> bytes:
    """
    Decrypts everything after the MHDR of a Join Accept, including the MIC.
    The network server encrypts it with an AES *decrypt* operation, so that devices
    only need AES encrypt. Undoing it is therefore an encrypt.
    """
    return packet_bytes[:1] + AES.new(app_key, AES.MODE_ECB).encrypt(packet_bytes[1:])

def validate_join_mic(packet_bytes: bytes, app_key: bytes) -> tuple:
    """
    MIC validation for Join Request and (decrypted) Join Accept, as per LoRaWAN 1.0.x.
    Returns (is_valid, calculated_mic_bytes)
    """
    cobj = CMAC.new(app_key, ciphermod=AES)
    cobj.update(packet_bytes[:-4])
    mic = cobj.digest()[:4]
    return (mic == packet_bytes[-4:], mic)
