from Crypto.Cipher import AES
from Crypto.Hash import CMAC
from dataclasses import dataclass
from typing import Optional, Dict, Any
from crypto_utils import decrypt_frmpayload, decrypt_join_accept, validate_join_mic, validate_mic
from mac_commands import parse_uplink_mac_commands, parse_downlink_mac_commands


@dataclass
class LoRaWANPacket:
    MHDR: int
    MType: int
    RFU: int
    Major: int
    Direction: str
    DevAddr: Optional[str] = None
    FCtrl: Optional[int] = None
    ADR: Optional[int] = None
    ADRACKReq: Optional[int] = None
    ACK: Optional[int] = None
    RFU_FCtrl: Optional[int] = None
    FPending: Optional[int] = None
    FOptsLen: Optional[int] = None
    FCnt: Optional[int] = None
    FOpts: Optional[str] = None
    FPort: Optional[int] = None
    FRMPayload: Optional[str] = None
    DecryptedFRMPayload: Optional[str] = None
    MIC: Optional[str] = None
    MICValid: Optional[bool] = None
    CalculatedMIC: Optional[str] = None
    MACCommands: Optional[Any] = None
    ByteMap: Optional[Dict[str, Any]] = None
    # Hex of the bytes ByteMap refers to. Same as the input, except for a decrypted Join Accept
    PacketBytes: Optional[str] = None
    # Join fields
    AppEUI: Optional[str] = None
    DevEUI: Optional[str] = None
    DevNonce: Optional[str] = None
    AppNonce: Optional[str] = None
    NetID: Optional[str] = None
    DLSettings: Optional[int] = None
    RxDelay: Optional[int] = None
    CFList: Optional[str] = None


class LoRaWANDecoder:
    def decode_packet(self, packet: str, direction: Optional[str] = None, session_keys: Optional[Dict[str, bytes]] = None) -> LoRaWANPacket:
        packet_str = packet.strip()
        # Detect hex or binary (base64 or raw bytes)
        if all(c in '0123456789abcdefABCDEF' for c in packet_str) and len(packet_str) % 2 == 0:
            packet_bytes = bytes.fromhex(packet_str)
        else:
            try:
                import base64
                packet_bytes = base64.b64decode(packet_str)
            except Exception:
                packet_bytes = packet_str.encode('latin1')
        return self.parse_lorawan_packet(packet_bytes, direction, session_keys)

    def validate_packet(self, packet: str, direction: Optional[str] = None, session_keys: Optional[Dict[str, bytes]] = None) -> bool:
        pkt = self.decode_packet(packet, direction, session_keys)
        return pkt.MICValid if pkt.MICValid is not None else False

    @staticmethod
    def parse_lorawan_packet(packet_bytes: bytes, direction: Optional[str] = None, session_keys: Optional[Dict[str, bytes]] = None) -> LoRaWANPacket:
        if len(packet_bytes) < 8:
            raise ValueError("Packet too short to be valid LoRaWAN")

        mhdr = packet_bytes[0]
        mtype = (mhdr >> 5) & 0x07
        rfu = (mhdr >> 2) & 0x07
        major = mhdr & 0x03
        mhdr_fields = {
            "MHDR": mhdr,
            "MType": mtype,
            "RFU": rfu,
            "Major": major
        }

        # Join messages use the AppKey; the session keys don't exist yet at that point
        app_key = session_keys.get('AppKey') if session_keys else None

        # Handle Join Request
        if mtype == 0:  # Join Request
            if len(packet_bytes) < 23:
                raise ValueError("Join Request packet too short")
            appeui = packet_bytes[1:9][::-1].hex()  # LSB first
            deveui = packet_bytes[9:17][::-1].hex()  # LSB first
            devnonce = packet_bytes[17:19][::-1].hex()  # LSB first
            mic = packet_bytes[-4:].hex()
            mic_valid, calculated_mic = validate_join_mic(packet_bytes, app_key) if app_key else (None, None)
            byte_map = {
                'MHDR': [0, 1],
                'AppEUI': [1, 9],
                'DevEUI': [9, 17],
                'DevNonce': [17, 19],
                'MIC': [len(packet_bytes)-4, len(packet_bytes)]
            }
            return LoRaWANPacket(
                **mhdr_fields,
                Direction="uplink",
                AppEUI=appeui,
                DevEUI=deveui,
                DevNonce=devnonce,
                MIC=mic,
                MICValid=mic_valid,
                CalculatedMIC=calculated_mic.hex() if calculated_mic else None,
                ByteMap=byte_map,
                PacketBytes=packet_bytes.hex()
            )
        # Handle Join Accept
        elif mtype == 1:  # Join Accept
            if len(packet_bytes) not in (17, 33):
                raise ValueError("Join Accept packet must be 17 bytes, or 33 with a CFList")
            if not app_key:
                # Everything after the MHDR is encrypted, so no fields can be read
                return LoRaWANPacket(
                    **mhdr_fields,
                    Direction="downlink",
                    ByteMap={'MHDR': [0, 1], 'EncryptedPayload': [1, len(packet_bytes)]},
                    PacketBytes=packet_bytes.hex()
                )
            packet_bytes = decrypt_join_accept(packet_bytes, app_key)
            appnonce = packet_bytes[1:4][::-1].hex()  # LSB first
            netid = packet_bytes[4:7][::-1].hex()  # LSB first
            devaddr = packet_bytes[7:11][::-1].hex()  # LSB first
            dlsettings = packet_bytes[11]
            rxdelay = packet_bytes[12]
            cflist = None
            if len(packet_bytes) == 33:
                cflist = packet_bytes[13:-4].hex()
            mic = packet_bytes[-4:].hex()
            mic_valid, calculated_mic = validate_join_mic(packet_bytes, app_key)
            byte_map = {
                'MHDR': [0, 1],
                'AppNonce': [1, 4],
                'NetID': [4, 7],
                'DevAddr': [7, 11],
                'DLSettings': [11, 12],
                'RxDelay': [12, 13],
                'CFList': [13, len(packet_bytes)-4] if len(packet_bytes) == 33 else None,
                'MIC': [len(packet_bytes)-4, len(packet_bytes)]
            }
            return LoRaWANPacket(
                **mhdr_fields,
                Direction="downlink",
                AppNonce=appnonce,
                NetID=netid,
                DevAddr=devaddr,
                DLSettings=dlsettings,
                RxDelay=rxdelay,
                CFList=cflist,
                MIC=mic,
                MICValid=mic_valid,
                CalculatedMIC=calculated_mic.hex() if calculated_mic else None,
                ByteMap=byte_map,
                PacketBytes=packet_bytes.hex()
            )

        # Determine direction from MType if not provided
        if direction is None:
            if mtype in [2, 4]:
                direction = 'uplink'
            elif mtype in [3, 5]:
                direction = 'downlink'
            else:
                direction = 'unknown'

        dev_addr = packet_bytes[1:5]
        fctrl = packet_bytes[5]
        # Parse FCtrl fields based on direction
        if direction == 'uplink':
            adr = (fctrl >> 7) & 0x01
            adr_ack_req = (fctrl >> 6) & 0x01
            ack = (fctrl >> 5) & 0x01
            f_pending = None  # Not present in uplink
            rfu = None
            fopts_len = fctrl & 0x0F
            fctrl_fields = {
                "FCtrl": fctrl,
                "ADR": adr,
                "ADRACKReq": adr_ack_req,
                "ACK": ack,
                "FOptsLen": fopts_len
            }
        elif direction == 'downlink':
            adr = (fctrl >> 7) & 0x01
            rfu = (fctrl >> 6) & 0x01
            ack = (fctrl >> 5) & 0x01
            f_pending = (fctrl >> 4) & 0x01
            adr_ack_req = None  # Not present in downlink
            fopts_len = fctrl & 0x0F
            fctrl_fields = {
                "FCtrl": fctrl,
                "ADR": adr,
                "RFU": rfu,
                "ACK": ack,
                "FPending": f_pending,
                "FOptsLen": fopts_len
            }
        else:
            adr = (fctrl >> 7) & 0x01
            adr_ack_req = (fctrl >> 6) & 0x01
            ack = (fctrl >> 5) & 0x01
            f_pending = (fctrl >> 4) & 0x01
            rfu = (fctrl >> 6) & 0x01
            fopts_len = fctrl & 0x0F
            fctrl_fields = {
                "FCtrl": fctrl,
                "ADR": adr,
                "ADRACKReq": adr_ack_req,
                "ACK": ack,
                "FPending": f_pending,
                "RFU": rfu,
                "FOptsLen": fopts_len
            }
        fcnt = int.from_bytes(packet_bytes[6:8], byteorder='little')
        print(f"Decoder debug: FCnt int: {fcnt}, bytes: {fcnt.to_bytes(4, 'little').hex()}")
        fopts = packet_bytes[8:8+fopts_len]
        fport_idx = 8 + fopts_len
        # FPort is only present if there are bytes between FOpts and the 4-byte MIC
        has_fport = len(packet_bytes) - 4 > fport_idx
        fport = packet_bytes[fport_idx] if has_fport else None
        frmpayload_start = fport_idx + 1
        frmpayload_end = len(packet_bytes) - 4
        frmpayload = packet_bytes[frmpayload_start:frmpayload_end] if frmpayload_start < frmpayload_end else b''
        mic = packet_bytes[-4:]

        # Now define byte_map after all variables are set
        byte_map = {
            'MHDR': [0, 1],
            'DevAddr': [1, 5],
            'FCtrl': [5, 6],
            'FCnt': [6, 8],
            'FOpts': [8, 8+fopts_len]
        }
        # Add FRMPayload whenever FPort is present, even if empty
        if has_fport:
            byte_map['FPort'] = [fport_idx, fport_idx+1]
            byte_map['FRMPayload'] = [frmpayload_start, frmpayload_end]
        # Always add MIC last
        byte_map['MIC'] = [len(packet_bytes)-4, len(packet_bytes)]
        decrypted_frmpayload = None
        mic_valid = None
        calculated_mic = None
        if session_keys:
            # Use AppSKey for application payload, NwkSKey for MAC commands
            key = session_keys.get('AppSKey') if fport and fport != 0 else session_keys.get('NwkSKey')
            if key:
                decrypted_frmpayload = decrypt_frmpayload(frmpayload, key, dev_addr, fcnt, direction)
            if 'NwkSKey' in session_keys:
                # Try to get both validation and calculated MIC
                mic_result = validate_mic(packet_bytes, session_keys['NwkSKey'], dev_addr, fcnt, direction)
                if isinstance(mic_result, tuple) and len(mic_result) == 2:
                    mic_valid, calculated_mic = mic_result
                else:
                    mic_valid = mic_result
                    calculated_mic = None

        # MAC commands are in FOpts, or in the encrypted FRMPayload if FPort is 0.
        # The spec doesn't allow both at once; FOpts wins if a frame does it anyway.
        mac_bytes = fopts
        if fport == 0 and not fopts:
            mac_bytes = decrypted_frmpayload or b''
        if direction == 'uplink':
            mac_commands = parse_uplink_mac_commands(mac_bytes)
        elif direction == 'downlink':
            mac_commands = parse_downlink_mac_commands(mac_bytes)
        else:
            mac_commands = []

        # Remove duplicate 'RFU' from fctrl_fields if present in mhdr_fields
        if 'RFU' in mhdr_fields and 'RFU' in fctrl_fields:
            del fctrl_fields['RFU']
        return LoRaWANPacket(
            **mhdr_fields,
            Direction=direction,
            DevAddr=dev_addr[::-1].hex(),  # LSB first
            **fctrl_fields,
            FCnt=fcnt,
            FOpts=fopts.hex(),
            FPort=fport,
            FRMPayload=frmpayload.hex(),
            DecryptedFRMPayload=decrypted_frmpayload.hex() if decrypted_frmpayload else None,
            MIC=mic.hex(),
            MICValid=mic_valid,
            CalculatedMIC=calculated_mic.hex() if calculated_mic else None,
            MACCommands=mac_commands,
            ByteMap=byte_map,
            PacketBytes=packet_bytes.hex()
        )