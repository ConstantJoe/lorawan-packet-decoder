from typing import List, Dict, Any

def parse_uplink_mac_commands(mac_bytes: bytes) -> List[Dict[str, Any]]:
    """
    Parses LoRaWAN uplink MAC commands from a bytes object (FOpts or FRMPayload if FPort=0).
    Returns a list of dictionaries with CID and parameters.
    """
    commands = []
    i = 0
    while i < len(mac_bytes):
        cid = mac_bytes[i]
        cmd = {"CID": cid}
        if cid == 0x02:  # LinkCheckReq
            i += 1
        elif cid == 0x03:  # LinkADRAns
            if i+1 < len(mac_bytes):
                cmd["Status"] = mac_bytes[i+1]
                i += 2
            else:
                i += 1
        elif cid == 0x05:  # DutyCycleAns
            i += 1
        elif cid == 0x06:  # DevStatusReq
            i += 1
        elif cid == 0x07:  # NewChannelAns
            if i+1 < len(mac_bytes):
                cmd["Status"] = mac_bytes[i+1]
                i += 2
            else:
                i += 1
        elif cid == 0x08:  # RXTimingSetupAns
            i += 1
        elif cid == 0x09:  # RXParamSetupAns
            if i+1 < len(mac_bytes):
                cmd["Payload"] = mac_bytes[i+1]
                i += 2
            else:
                i += 1
        elif cid == 0x0A:  # DownlinkChannelAns
            if i+1 < len(mac_bytes):
                cmd["Status"] = mac_bytes[i+1]
                i += 2
            else:
                i += 1
        elif cid == 0x0B:  # PingSlotInfoAns
            i += 1
        elif cid == 0x0C:  # PingSlotChannelAns
            if i+1 < len(mac_bytes):
                cmd["Status"] = mac_bytes[i+1]
                i += 2
            else:
                i += 1
        elif cid == 0x0D:  # BeaconFreqAns
            if i+1 < len(mac_bytes):
                cmd["Status"] = mac_bytes[i+1]
                i += 2
            else:
                i += 1
        else:
            i += 1
        commands.append(cmd)
    return commands

def parse_downlink_mac_commands(mac_bytes: bytes) -> List[Dict[str, Any]]:
    """
    Parses LoRaWAN downlink MAC commands from a bytes object (FOpts or FRMPayload if FPort=0).
    Returns a list of dictionaries with CID and parameters.
    """
    commands = []
    i = 0
    while i < len(mac_bytes):
        cid = mac_bytes[i]
        cmd = {"CID": cid}
        if cid == 0x02:  # LinkCheckAns
            if i+2 < len(mac_bytes):
                cmd["Margin"] = mac_bytes[i+1]
                cmd["GwCnt"] = mac_bytes[i+2]
                i += 3
            else:
                i += 1
        elif cid == 0x03:  # LinkADRReq
            if i+4 < len(mac_bytes):
                cmd["DataRate"] = mac_bytes[i+1]
                cmd["TxPower"] = mac_bytes[i+2]
                cmd["ChMask"] = int.from_bytes(mac_bytes[i+3:i+5], 'little')
                cmd["Redundancy"] = mac_bytes[i+5]
                i += 6
            else:
                i += 1
        elif cid == 0x04:  # DutyCycleReq
            if i+1 < len(mac_bytes):
                cmd["MaxDCycle"] = mac_bytes[i+1]
                i += 2
            else:
                i += 1
        elif cid == 0x05:  # DevStatusAns
            if i+2 < len(mac_bytes):
                cmd["Battery"] = mac_bytes[i+1]
                cmd["Margin"] = mac_bytes[i+2]
                i += 3
            else:
                i += 1
        elif cid == 0x06:  # NewChannelReq
            if i+5 < len(mac_bytes):
                cmd["ChIndex"] = mac_bytes[i+1]
                cmd["Freq"] = int.from_bytes(mac_bytes[i+2:i+5], 'little')
                cmd["DrRange"] = mac_bytes[i+5]
                i += 6
            else:
                i += 1
        elif cid == 0x07:  # RXTimingSetupReq
            if i+1 < len(mac_bytes):
                cmd["Delay"] = mac_bytes[i+1]
                i += 2
            else:
                i += 1
        elif cid == 0x08:  # RXParamSetupReq
            if i+4 < len(mac_bytes):
                cmd["Payload"] = mac_bytes[i+1:i+5].hex()
                i += 5
            else:
                i += 1
        elif cid == 0x09:  # DownlinkChannelReq
            if i+3 < len(mac_bytes):
                cmd["ChIndex"] = mac_bytes[i+1]
                cmd["Freq"] = int.from_bytes(mac_bytes[i+2:i+4], 'little')
                i += 4
            else:
                i += 1
        elif cid == 0x0A:  # PingSlotInfoReq
            if i+1 < len(mac_bytes):
                cmd["Period"] = mac_bytes[i+1]
                i += 2
            else:
                i += 1
        elif cid == 0x0B:  # PingSlotChannelReq
            if i+3 < len(mac_bytes):
                cmd["Freq"] = int.from_bytes(mac_bytes[i+1:i+4], 'little')
                i += 4
            else:
                i += 1
        elif cid == 0x0C:  # BeaconFreqReq
            if i+2 < len(mac_bytes):
                cmd["Freq"] = int.from_bytes(mac_bytes[i+1:i+3], 'little')
                i += 3
            else:
                i += 1
        else:
            i += 1
        commands.append(cmd)
    return commands
