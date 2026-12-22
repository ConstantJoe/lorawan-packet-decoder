"""
LoRaWAN MAC command parsing.

CIDs and payload layouts follow the LoRaWAN 1.0.x / 1.1 link layer specifications,
including the Class B (0x10-0x13) and Class C (0x20) commands.
"""
from typing import Any, Callable, Dict, List, Tuple

Fields = Dict[str, Any]
# CID -> (name, payload length in bytes, payload parser)
CommandTable = Dict[int, Tuple[str, int, Callable[[bytes], Fields]]]

# MaxEIRP index -> dBm (TxParamSetupReq)
MAX_EIRP_DBM = [8, 10, 12, 13, 14, 16, 18, 20, 21, 24, 26, 27, 29, 30, 33, 36]


def _no_payload(p: bytes) -> Fields:
    return {}


def _freq_hz(p: bytes) -> int:
    """Frequencies are sent as 24-bit little-endian values in units of 100 Hz."""
    return int.from_bytes(p, 'little') * 100


def _status(p: bytes) -> Fields:
    return {"Status": p[0]}


def _version(p: bytes) -> Fields:
    return {"Minor": p[0] & 0x0F}


def _device_mode(p: bytes) -> Fields:
    return {"Class": {0: "A", 2: "C"}.get(p[0], "RFU")}


def _dev_status_ans(p: bytes) -> Fields:
    margin = p[1] & 0x3F  # 6-bit signed SNR margin in dB
    return {"Battery": p[0], "Margin": margin - 64 if margin >= 32 else margin}


def _link_adr_req(p: bytes) -> Fields:
    return {
        "DataRate": p[0] >> 4,
        "TxPower": p[0] & 0x0F,
        "ChMask": int.from_bytes(p[1:3], 'little'),
        "ChMaskCntl": (p[3] >> 4) & 0x07,
        "NbTrans": p[3] & 0x0F,
    }


def _rx_param_setup_req(p: bytes) -> Fields:
    return {
        "RX1DROffset": (p[0] >> 4) & 0x07,
        "RX2DataRate": p[0] & 0x0F,
        "FreqHz": _freq_hz(p[1:4]),
    }


def _new_channel_req(p: bytes) -> Fields:
    return {
        "ChIndex": p[0],
        "FreqHz": _freq_hz(p[1:4]),
        "MaxDR": p[4] >> 4,
        "MinDR": p[4] & 0x0F,
    }


def _tx_param_setup_req(p: bytes) -> Fields:
    return {
        "DownlinkDwellTime": (p[0] >> 5) & 0x01,
        "UplinkDwellTime": (p[0] >> 4) & 0x01,
        "MaxEIRPdBm": MAX_EIRP_DBM[p[0] & 0x0F],
    }


def _device_time_ans(p: bytes) -> Fields:
    return {
        "GPSSeconds": int.from_bytes(p[0:4], 'little'),
        "FractionalSeconds": p[4] / 256,
    }


def _force_rejoin_req(p: bytes) -> Fields:
    value = int.from_bytes(p, 'little')
    return {
        "Period": (value >> 11) & 0x07,
        "MaxRetries": (value >> 8) & 0x07,
        "RejoinType": (value >> 4) & 0x07,
        "DataRate": value & 0x0F,
    }


# Sent by the device
UPLINK_COMMANDS: CommandTable = {
    0x01: ("ResetInd", 1, _version),
    0x02: ("LinkCheckReq", 0, _no_payload),
    0x03: ("LinkADRAns", 1, _status),
    0x04: ("DutyCycleAns", 0, _no_payload),
    0x05: ("RXParamSetupAns", 1, _status),
    0x06: ("DevStatusAns", 2, _dev_status_ans),
    0x07: ("NewChannelAns", 1, _status),
    0x08: ("RXTimingSetupAns", 0, _no_payload),
    0x09: ("TxParamSetupAns", 0, _no_payload),
    0x0A: ("DlChannelAns", 1, _status),
    0x0B: ("RekeyInd", 1, _version),
    0x0C: ("ADRParamSetupAns", 0, _no_payload),
    0x0D: ("DeviceTimeReq", 0, _no_payload),
    0x0F: ("RejoinParamSetupAns", 1, _status),
    0x10: ("PingSlotInfoReq", 1, lambda p: {"Periodicity": p[0] & 0x07}),
    0x11: ("PingSlotChannelAns", 1, _status),
    0x12: ("BeaconTimingReq", 0, _no_payload),
    0x13: ("BeaconFreqAns", 1, _status),
    0x20: ("DeviceModeInd", 1, _device_mode),
}

# Sent by the network server
DOWNLINK_COMMANDS: CommandTable = {
    0x01: ("ResetConf", 1, _version),
    0x02: ("LinkCheckAns", 2, lambda p: {"Margin": p[0], "GwCnt": p[1]}),
    0x03: ("LinkADRReq", 4, _link_adr_req),
    0x04: ("DutyCycleReq", 1, lambda p: {"MaxDCycle": p[0] & 0x0F}),
    0x05: ("RXParamSetupReq", 4, _rx_param_setup_req),
    0x06: ("DevStatusReq", 0, _no_payload),
    0x07: ("NewChannelReq", 5, _new_channel_req),
    # A delay of 0 also means 1 second
    0x08: ("RXTimingSetupReq", 1, lambda p: {"DelaySeconds": (p[0] & 0x0F) or 1}),
    0x09: ("TxParamSetupReq", 1, _tx_param_setup_req),
    0x0A: ("DlChannelReq", 4, lambda p: {"ChIndex": p[0], "FreqHz": _freq_hz(p[1:4])}),
    0x0B: ("RekeyConf", 1, _version),
    0x0C: ("ADRParamSetupReq", 1, lambda p: {"LimitExp": p[0] >> 4, "DelayExp": p[0] & 0x0F}),
    0x0D: ("DeviceTimeAns", 5, _device_time_ans),
    0x0E: ("ForceRejoinReq", 2, _force_rejoin_req),
    0x0F: ("RejoinParamSetupReq", 1, lambda p: {"MaxTimeN": p[0] >> 4, "MaxCountN": p[0] & 0x0F}),
    0x10: ("PingSlotInfoAns", 0, _no_payload),
    0x11: ("PingSlotChannelReq", 4, lambda p: {"FreqHz": _freq_hz(p[0:3]), "DataRate": p[3] & 0x0F}),
    0x12: ("BeaconTimingAns", 3, lambda p: {"Delay": int.from_bytes(p[0:2], 'little'), "Channel": p[2]}),
    0x13: ("BeaconFreqReq", 3, lambda p: {"FreqHz": _freq_hz(p)}),
    0x20: ("DeviceModeConf", 1, _device_mode),
}


def _parse(mac_bytes: bytes, table: CommandTable) -> List[Fields]:
    commands = []
    i = 0
    while i < len(mac_bytes):
        cid = mac_bytes[i]
        rest = mac_bytes[i + 1:]
        if cid not in table:
            # The length of an unknown command is unknown, so nothing after it can be parsed
            commands.append({"CID": cid, "Name": "Unknown", "Unparsed": rest.hex()})
            break
        name, length, parse_payload = table[cid]
        if len(rest) < length:
            commands.append({"CID": cid, "Name": name, "Error": "truncated", "Unparsed": rest.hex()})
            break
        commands.append({"CID": cid, "Name": name, **parse_payload(rest[:length])})
        i += 1 + length
    return commands


def parse_uplink_mac_commands(mac_bytes: bytes) -> List[Fields]:
    """
    Parses LoRaWAN uplink MAC commands from a bytes object (FOpts or FRMPayload if FPort=0).
    Returns a list of dictionaries with CID, Name and parameters.
    """
    return _parse(mac_bytes, UPLINK_COMMANDS)


def parse_downlink_mac_commands(mac_bytes: bytes) -> List[Fields]:
    """
    Parses LoRaWAN downlink MAC commands from a bytes object (FOpts or FRMPayload if FPort=0).
    Returns a list of dictionaries with CID, Name and parameters.
    """
    return _parse(mac_bytes, DOWNLINK_COMMANDS)
