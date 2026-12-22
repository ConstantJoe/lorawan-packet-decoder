import pytest
from src.mac_commands import (
    DOWNLINK_COMMANDS,
    UPLINK_COMMANDS,
    parse_downlink_mac_commands,
    parse_uplink_mac_commands,
)

# (hex bytes, name, expected parameters)
UPLINK_CASES = [
    ("0101", "ResetInd", {"Minor": 1}),
    ("02", "LinkCheckReq", {}),
    ("0307", "LinkADRAns", {"Status": 7}),
    ("04", "DutyCycleAns", {}),
    ("0507", "RXParamSetupAns", {"Status": 7}),
    ("06FF0A", "DevStatusAns", {"Battery": 255, "Margin": 10}),
    ("06803B", "DevStatusAns", {"Battery": 128, "Margin": -5}),
    ("0703", "NewChannelAns", {"Status": 3}),
    ("08", "RXTimingSetupAns", {}),
    ("09", "TxParamSetupAns", {}),
    ("0A03", "DlChannelAns", {"Status": 3}),
    ("0B01", "RekeyInd", {"Minor": 1}),
    ("0C", "ADRParamSetupAns", {}),
    ("0D", "DeviceTimeReq", {}),
    ("0F01", "RejoinParamSetupAns", {"Status": 1}),
    ("1003", "PingSlotInfoReq", {"Periodicity": 3}),
    ("1103", "PingSlotChannelAns", {"Status": 3}),
    ("12", "BeaconTimingReq", {}),
    ("1301", "BeaconFreqAns", {"Status": 1}),
    ("2002", "DeviceModeInd", {"Class": "C"}),
]

# 868.1 MHz = 8681000 * 100 Hz = 0x847628, 869.525 MHz = 8695250 * 100 Hz = 0x84ADD2
DOWNLINK_CASES = [
    ("0101", "ResetConf", {"Minor": 1}),
    ("020506", "LinkCheckAns", {"Margin": 5, "GwCnt": 6}),
    ("0352070001", "LinkADRReq",
     {"DataRate": 5, "TxPower": 2, "ChMask": 7, "ChMaskCntl": 0, "NbTrans": 1}),
    ("0407", "DutyCycleReq", {"MaxDCycle": 7}),
    ("0523D2AD84", "RXParamSetupReq",
     {"RX1DROffset": 2, "RX2DataRate": 3, "FreqHz": 869525000}),
    ("06", "DevStatusReq", {}),
    ("070328768450", "NewChannelReq",
     {"ChIndex": 3, "FreqHz": 868100000, "MaxDR": 5, "MinDR": 0}),
    ("0805", "RXTimingSetupReq", {"DelaySeconds": 5}),
    ("0800", "RXTimingSetupReq", {"DelaySeconds": 1}),
    ("0925", "TxParamSetupReq",
     {"DownlinkDwellTime": 1, "UplinkDwellTime": 0, "MaxEIRPdBm": 16}),
    ("0A03287684", "DlChannelReq", {"ChIndex": 3, "FreqHz": 868100000}),
    ("0B01", "RekeyConf", {"Minor": 1}),
    ("0C65", "ADRParamSetupReq", {"LimitExp": 6, "DelayExp": 5}),
    ("0D0403020180", "DeviceTimeAns",
     {"GPSSeconds": 0x01020304, "FractionalSeconds": 0.5}),
    ("0E2513", "ForceRejoinReq",
     {"Period": 2, "MaxRetries": 3, "RejoinType": 2, "DataRate": 5}),
    ("0F34", "RejoinParamSetupReq", {"MaxTimeN": 3, "MaxCountN": 4}),
    ("10", "PingSlotInfoAns", {}),
    ("11D2AD8403", "PingSlotChannelReq", {"FreqHz": 869525000, "DataRate": 3}),
    ("12340102", "BeaconTimingAns", {"Delay": 0x0134, "Channel": 2}),
    ("13D2AD84", "BeaconFreqReq", {"FreqHz": 869525000}),
    ("2000", "DeviceModeConf", {"Class": "A"}),
]


@pytest.mark.parametrize("data,name,params", UPLINK_CASES)
def test_uplink_command(data, name, params):
    raw = bytes.fromhex(data)
    # The trailing LinkCheckReq checks that exactly the right number of bytes is consumed
    assert parse_uplink_mac_commands(raw + b"\x02") == [
        {"CID": raw[0], "Name": name, **params},
        {"CID": 0x02, "Name": "LinkCheckReq"},
    ]


@pytest.mark.parametrize("data,name,params", DOWNLINK_CASES)
def test_downlink_command(data, name, params):
    raw = bytes.fromhex(data)
    # The trailing DevStatusReq checks that exactly the right number of bytes is consumed
    assert parse_downlink_mac_commands(raw + b"\x06") == [
        {"CID": raw[0], "Name": name, **params},
        {"CID": 0x06, "Name": "DevStatusReq"},
    ]


def test_every_command_has_a_case():
    assert {bytes.fromhex(c[0])[0] for c in UPLINK_CASES} == set(UPLINK_COMMANDS)
    assert {bytes.fromhex(c[0])[0] for c in DOWNLINK_CASES} == set(DOWNLINK_COMMANDS)


def test_empty():
    assert parse_uplink_mac_commands(b"") == []
    assert parse_downlink_mac_commands(b"") == []


@pytest.mark.parametrize("parse,table", [
    (parse_uplink_mac_commands, UPLINK_COMMANDS),
    (parse_downlink_mac_commands, DOWNLINK_COMMANDS),
])
def test_truncated_commands(parse, table):
    for cid, (name, length, _) in table.items():
        for n in range(length):
            payload = b"\x01" * n
            assert parse(bytes([cid]) + payload) == [
                {"CID": cid, "Name": name, "Error": "truncated", "Unparsed": payload.hex()}
            ]


@pytest.mark.parametrize("parse", [parse_uplink_mac_commands, parse_downlink_mac_commands])
def test_unknown_command_stops_parsing(parse):
    assert parse(bytes.fromhex("800206")) == [
        {"CID": 0x80, "Name": "Unknown", "Unparsed": "0206"}
    ]
