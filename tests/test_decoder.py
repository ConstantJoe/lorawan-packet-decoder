import pytest
from Crypto.Cipher import AES
from src.crypto_utils import decrypt_frmpayload, validate_join_mic, validate_mic
from src.decoder import LoRaWANDecoder

# Public test vector: unconfirmed uplink, FCnt 2, FPort 1, payload "test"
PACKET = "40F17DBE4900020001954378762B11FF0D"
SESSION_KEYS = {
    "NwkSKey": bytes.fromhex("44024241ed4ce9a68c6a8bc055233fd3"),
    "AppSKey": bytes.fromhex("ec925802ae430ca77fd3dd73cb2cc588"),
}
APP_KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
JOIN_REQUEST = "00080706050403020118171615141312112A0184637612"
JOIN_ACCEPT = "20F22D8D809DC5088A3073D6FBA19BA9755E1D24ADEB13B518ECF5ABA5934A4DAB"

def test_decode_packet():
    result = LoRaWANDecoder().decode_packet(PACKET, session_keys=SESSION_KEYS)
    assert result.Direction == "uplink"
    assert result.MType == 2
    assert result.DevAddr == "49be7df1"
    assert result.FCnt == 2
    assert result.FPort == 1
    assert result.FRMPayload == "95437876"
    assert bytes.fromhex(result.DecryptedFRMPayload) == b"test"
    assert result.MIC == "2b11ff0d"
    assert result.MICValid is True

def test_validate_packet():
    decoder = LoRaWANDecoder()
    tampered_packet = PACKET[:-2] + "0E"  # last MIC byte changed
    assert decoder.validate_packet(PACKET, session_keys=SESSION_KEYS) is True
    assert decoder.validate_packet(tampered_packet, session_keys=SESSION_KEYS) is False

def test_uplink_frame():
    # Example uplink frame (Unconfirmed Data Up)
    packet_hex = "4086AABBCC01000001020304F0E1D2C3"
    packet_bytes = bytes.fromhex(packet_hex)
    result = LoRaWANDecoder.parse_lorawan_packet(packet_bytes)
    assert result.Direction == "uplink"
    assert result.MType == 2
    assert result.DevAddr == "ccbbaa86"
    assert result.FPort == 2
    assert result.FRMPayload == "0304"

def test_downlink_frame():
    # Example downlink frame (Unconfirmed Data Down)
    packet_hex = "6086AABBCC01000001020304F0E1D2C3"
    packet_bytes = bytes.fromhex(packet_hex)
    result = LoRaWANDecoder.parse_lorawan_packet(packet_bytes)
    assert result.Direction == "downlink"
    assert result.MType == 3
    assert result.DevAddr == "ccbbaa86"
    assert result.FPort == 2
    assert result.FRMPayload == "0304"

def test_join_request():
    # Example Join Request (fields are dummy)
    packet_hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b"
    packet_bytes = bytes.fromhex(packet_hex)
    result = LoRaWANDecoder.parse_lorawan_packet(packet_bytes)
    assert result.MType == 0
    assert result.Direction == "uplink"
    assert result.AppEUI is not None
    assert result.DevEUI is not None
    assert result.DevNonce is not None

def test_join_request_mic():
    result = LoRaWANDecoder().decode_packet(JOIN_REQUEST, session_keys={"AppKey": APP_KEY})
    assert result.AppEUI == "0102030405060708"
    assert result.DevEUI == "1112131415161718"
    assert result.DevNonce == "012a"
    assert result.MICValid is True

def test_join_accept():
    result = LoRaWANDecoder().decode_packet(JOIN_ACCEPT, session_keys={"AppKey": APP_KEY})
    assert result.MType == 1
    assert result.Direction == "downlink"
    assert result.AppNonce == "a1b2c3"
    assert result.NetID == "000024"
    assert result.DevAddr == "49be7df1"
    assert result.DLSettings == 3
    assert result.RxDelay == 1
    assert result.CFList == "184f84e85684b85e84886684586e8400"
    assert result.MICValid is True
    assert result.PacketBytes == "20c3b2a1240000f17dbe490301" + result.CFList + result.MIC

def test_join_accept_without_cflist():
    fields = bytes.fromhex("20C3B2A1240000F17DBE490301")
    _, mic = validate_join_mic(fields + bytes(4), APP_KEY)
    packet = fields[:1] + AES.new(APP_KEY, AES.MODE_ECB).decrypt(fields[1:] + mic)
    result = LoRaWANDecoder.parse_lorawan_packet(packet, session_keys={"AppKey": APP_KEY})
    assert result.DevAddr == "49be7df1"
    assert result.CFList is None
    assert result.MICValid is True

def test_join_accept_without_key_shows_no_fields():
    result = LoRaWANDecoder().decode_packet(JOIN_ACCEPT)
    assert result.MType == 1
    assert result.DevAddr is None
    assert result.MICValid is None
    assert result.ByteMap == {"MHDR": [0, 1], "EncryptedPayload": [1, 33]}

def test_join_accept_with_wrong_length():
    with pytest.raises(ValueError):
        LoRaWANDecoder().decode_packet("20" + "00" * 20)

@pytest.mark.parametrize("packet", [JOIN_REQUEST, JOIN_ACCEPT])
def test_join_mic_with_other_keys(packet):
    decoder = LoRaWANDecoder()
    # Session keys say nothing about a join packet
    assert decoder.decode_packet(packet, session_keys=SESSION_KEYS).MICValid is None
    assert decoder.decode_packet(packet, session_keys={"AppKey": bytes(16)}).MICValid is False

def test_uplink_mac_commands():
    # Uplink frame with FOpts containing MAC command CID 0x02 (LinkCheckReq)
    packet_hex = "4086AABBCC020000020304F0E1D2C3"
    packet_bytes = bytes.fromhex(packet_hex)
    result = LoRaWANDecoder.parse_lorawan_packet(packet_bytes)
    assert result.Direction == "uplink"
    assert result.MACCommands[0]["CID"] == 0x02


def test_downlink_mac_commands():
    # Downlink frame with FOpts containing MAC command CID 0x02 (LinkCheckAns)
    # FOpts: 02 05 06 (CID=0x02, Margin=5, GwCnt=6)
    packet_hex = "6086AABBCC03000002050604F0E1D2C3"
    packet_bytes = bytes.fromhex(packet_hex)
    result = LoRaWANDecoder.parse_lorawan_packet(packet_bytes)
    assert result.Direction == "downlink"
    assert result.MACCommands[0]["CID"] == 0x02
    assert result.MACCommands[0]["Margin"] == 5
    assert result.MACCommands[0]["GwCnt"] == 6


def build_port0_frame(mhdr, direction, commands):
    """Builds an encrypted, signed frame carrying MAC commands on FPort 0 (FCnt 2)."""
    key = SESSION_KEYS["NwkSKey"]
    dev_addr = bytes.fromhex("F17DBE49")
    payload = decrypt_frmpayload(commands, key, dev_addr, 2, direction)  # XOR, so also encrypts
    frame = bytes([mhdr]) + dev_addr + bytes.fromhex("00020000") + payload
    _, mic = validate_mic(frame + bytes(4), key, dev_addr, 2, direction)
    return frame + mic


def test_uplink_mac_commands_on_port_0():
    frame = build_port0_frame(0x40, "uplink", bytes.fromhex("030706FF0A"))
    result = LoRaWANDecoder.parse_lorawan_packet(frame, session_keys=SESSION_KEYS)
    assert result.FPort == 0
    assert result.MICValid is True
    assert result.DecryptedFRMPayload == "030706ff0a"
    assert result.MACCommands == [
        {"CID": 0x03, "Name": "LinkADRAns", "Status": 7},
        {"CID": 0x06, "Name": "DevStatusAns", "Battery": 255, "Margin": 10},
    ]


def test_downlink_mac_commands_on_port_0():
    frame = build_port0_frame(0x60, "downlink", bytes.fromhex("060805"))
    result = LoRaWANDecoder.parse_lorawan_packet(frame, session_keys=SESSION_KEYS)
    assert result.MICValid is True
    assert result.MACCommands == [
        {"CID": 0x06, "Name": "DevStatusReq"},
        {"CID": 0x08, "Name": "RXTimingSetupReq", "DelaySeconds": 5},
    ]


def test_port_0_without_key_is_not_parsed():
    # The payload is still encrypted, so it must not be read as MAC commands
    frame = build_port0_frame(0x40, "uplink", bytes.fromhex("030706FF0A"))
    assert LoRaWANDecoder.parse_lorawan_packet(frame).MACCommands == []


@pytest.mark.parametrize("packet_hex,fopts", [
    ("60F17DBE49200200AABBCCDD", ""),      # bare ACK
    ("60F17DBE4921020006AABBCCDD", "06"),  # ACK with a MAC command in FOpts
    ("60F17DBE4920020000BBCCDD", ""),      # MIC starting with 00 is not FPort 0
])
def test_frame_without_fport(packet_hex, fopts):
    result = LoRaWANDecoder().decode_packet(packet_hex)
    assert result.ACK == 1
    assert result.FOpts == fopts
    assert result.FPort is None
    assert result.FRMPayload == ""
    assert "FPort" not in result.ByteMap
    assert "FRMPayload" not in result.ByteMap
    assert result.ByteMap["MIC"][0] == result.ByteMap["FOpts"][1]


def test_fport_with_empty_payload():
    result = LoRaWANDecoder().decode_packet("40F17DBE4900020001AABBCCDD")
    assert result.FPort == 1
    assert result.FRMPayload == ""
    assert result.ByteMap["FPort"] == [8, 9]
    assert result.ByteMap["FRMPayload"] == [9, 9]
