import pytest
from src.decoder import LoRaWANDecoder

def test_decode_packet():
    decoder = LoRaWANDecoder()
    # Example packet for testing
    packet = "your_hex_packet_here"
    expected_output = "expected_decoded_output_here"
    assert decoder.decode_packet(packet) == expected_output

def test_validate_packet():
    decoder = LoRaWANDecoder()
    valid_packet = "your_valid_hex_packet_here"
    invalid_packet = "your_invalid_hex_packet_here"
    assert decoder.validate_packet(valid_packet) is True
    assert decoder.validate_packet(invalid_packet) is False

def test_uplink_frame():
    # Example uplink frame (Unconfirmed Data Up)
    packet_hex = "4086AABBCC01000001020304F0E1D2C3"
    packet_bytes = bytes.fromhex(packet_hex)
    result = LoRaWANDecoder.parse_lorawan_packet(packet_bytes)
    assert result["Direction"] == "uplink"
    assert result["MType"] == 2
    assert result["DevAddr"] == "ccaabb86"
    assert result["FPort"] == 2
    assert result["FRMPayload"] == "0304"

def test_downlink_frame():
    # Example downlink frame (Unconfirmed Data Down)
    packet_hex = "6086AABBCC01000001020304F0E1D2C3"
    packet_bytes = bytes.fromhex(packet_hex)
    result = LoRaWANDecoder.parse_lorawan_packet(packet_bytes)
    assert result["Direction"] == "downlink"
    assert result["MType"] == 3
    assert result["DevAddr"] == "ccaabb86"
    assert result["FPort"] == 2
    assert result["FRMPayload"] == "0304"

def test_join_request():
    # Example Join Request (fields are dummy)
    packet_hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b"
    packet_bytes = bytes.fromhex(packet_hex)
    result = LoRaWANDecoder.parse_lorawan_packet(packet_bytes)
    assert result["MType"] == 0
    assert result["Direction"] == "uplink"
    assert "AppEUI" in result
    assert "DevEUI" in result
    assert "DevNonce" in result

def test_join_accept():
    # Example Join Accept (fields are dummy)
    packet_hex = "20112233445566778899aabbccddeeff001122334455"
    packet_bytes = bytes.fromhex(packet_hex)
    result = LoRaWANDecoder.parse_lorawan_packet(packet_bytes)
    assert result["MType"] == 1
    assert result["Direction"] == "downlink"
    assert "AppNonce" in result
    assert "NetID" in result
    assert "DevAddr" in result

def test_uplink_mac_commands():
    # Uplink frame with FOpts containing MAC command CID 0x02 (LinkCheckReq)
    packet_hex = "4086AABBCC020000020304F0E1D2C3"
    packet_bytes = bytes.fromhex(packet_hex)
    result = LoRaWANDecoder.parse_lorawan_packet(packet_bytes)
    assert result["Direction"] == "uplink"
    assert result["MACCommands"][0]["CID"] == 0x02


def test_downlink_mac_commands():
    # Downlink frame with FOpts containing MAC command CID 0x02 (LinkCheckAns)
    # FOpts: 02 05 06 (CID=0x02, Margin=5, GwCnt=6)
    packet_hex = "6086AABBCC03000002050604F0E1D2C3"
    packet_bytes = bytes.fromhex(packet_hex)
    result = LoRaWANDecoder.parse_lorawan_packet(packet_bytes)
    assert result["Direction"] == "downlink"
    assert result["MACCommands"][0]["CID"] == 0x02
    assert result["MACCommands"][0]["Margin"] == 5
    assert result["MACCommands"][0]["GwCnt"] == 6