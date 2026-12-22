import argparse
import sys
from decoder import LoRaWANDecoder


def main():
    parser = argparse.ArgumentParser(description="LoRaWAN Packet Decoder CLI")
    parser.add_argument("packet", help="LoRaWAN packet as hex string, base64, or path to file containing data")
    parser.add_argument("--nwkskey", help="Network session key (hex)")
    parser.add_argument("--appskey", help="Application session key (hex)")
    parser.add_argument("--appkey", help="Application key (hex), used for Join Request and Join Accept")
    parser.add_argument("--direction", choices=["uplink", "downlink"], help="Force packet direction")
    args = parser.parse_args()

    # Read packet
    try:
        if args.packet.endswith('.txt') or args.packet.endswith('.hex'):
            with open(args.packet, 'r') as f:
                packet_str = f.read().strip()
        else:
            packet_str = args.packet.strip()
        # Detect hex or binary (base64 or raw bytes)
        if all(c in '0123456789abcdefABCDEF' for c in packet_str) and len(packet_str) % 2 == 0:
            packet_bytes = bytes.fromhex(packet_str)
        else:
            try:
                import base64
                packet_bytes = base64.b64decode(packet_str)
            except Exception:
                packet_bytes = packet_str.encode('latin1')
    except Exception as e:
        print(f"Error reading packet: {e}")
        sys.exit(1)

    # Prepare session keys
    session_keys = {}
    if args.nwkskey:
        session_keys['NwkSKey'] = bytes.fromhex(args.nwkskey)
    if args.appskey:
        session_keys['AppSKey'] = bytes.fromhex(args.appskey)

    if args.appkey:
        session_keys['AppKey'] = bytes.fromhex(args.appkey)

    # Decode
    result = LoRaWANDecoder.parse_lorawan_packet(packet_bytes, direction=args.direction, session_keys=session_keys if session_keys else None)

    # Print result
    import json
    import dataclasses
    print(json.dumps(dataclasses.asdict(result), indent=2))

if __name__ == "__main__":
    main()
