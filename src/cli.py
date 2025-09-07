import argparse
import sys
from decoder import LoRaWANDecoder


def main():
    parser = argparse.ArgumentParser(description="LoRaWAN Packet Decoder CLI")
    parser.add_argument("packet", help="LoRaWAN packet as hex string or path to file containing hex string")
    parser.add_argument("--nwkskey", help="Network session key (hex)")
    parser.add_argument("--appskey", help="Application session key (hex)")
    parser.add_argument("--direction", choices=["uplink", "downlink"], help="Force packet direction")
    args = parser.parse_args()

    # Read packet
    try:
        if args.packet.endswith('.txt') or args.packet.endswith('.hex'):
            with open(args.packet, 'r') as f:
                packet_hex = f.read().strip()
        else:
            packet_hex = args.packet.strip()
        packet_bytes = bytes.fromhex(packet_hex)
    except Exception as e:
        print(f"Error reading packet: {e}")
        sys.exit(1)

    # Prepare session keys
    session_keys = {}
    if args.nwkskey:
        session_keys['NwkSKey'] = bytes.fromhex(args.nwkskey)
    if args.appskey:
        session_keys['AppSKey'] = bytes.fromhex(args.appskey)

    # Decode
    result = LoRaWANDecoder.parse_lorawan_packet(packet_bytes, direction=args.direction, session_keys=session_keys if session_keys else None)

    # Print result
    import json
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
