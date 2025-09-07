# LoRaWAN Packet Decoder

This project provides a Python-based decoder for LoRaWAN packets. It includes a main class `LoRaWANDecoder` that can decode and validate LoRaWAN packets, as well as utility functions for handling hexadecimal and byte conversions.

## Features

- Decode LoRaWAN packets
- Validate packet structure
- Convert between hexadecimal strings and byte arrays

## Installation

To install the required dependencies, run the following command:

```
pip install -r requirements.txt
```

## Usage

To use the LoRaWAN packet decoder, you can import the `LoRaWANDecoder` class from the `decoder` module and call its methods to decode and validate packets.

```python
from src.decoder import LoRaWANDecoder

decoder = LoRaWANDecoder()
packet = "your_hex_packet_here"
decoded_data = decoder.decode_packet(packet)
is_valid = decoder.validate_packet(packet)
```

## Running Tests

To run the unit tests for the decoder, use the following command:

```
pytest tests/test_decoder.py
```

## Contributing

Contributions are welcome! Please feel free to submit a pull request or open an issue for any enhancements or bug fixes.