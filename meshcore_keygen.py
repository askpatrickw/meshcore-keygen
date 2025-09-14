#!/usr/bin/env python3
import argparse
import hashlib
import os
import sys
import time

from nacl.signing import SigningKey

def expanded_from_seed(seed: bytes) -> bytes:
    """RFC 8032 expanded secret: clamped scalar (a) || prefix (second half of SHA-512)."""
    h = hashlib.sha512(seed).digest()          # 64 bytes
    a = bytearray(h[0:32])                     # first half
    # Clamp per RFC 8032 §5.1.5 (Ed25519):
    a[0]  &= 0b1111_1000
    a[31] &= 0b0111_1111
    a[31] |= 0b0100_0000
    prefix = h[32:64]                          # second half
    return bytes(a) + prefix                   # 64 bytes total

def generate_with_prefix(prefix_upper: str):
    """Return (tries, elapsed_s, pub_hex_upper, expanded_hex_upper).

    Note: tries includes the successful attempt.
    """
    tries = 0
    start = time.time()
    while True:
        tries += 1
        seed = os.urandom(32)
        sk = SigningKey(seed)
        pub = sk.verify_key.encode()
        pub_hex = pub.hex().upper()
        if pub_hex.startswith(prefix_upper):
            elapsed = time.time() - start
            expanded = expanded_from_seed(seed)
            return tries, elapsed, pub_hex, expanded.hex().upper()

def main():
    parser = argparse.ArgumentParser(
        description=(
            "Generate an Ed25519 keypair whose PUBLIC key (hex, uppercase) starts with a specified vanity prefix.\n"
            "Outputs only:\n"
            "  PUBLIC=<32-byte uppercase hex public key>\n"
            "  PRIVATE=<64-byte uppercase hex private key (expanded per RFC 8032: clamped scalar || prefix)>\n"
        ),
        usage="%(prog)s PREFIX [--show-stats]",
        epilog="Example: %(prog)s AC123 --show-stats"
    )
    parser.add_argument(
        "prefix",
        nargs="?",
        help="Vanity prefix (hex). Case-insensitive; matched against UPPERCASE public key hex."
    )
    parser.add_argument(
        "--show-stats",
        action="store_true",
        help="Print try count and elapsed time to stderr."
    )

    args = parser.parse_args()

    if args.prefix is None:
        parser.print_usage(sys.stderr)
        print("Error: a hex prefix is required.\n", file=sys.stderr)
        parser.exit(2)

    # Validate prefix is hex
    prefix_in = args.prefix
    if any(c not in "0123456789abcdefABCDEF" for c in prefix_in):
        print(f"Error: prefix must be non-empty hex (0-9, A-F); got '{prefix_in}'.", file=sys.stderr)
        sys.exit(2)

    prefix_upper = prefix_in.upper()

    # Sanity check: public keys are 32 bytes => 64 hex chars.
    if len(prefix_upper) > 64:
        print("Error: prefix longer than 64 hex chars cannot match a 32-byte public key.", file=sys.stderr)
        sys.exit(2)

    tries, elapsed, pub_hex, expanded_hex = generate_with_prefix(prefix_upper)

    if args.show_stats:
        rate = (tries / elapsed) if elapsed > 0 else 0.0
        print(f"matched after {tries} tries in {elapsed:.2f}s (~{rate:.0f} keys/s)", file=sys.stderr)

    print(f"PUBLIC={pub_hex}")
    print(f"PRIVATE={expanded_hex}")
    print("\nMeshcore Serial CLI Command:")
    print(f"set prv.key {expanded_hex}")

if __name__ == "__main__":
    main()
