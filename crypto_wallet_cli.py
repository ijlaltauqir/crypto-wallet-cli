"""crypto-wallet-cli: a key pair, an address and signed messages. For learning, not real funds."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass, replace

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

# The curve that Bitcoin and Ethereum use, and how many private keys it has.
CURVE = ec.SECP256K1()
CURVE_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

# Real wallets do not accept addresses that start like this, so nobody can send real
# money to one by mistake.
ADDRESS_PREFIX = "learn"

# Signed together with every message. Without it, a signature made here could also be a
# valid signature for something else, such as a payment in another program.
MESSAGE_PREFIX = b"crypto-wallet-cli message v1\n"

WALLET_FORMAT = "crypto-wallet-cli wallet v1"
MIN_PASSPHRASE_LENGTH = 12

# How hard it is to turn a passphrase into an encryption key. These settings need about
# 128 MB of memory for each guess, which slows down someone who stole the file.
SCRYPT_COST = 2**17
SCRYPT_BLOCK_SIZE = 8
SCRYPT_PARALLEL = 1


@dataclass(frozen=True)
class Wallet:
    """A key pair as it is stored: the private key is only there in encrypted form."""

    public_key: bytes
    salt: bytes
    nonce: bytes
    encrypted_key: bytes


@dataclass(frozen=True)
class SignedMessage:
    message: str
    public_key: bytes
    signature: bytes


def public_key_bytes(private_key: ec.EllipticCurvePrivateKey) -> bytes:
    return private_key.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint)


def address_of(public_key: bytes) -> str:
    """Shorten a public key to an address: 20 bytes of its hash, then a 4 byte checksum."""
    body = hashlib.sha256(public_key).digest()[:20]
    return ADDRESS_PREFIX + (body + checksum(body)).hex()


def checksum(body: bytes) -> bytes:
    return hashlib.sha256(ADDRESS_PREFIX.encode("ascii") + body).digest()[:4]


def parse_address(text: str) -> str:
    """Check the shape and the checksum, so a typing mistake is not taken for a forgery."""
    text = text.lower()
    if not text.startswith(ADDRESS_PREFIX):
        raise ValueError(f"an address must start with {ADDRESS_PREFIX}")
    raw = parse_hex(text.removeprefix(ADDRESS_PREFIX), 24, "the rest of the address")
    if checksum(raw[:20]) != raw[20:]:
        raise ValueError("the address has a typing mistake, its checksum is wrong")
    return text


def encryption_key(passphrase: str, salt: bytes) -> bytes:
    scrypt = Scrypt(salt, length=32, n=SCRYPT_COST, r=SCRYPT_BLOCK_SIZE, p=SCRYPT_PARALLEL)
    return scrypt.derive(passphrase.encode("utf-8"))


def wallet_header(public_key: bytes) -> bytes:
    # Not secret, but AES-GCM protects it together with the private key. So nobody can
    # swap the public key in the file without unlock noticing.
    return WALLET_FORMAT.encode("ascii") + public_key


def lock(private_key: ec.EllipticCurvePrivateKey, passphrase: str) -> Wallet:
    """Encrypt a private key with a passphrase."""
    secret = private_key.private_numbers().private_value.to_bytes(32, "big")
    public_key = public_key_bytes(private_key)
    # Both must be new every time. The salt makes equal passphrases give different keys,
    # and using a nonce twice with the same key would break AES-GCM.
    salt, nonce = os.urandom(16), os.urandom(12)
    cipher = AESGCM(encryption_key(passphrase, salt))
    encrypted_key = cipher.encrypt(nonce, secret, wallet_header(public_key))
    return Wallet(public_key, salt, nonce, encrypted_key)


def unlock(wallet: Wallet, passphrase: str) -> ec.EllipticCurvePrivateKey:
    cipher = AESGCM(encryption_key(passphrase, wallet.salt))
    try:
        secret = cipher.decrypt(
            wallet.nonce, wallet.encrypted_key, wallet_header(wallet.public_key)
        )
    except InvalidTag as error:
        # AES-GCM cannot tell these two apart, so the message must not pretend to know.
        raise ValueError("wrong passphrase, or the wallet file was changed") from error
    return ec.derive_private_key(int.from_bytes(secret, "big"), CURVE)


def sign(private_key: ec.EllipticCurvePrivateKey, message: str) -> SignedMessage:
    data = MESSAGE_PREFIX + message.encode("utf-8")
    r, s = decode_dss_signature(private_key.sign(data, ec.ECDSA(hashes.SHA256())))
    # Every ECDSA signature has a twin, (r, order - s), that is valid too. Always using
    # the smaller s leaves exactly one form, the same rule Bitcoin and Ethereum wallets follow.
    s = min(s, CURVE_ORDER - s)
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return SignedMessage(message, public_key_bytes(private_key), signature)


def is_signature_valid(signed: SignedMessage) -> bool:
    r = int.from_bytes(signed.signature[:32], "big")
    s = int.from_bytes(signed.signature[32:], "big")
    if s > CURVE_ORDER // 2:
        return False
    public_key = ec.EllipticCurvePublicKey.from_encoded_point(CURVE, signed.public_key)
    data = MESSAGE_PREFIX + signed.message.encode("utf-8")
    try:
        public_key.verify(encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


def find_problem(signed: SignedMessage, address: str) -> str | None:
    """Return why a signed message does not come from this address, or None if it does."""
    # Both checks are needed. Anyone can make a valid signature with a key of their own,
    # so the key must also be the one behind the address.
    if address_of(signed.public_key) != address:
        return "it was signed with a key that does not belong to this address"
    if not is_signature_valid(signed):
        return "the signature does not match the message"
    return None


def save_fields(fields: dict[str, str], path: str) -> None:
    # O_EXCL fails if the file exists, because overwriting a wallet would destroy its key.
    # Mode 600 lets only you read the file (Windows ignores this).
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with open(descriptor, "w", encoding="utf-8") as file:
        json.dump(fields, file, indent=2)
        file.write("\n")


def load_fields(path: str, names: set[str]) -> dict[str, str]:
    """Read a JSON file that must hold exactly these fields, all of them text."""
    with open(path, encoding="utf-8") as file:
        try:
            fields = json.load(file)
        except (ValueError, RecursionError) as error:
            raise ValueError("the file is not valid JSON") from error
    if not isinstance(fields, dict) or set(fields) != names:
        raise ValueError("the file does not have exactly the expected fields")
    if not all(isinstance(value, str) for value in fields.values()):
        raise ValueError("the file has a field that is not text")
    return fields


def parse_hex(text: str, size: int, name: str) -> bytes:
    # bytes.fromhex alone would also accept spaces and the wrong length.
    if not re.fullmatch(f"[0-9a-fA-F]{{{size * 2}}}", text):
        raise ValueError(f"{name} must be exactly {size * 2} characters from 0-9 and a-f")
    return bytes.fromhex(text)


def save_wallet(wallet: Wallet, path: str) -> None:
    fields = {
        "format": WALLET_FORMAT,
        "public_key": wallet.public_key.hex(),
        "salt": wallet.salt.hex(),
        "nonce": wallet.nonce.hex(),
        "encrypted_key": wallet.encrypted_key.hex(),
    }
    save_fields(fields, path)


def load_wallet(path: str) -> Wallet:
    fields = load_fields(path, {"format", "public_key", "salt", "nonce", "encrypted_key"})
    if fields["format"] != WALLET_FORMAT:
        raise ValueError("this is not a wallet format that this program knows")
    return Wallet(
        public_key=parse_hex(fields["public_key"], 33, "public_key"),
        salt=parse_hex(fields["salt"], 16, "salt"),
        nonce=parse_hex(fields["nonce"], 12, "nonce"),
        # 32 bytes of private key and the 16 byte tag that AES-GCM adds.
        encrypted_key=parse_hex(fields["encrypted_key"], 48, "encrypted_key"),
    )


def save_signed(signed: SignedMessage, path: str) -> None:
    fields = {
        "message": signed.message,
        "public_key": signed.public_key.hex(),
        "signature": signed.signature.hex(),
    }
    save_fields(fields, path)


def load_signed(path: str) -> SignedMessage:
    fields = load_fields(path, {"message", "public_key", "signature"})
    return SignedMessage(
        message=fields["message"],
        public_key=parse_hex(fields["public_key"], 33, "public_key"),
        signature=parse_hex(fields["signature"], 64, "signature"),
    )


def ask_new_passphrase() -> str:
    # Typed at a prompt and never given as an argument, because arguments end up in the
    # shell history and other users can see them in the process list.
    passphrase = getpass.getpass("New passphrase: ")
    if len(passphrase) < MIN_PASSPHRASE_LENGTH:
        raise ValueError(f"the passphrase must have at least {MIN_PASSPHRASE_LENGTH} characters")
    if getpass.getpass("Same passphrase again: ") != passphrase:
        raise ValueError("the two passphrases are not the same")
    return passphrase


def refuse_existing(path: str) -> None:
    # save_fields refuses too. This only avoids asking for a passphrase for nothing.
    if os.path.exists(path):
        raise ValueError(f"{path} already exists, not overwriting it")


def run(args: argparse.Namespace) -> int:
    if args.command == "create":
        refuse_existing(args.wallet)
        wallet = lock(ec.generate_private_key(CURVE), ask_new_passphrase())
        save_wallet(wallet, args.wallet)
        print(f"Created {args.wallet}, its private key is encrypted")
        print(f"Address: {address_of(wallet.public_key)}")
    elif args.command == "show":
        wallet = load_wallet(args.wallet)
        print(f"Address:    {address_of(wallet.public_key)}")
        print(f"Public key: {wallet.public_key.hex()}")
    elif args.command == "sign":
        refuse_existing(args.signed)
        wallet = load_wallet(args.wallet)
        private_key = unlock(wallet, getpass.getpass("Passphrase: "))
        save_signed(sign(private_key, args.message), args.signed)
        print(f"Saved the signed message in {args.signed}")
    elif args.command == "tamper":
        save_signed(replace(load_signed(args.signed), message=args.message), args.new_file)
        print(f"Saved a copy with a different message in {args.new_file}. Now run verify.")
    elif args.command == "verify":
        address = parse_address(args.address)
        signed = load_signed(args.signed)
        problem = find_problem(signed, address)
        if problem:
            print(f"REJECTED: {problem}")
            return 1
        # JSON escapes control characters, so a message cannot drive the terminal.
        print(f"VALID: this address signed {json.dumps(signed.message)}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="A small wallet that signs messages. For learning, not real funds."
    )
    commands = parser.add_subparsers(dest="command", required=True)

    create = commands.add_parser("create", help="make a new key pair and encrypt it")
    create.add_argument("wallet", help="the new JSON file for the wallet")
    show = commands.add_parser("show", help="print the address and the public key")
    show.add_argument("wallet", help="the JSON file that holds the wallet")
    signing = commands.add_parser("sign", help="sign a message")
    signing.add_argument("wallet", help="the JSON file that holds the wallet")
    signing.add_argument("message", help="the text to sign")
    signing.add_argument("signed", help="the new JSON file for the signed message")
    verify = commands.add_parser("verify", help="check who signed a message")
    verify.add_argument("signed", help="the JSON file that holds the signed message")
    # The address is typed in and never read from the file: a forger would simply write
    # an address that fits the forged signature.
    verify.add_argument("address", help="the address you expect")
    attack = commands.add_parser("tamper", help="change a signed message, to test verify")
    attack.add_argument("signed", help="the JSON file that holds the signed message")
    attack.add_argument("message", help="the new text")
    attack.add_argument("new_file", help="the new JSON file for the changed copy")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return run(args)
    except (OSError, ValueError) as error:
        # Exit code 2, not 1: a message that could not be checked was not rejected.
        print(f"error: {error}", file=sys.stderr)
        return 2
    except (EOFError, KeyboardInterrupt):
        # Someone pressed Ctrl+D or Ctrl+C at the passphrase prompt.
        print("stopped", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
