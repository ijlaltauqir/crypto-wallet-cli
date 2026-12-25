"""Tests for crypto-wallet-cli. Run with: python -m unittest"""

import contextlib
import io
import json
import os
import stat
import tempfile
import unittest
from dataclasses import replace
from unittest import mock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

import crypto_wallet_cli as cw

PASSPHRASE = "correct horse battery"


def key(number: int) -> ec.EllipticCurvePrivateKey:
    """A fixed private key. Never do this for a real key: small numbers are easy to guess."""
    return ec.derive_private_key(number, cw.CURVE)


ALI, SARA = key(1111), key(2222)


def address(private_key: ec.EllipticCurvePrivateKey) -> str:
    return cw.address_of(cw.public_key_bytes(private_key))


class FastScryptTestCase(unittest.TestCase):
    """The real scrypt setting is slow on purpose, so most tests use a tiny one."""

    def setUp(self) -> None:
        cheap = mock.patch.object(cw, "SCRYPT_COST", 2**4)
        cheap.start()
        self.addCleanup(cheap.stop)


class KeyAndAddressTests(unittest.TestCase):
    def test_known_public_keys(self) -> None:
        # Published points of secp256k1. The last private key is the highest one there is,
        # so this also checks CURVE_ORDER.
        x = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        known = {
            1: "02" + x,
            2: "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
            cw.CURVE_ORDER - 1: "03" + x,
        }
        for number, public_key in known.items():
            with self.subTest(private_key=number):
                self.assertEqual(cw.public_key_bytes(key(number)).hex(), public_key)

    def test_each_key_has_its_own_address(self) -> None:
        self.assertEqual(address(ALI), address(key(1111)))
        self.assertNotEqual(address(ALI), address(SARA))
        self.assertRegex(address(ALI), r"^learn[0-9a-f]{48}$")

    def test_address_can_be_typed_in_capitals(self) -> None:
        self.assertEqual(cw.parse_address(address(ALI).upper()), address(ALI))

    def test_every_single_typing_mistake_is_noticed(self) -> None:
        good = address(ALI)
        for position in range(len(cw.ADDRESS_PREFIX), len(good)):
            wrong = "0" if good[position] != "0" else "1"
            with self.subTest(position=position), self.assertRaisesRegex(ValueError, "typing"):
                cw.parse_address(good[:position] + wrong + good[position + 1 :])

    def test_other_kinds_of_address_are_errors(self) -> None:
        for text in ("", "learn", "0x" + "0" * 40, address(ALI)[:-1], address(ALI) + "0"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                cw.parse_address(text)


class SignatureTests(unittest.TestCase):
    def test_signed_message_is_valid(self) -> None:
        for message in ("Ali pays Sara 5", "", "علی", "two\nlines"):
            with self.subTest(message=message):
                self.assertIsNone(cw.find_problem(cw.sign(ALI, message), address(ALI)))

    def test_changed_message_is_rejected(self) -> None:
        signed = replace(cw.sign(ALI, "Ali pays Sara 5"), message="Ali pays Sara 500")
        self.assertIn("does not match the message", cw.find_problem(signed, address(ALI)))

    def test_any_changed_byte_of_the_signature_is_rejected(self) -> None:
        signed = cw.sign(ALI, "hello")
        for position in range(64):
            with self.subTest(position=position):
                changed = bytearray(signed.signature)
                changed[position] ^= 1
                forged = replace(signed, signature=bytes(changed))
                self.assertIsNotNone(cw.find_problem(forged, address(ALI)))

    def test_forger_with_another_key_is_rejected(self) -> None:
        # Sara's own signature is valid, but it does not come from Ali's address.
        forged = cw.sign(SARA, "Ali pays Sara 500")
        self.assertIsNone(cw.find_problem(forged, address(SARA)))
        self.assertIn("does not belong", cw.find_problem(forged, address(ALI)))
        # Writing Ali's public key next to Sara's signature does not help either.
        mixed = replace(forged, public_key=cw.public_key_bytes(ALI))
        self.assertIn("does not match the message", cw.find_problem(mixed, address(ALI)))

    def test_only_the_small_twin_of_a_signature_is_valid(self) -> None:
        # Signing uses a random number, so many rounds are needed to see both cases.
        for _ in range(20):
            signed = cw.sign(ALI, "hello")
            s = int.from_bytes(signed.signature[32:], "big")
            self.assertLessEqual(s, cw.CURVE_ORDER // 2)
            twin = signed.signature[:32] + (cw.CURVE_ORDER - s).to_bytes(32, "big")
            self.assertIsNotNone(cw.find_problem(replace(signed, signature=twin), address(ALI)))

    def test_zero_signature_is_rejected(self) -> None:
        signed = replace(cw.sign(ALI, "hello"), signature=bytes(64))
        self.assertIsNotNone(cw.find_problem(signed, address(ALI)))

    def test_signature_only_counts_with_the_message_prefix(self) -> None:
        # A signature for the same bytes without the prefix, as another program might make.
        der = ALI.sign(b"hello", ec.ECDSA(hashes.SHA256()))
        r, s = cw.decode_dss_signature(der)
        s = min(s, cw.CURVE_ORDER - s)
        raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        signed = cw.SignedMessage("hello", cw.public_key_bytes(ALI), raw)
        self.assertIsNotNone(cw.find_problem(signed, address(ALI)))


class EncryptionTests(FastScryptTestCase):
    def test_unlock_gives_the_same_key_back(self) -> None:
        # Key 1 checks that the zeros in front of a small number are kept.
        for number in (1, 1111, cw.CURVE_ORDER - 1):
            with self.subTest(private_key=number):
                private_key = cw.unlock(cw.lock(key(number), PASSPHRASE), PASSPHRASE)
                self.assertEqual(private_key.private_numbers().private_value, number)

    def test_wrong_passphrase_is_an_error(self) -> None:
        wallet = cw.lock(ALI, PASSPHRASE)
        for passphrase in ("", "Correct horse battery", PASSPHRASE + " "):
            with self.subTest(passphrase=passphrase):
                with self.assertRaisesRegex(ValueError, "wrong passphrase"):
                    cw.unlock(wallet, passphrase)

    def test_any_changed_field_is_noticed(self) -> None:
        wallet = cw.lock(ALI, PASSPHRASE)
        changes = {
            # The attack that matters most: show the owner somebody else's address.
            "public_key": cw.public_key_bytes(SARA),
            "salt": bytes(16),
            "nonce": bytes(12),
            "encrypted_key": bytes(48),
        }
        for name, value in changes.items():
            with self.subTest(field=name), self.assertRaisesRegex(ValueError, "was changed"):
                cw.unlock(replace(wallet, **{name: value}), PASSPHRASE)

    def test_salt_and_nonce_are_new_every_time(self) -> None:
        first, second = cw.lock(ALI, PASSPHRASE), cw.lock(ALI, PASSPHRASE)
        self.assertNotEqual(first.salt, second.salt)
        self.assertNotEqual(first.nonce, second.nonce)
        self.assertNotEqual(first.encrypted_key, second.encrypted_key)


class RealScryptTests(unittest.TestCase):
    def test_real_setting_is_strong_and_works(self) -> None:
        self.assertGreaterEqual(cw.SCRYPT_COST, 2**17)
        private_key = cw.unlock(cw.lock(ALI, PASSPHRASE), PASSPHRASE)
        self.assertEqual(address(private_key), address(ALI))


class CommandLineTests(FastScryptTestCase):
    def setUp(self) -> None:
        super().setUp()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.wallet = os.path.join(folder.name, "wallet.json")
        self.signed = os.path.join(folder.name, "signed.json")
        self.changed = os.path.join(folder.name, "changed.json")

    def cli(self, *args: str, typed: tuple[object, ...] = ()) -> tuple[int, str]:
        """Run a command. `typed` holds what the user types at the passphrase prompts."""
        output = io.StringIO()
        prompt = mock.patch.object(cw.getpass, "getpass", side_effect=typed)
        with prompt, contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = cw.main(list(args))
        return code, output.getvalue()

    def create(self) -> str:
        """Create a wallet and return its address."""
        code, output = self.cli("create", self.wallet, typed=(PASSPHRASE, PASSPHRASE))
        self.assertEqual(code, 0)
        return output.split("Address: ")[1].strip()

    def write(self, path: str, text: str) -> None:
        with open(path, "w", encoding="utf-8") as file:
            file.write(text)

    def test_create_sign_verify_then_tamper(self) -> None:
        owner = self.create()
        self.assertIn(owner, self.cli("show", self.wallet)[1])
        code, _ = self.cli("sign", self.wallet, "hello", self.signed, typed=(PASSPHRASE,))
        self.assertEqual(code, 0)
        code, output = self.cli("verify", self.signed, owner)
        self.assertEqual((code, output), (0, 'VALID: this address signed "hello"\n'))
        self.assertEqual(self.cli("tamper", self.signed, "bye", self.changed)[0], 0)
        code, output = self.cli("verify", self.changed, owner)
        self.assertEqual(code, 1)
        self.assertIn("REJECTED: the signature", output)
        code, output = self.cli("verify", self.signed, address(SARA))
        self.assertEqual(code, 1)
        self.assertIn("REJECTED: it was signed with a key", output)

    def test_secrets_are_never_printed_or_saved(self) -> None:
        with mock.patch.object(cw.ec, "generate_private_key", return_value=ALI):
            code, output = self.cli("create", self.wallet, typed=(PASSPHRASE, PASSPHRASE))
        self.assertEqual(code, 0)
        output += self.cli("show", self.wallet)[1]
        output += self.cli("sign", self.wallet, "hello", self.signed, typed=(PASSPHRASE,))[1]
        for path in (self.wallet, self.signed):
            with open(path, encoding="utf-8") as file:
                output += file.read()
        self.assertNotIn(PASSPHRASE, output)
        self.assertNotIn(f"{1111:064x}", output)

    @unittest.skipIf(os.name == "nt", "Windows does not use these file permissions")
    def test_only_the_owner_can_read_the_wallet(self) -> None:
        self.create()
        self.assertEqual(stat.S_IMODE(os.stat(self.wallet).st_mode), 0o600)

    def test_bad_new_passphrases_create_nothing(self) -> None:
        for typed in (("short",), (PASSPHRASE, PASSPHRASE + "x"), (KeyboardInterrupt,)):
            with self.subTest(typed=typed):
                code, _ = self.cli("create", self.wallet, typed=typed)
                self.assertEqual(code, 130 if typed == (KeyboardInterrupt,) else 2)
                self.assertFalse(os.path.exists(self.wallet))

    def test_wrong_passphrase_signs_nothing(self) -> None:
        self.create()
        code, output = self.cli("sign", self.wallet, "hello", self.signed, typed=("wrong",))
        self.assertEqual(code, 2)
        self.assertIn("wrong passphrase", output)
        self.assertFalse(os.path.exists(self.signed))

    def test_nothing_is_ever_overwritten(self) -> None:
        self.create()
        self.write(self.signed, "keep me")
        with open(self.wallet, encoding="utf-8") as file:
            before = file.read()
        # No passphrase is typed in: the commands must stop before they ask.
        self.assertEqual(self.cli("create", self.wallet)[0], 2)
        self.assertEqual(self.cli("sign", self.wallet, "hello", self.signed)[0], 2)
        # The check while saving must hold on its own too.
        with self.assertRaises(FileExistsError):
            cw.save_wallet(cw.lock(ALI, PASSPHRASE), self.wallet)
        with open(self.wallet, encoding="utf-8") as file:
            self.assertEqual(file.read(), before)
        with open(self.signed, encoding="utf-8") as file:
            self.assertEqual(file.read(), "keep me")

    def test_bad_files_are_errors_and_never_valid(self) -> None:
        cw.save_signed(cw.sign(ALI, "hello"), self.signed)
        with open(self.signed, encoding="utf-8") as file:
            good = json.load(file)
        missing = {name: value for name, value in good.items() if name != "signature"}
        bad_files = {
            "not json": "{oops",
            "nested too deep": "[" * 200_000,
            "not an object": "[]",
            "missing field": json.dumps(missing),
            "extra field": json.dumps({**good, "address": address(ALI)}),
            "message is a number": json.dumps({**good, "message": 5}),
            "message is not real text": json.dumps({**good, "message": "\ud800"}),
            "signature is too short": json.dumps({**good, "signature": "00"}),
            "signature has spaces": json.dumps({**good, "signature": "00 " * 42 + "  "}),
            "key is not on the curve": json.dumps({**good, "public_key": "02" + "f" * 64}),
        }
        for name, text in bad_files.items():
            with self.subTest(file=name):
                self.write(self.changed, text)
                # Use the address of the key in the file, so that check cannot hide others.
                public_key = json.loads(text)["public_key"] if name.startswith("key") else None
                expected = cw.address_of(bytes.fromhex(public_key)) if public_key else address(ALI)
                code, output = self.cli("verify", self.changed, expected)
                self.assertEqual(code, 2)
                self.assertNotIn("VALID", output)

    def test_wallet_and_signed_message_cannot_be_mixed_up(self) -> None:
        owner = self.create()
        cw.save_signed(cw.sign(ALI, "hello"), self.signed)
        self.assertEqual(self.cli("verify", self.wallet, owner)[0], 2)
        self.assertEqual(self.cli("show", self.signed)[0], 2)
        with open(self.wallet, encoding="utf-8") as file:
            fields = json.load(file)
        self.write(self.changed, json.dumps({**fields, "format": "something else"}))
        self.assertEqual(self.cli("show", self.changed)[0], 2)

    def test_missing_file_and_mistyped_address(self) -> None:
        self.assertEqual(self.cli("show", self.wallet)[0], 2)
        cw.save_signed(cw.sign(ALI, "hello"), self.signed)
        code, output = self.cli("verify", self.signed, address(ALI)[:-1] + "x")
        self.assertEqual(code, 2)
        self.assertNotIn("REJECTED", output)

    def test_verify_escapes_control_characters(self) -> None:
        cw.save_signed(cw.sign(ALI, "\x1b[2Jcleared"), self.signed)
        code, output = self.cli("verify", self.signed, address(ALI))
        self.assertEqual(code, 0)
        self.assertNotIn("\x1b", output)


if __name__ == "__main__":
    unittest.main()
