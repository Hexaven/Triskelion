import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TRISKELION192 = load_module(
    "triskelion192", ROOT / "python" / "reference" / "triskelion192.py"
)
TRISKELION384 = load_module(
    "triskelion384", ROOT / "python" / "reference" / "triskelion384.py"
)


class Triskelion192Tests(unittest.TestCase):
    key = bytes(range(16))
    nonce = bytes(range(15, -1, -1))

    def test_fixed_vector(self):
        ad = b"header:triskelion-192"
        plaintext = b"Triskelion-192 Duplex Sponge AEAD test vector!"
        nonce, ciphertext, tag = TRISKELION192.aead_encrypt(
            self.key, plaintext, ad, self.nonce
        )

        self.assertEqual(nonce, self.nonce)
        self.assertEqual(
            ciphertext.hex(),
            "db8bba25c31920dae0ebdba4dfa2a793"
            "c80d880589beed2c669fa31bdffb9481"
            "af7e7661089f34d896b3d5efec52",
        )
        self.assertEqual(tag.hex(), "3733fb61f413d1eb3b79a506549f5cb1")
        self.assertEqual(
            TRISKELION192.aead_decrypt(
                self.key, nonce, ciphertext, tag, ad
            ),
            plaintext,
        )

    def test_boundary_lengths_and_tampering(self):
        source = bytes(range(33))
        for ad_len in (0, 1, 7, 8, 9, 15, 16, 17, 31):
            for plaintext_len in range(34):
                nonce, ciphertext, tag = TRISKELION192.aead_encrypt(
                    self.key,
                    source[:plaintext_len],
                    source[:ad_len],
                    self.nonce,
                )
                self.assertEqual(
                    TRISKELION192.aead_decrypt(
                        self.key, nonce, ciphertext, tag, source[:ad_len]
                    ),
                    source[:plaintext_len],
                )
                if ciphertext:
                    changed = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
                    with self.assertRaises(ValueError):
                        TRISKELION192.aead_decrypt(
                            self.key, nonce, changed, tag, source[:ad_len]
                        )

    def test_inverse(self):
        for seed in range(32):
            state = (
                (seed * 0x9E3779B97F4A7C15) & TRISKELION192.MASK,
                (seed * 0xD1B54A32D192ED03) & TRISKELION192.MASK,
                (seed * 0x94D049BB133111EB) & TRISKELION192.MASK,
            )
            self.assertEqual(
                TRISKELION192.triskelion192_inv(
                    *TRISKELION192.triskelion192_fwd(*state, 12), 12
                ),
                state,
            )


class Triskelion384Tests(unittest.TestCase):
    key = bytes(range(32))
    nonce = bytes(range(15, -1, -1))

    def test_paper_kats(self):
        state = TRISKELION384.triskelion384_fwd(0, 0, 0, 15)
        self.assertEqual(
            b"".join(word.to_bytes(16, "little") for word in state).hex(),
            "b85dc5d11260245f60bb9e9b5776752b"
            "161b7e8342e5de9d71c44388b4a1390a"
            "f470f063cd9d39222c5d4d9d0235c323",
        )
        ad = b"header:triskelion-384"
        plaintext = b"Triskelion-384 Duplex Sponge AEAD test vector!"
        _, ciphertext, tag = TRISKELION384.aead384_encrypt(
            self.key, plaintext, ad, self.nonce
        )
        self.assertEqual(
            ciphertext.hex(),
            "c8fc86a82af2605c6b8e6684a94ef87d"
            "fb3f79fca99b6143038c240bfb2f115b"
            "f128046fdead1ba25932018f1551",
        )
        self.assertEqual(
            tag.hex(),
            "0e905f29567ec2e1d23b72c54ddd53f8"
            "798a0be7b6feb920dfade2a04fe46f23",
        )

    def test_fixed_vector(self):
        ad = b"header:triskelion-384"
        plaintext = b"Triskelion-384 exploratory AEAD test vector!"
        nonce, ciphertext, tag = TRISKELION384.aead384_encrypt(
            self.key, plaintext, ad, self.nonce
        )

        self.assertEqual(nonce, self.nonce)
        self.assertEqual(
            ciphertext.hex(),
            "c8fc86a82af2605c6b8e6684a94ef85c"
            "025576587f158523f4d876cb9bcbab1d"
            "9c62a0fd9b456d9a219da5ca",
        )
        self.assertEqual(
            tag.hex(),
            "f40d0df8fd1603213266b044ed83b148"
            "ebbe205d1f35512aa07f9f55701b618f",
        )
        self.assertEqual(
            TRISKELION384.aead384_decrypt(
                self.key, nonce, ciphertext, tag, ad
            ),
            plaintext,
        )

    def test_boundary_lengths_and_tampering(self):
        source = bytes(range(49))
        for ad_len in (0, 1, 15, 16, 17, 31, 32, 33, 47):
            for plaintext_len in range(50):
                nonce, ciphertext, tag = TRISKELION384.aead384_encrypt(
                    self.key,
                    source[:plaintext_len],
                    source[:ad_len],
                    self.nonce,
                )
                self.assertEqual(
                    TRISKELION384.aead384_decrypt(
                        self.key, nonce, ciphertext, tag, source[:ad_len]
                    ),
                    source[:plaintext_len],
                )
                if ciphertext:
                    changed = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
                    with self.assertRaises(ValueError):
                        TRISKELION384.aead384_decrypt(
                            self.key, nonce, changed, tag, source[:ad_len]
                        )

    def test_tampered_inputs_are_rejected(self):
        ad = b"authenticated header"
        plaintext = b"authenticated payload"
        nonce, ciphertext, tag = TRISKELION384.aead384_encrypt(
            self.key, plaintext, ad, self.nonce
        )
        variants = (
            (bytes([self.key[0] ^ 1]) + self.key[1:], nonce, ciphertext, tag, ad),
            (self.key, bytes([nonce[0] ^ 1]) + nonce[1:], ciphertext, tag, ad),
            (self.key, nonce, ciphertext, tag, bytes([ad[0] ^ 1]) + ad[1:]),
            (self.key, nonce, ciphertext, bytes([tag[0] ^ 1]) + tag[1:], ad),
        )
        for key, changed_nonce, changed_ciphertext, changed_tag, changed_ad in variants:
            with self.assertRaises(ValueError):
                TRISKELION384.aead384_decrypt(
                    key,
                    changed_nonce,
                    changed_ciphertext,
                    changed_tag,
                    changed_ad,
                )

    def test_inverse(self):
        for seed in range(32):
            state = tuple(
                (seed + 1) * constant & TRISKELION384.MASK128
                for constant in (
                    0x9E3779B97F4A7C15F39CC0605CEDC835,
                    0xD1B54A32D192ED03C2D33D5FEEB14E1,
                    0x94D049BB133111EBA3F4F9E9D6F6E7E8,
                )
            )
            self.assertEqual(
                TRISKELION384.triskelion384_inv(
                    *TRISKELION384.triskelion384_fwd(*state, 15), 15
                ),
                state,
            )


if __name__ == "__main__":
    unittest.main()
