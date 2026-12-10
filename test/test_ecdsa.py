import json
import unittest
from hashlib import sha256
from pathlib import Path
from random import randbytes

from secp256k1lab.ecdsa import ecdsa_sign_der_low_s, ecdsa_verify_der_low_s
from secp256k1lab.keys import pubkey_gen_plain

# Known-answer test vectors for signing, as (comment, seckey, msghash, signature).
# The expected signatures were generated with libsecp256k1 (secp256k1_ecdsa_sign
# with the default nonce function), i.e. independently of the implementation
# under test.
# "s negated": the signer had to negate s to get a low-S signature.
KNOWN_ANSWER_TEST_VECTORS = [
    (
        "seckey=1, msghash=sha256(''); s not negated",
        "0000000000000000000000000000000000000000000000000000000000000001",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "3044022077c8d336572f6f466055b5f70f433851f8f535f6c4fc71133a6cfd71079d03b702200ed9f5eb8aa5b266abac35d416c3207e7a538bf5f37649727d7a9823b1069577",
    ),
    (
        "seckey=1, msghash=0; s negated",
        "0000000000000000000000000000000000000000000000000000000000000001",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "3045022100a0b37f8fba683cc68f6574cd43b39f0343a50008bf6ccea9d13231d9e7e2e1e4022011edc8d307254296264aebfc3dc76cd8b668373a072fd64665b50000e9fcce52",
    ),
    (
        "seckey=n-1, msghash=sha256('abc'); s negated",
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "304402204a8f571b7915171905f88275618335cea401a8ace744d71789c9361901afd13e022053a9847f0e51a8c2ec52c120db27476285baf27b2d97a0fb5b21174f6dc93ec5",
    ),
    (
        "seckey=13, msghash=sha256('abc'); s not negated",
        "000000000000000000000000000000000000000000000000000000000000000d",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "304502210082bdf842ab0e83f768f95975abf3e0991915f0beeb77a12d49ceda4c6861683f02200799623db5b3059785d48d35d7a0ec38df5cc751fe8c137cb3588f131c0d5917",
    ),
    (
        "seckey=0xdeadbeef.., msghash=2^256-1 (>= n, reduced mod n); s negated",
        "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "3045022100d3303d12bfec7b0b0ef2f7eac96642035917429ded32fe2eb0b9f392a55cb2520220089c0e36962b478965b56063c2c5cf3056d59a5c2d16c0c567c54b8a9bf5186b",
    ),
    (
        "seckey=3443, msghash=sha256('abc'); s negated, r and s short (31 bytes each)",
        "0000000000000000000000000000000000000000000000000000000000000d73",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "3042021f5d490ac3da5b4ecf84a853b0a4dbbb1a4b5ae482def8ccf03c50edcd400a46021f2f0a30fb0c7bbae1dcc39f96b53817f2abea0586af7a9286c0d32e1d879336",
    ),
]


class ECDSATests(unittest.TestCase):
    """Test ECDSA signatures."""

    def test_correctness(self):
        seckey = randbytes(32)
        pubkey = pubkey_gen_plain(seckey)
        message = b'this is some arbitrary message'
        msghash = sha256(message).digest()
        signature = ecdsa_sign_der_low_s(msghash, seckey)
        success = ecdsa_verify_der_low_s(msghash, pubkey, signature)
        self.assertTrue(success)

    def test_known_answer(self):
        # Signatures are deterministic (RFC6979 nonces), so we can compare exact bytes.
        # This pins the nonce derivation, the low-S normalization and the strict DER
        # encoding all at once.
        for comment, seckey_hex, msghash_hex, sig_hex in KNOWN_ANSWER_TEST_VECTORS:
            with self.subTest(comment=comment):
                seckey = bytes.fromhex(seckey_hex)
                msghash = bytes.fromhex(msghash_hex)
                sig_expected = bytes.fromhex(sig_hex)

                sig_actual = ecdsa_sign_der_low_s(msghash, seckey)
                self.assertEqual(sig_expected, sig_actual, "signature mismatch")
                pubkey = pubkey_gen_plain(seckey)
                self.assertTrue(ecdsa_verify_der_low_s(msghash, pubkey, sig_actual), "verification failed")

    def test_wycheproof_vectors(self):
        # Test against vectors from the Wycheproof repository
        # [https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/ecdsa_secp256k1_sha256_bitcoin_test.json]
        vectors_file = Path(__file__).parent / "vectors" / "wycheproof" / "ecdsa_secp256k1_sha256_bitcoin_test.json"
        with open(vectors_file, encoding='utf8') as jsonfile:
            vectors = json.load(jsonfile)
            for group in vectors['testGroups']:
                pubkey = bytes.fromhex(group['publicKey']['uncompressed'])
                for case in group['tests']:
                    with self.subTest(i=case['tcId']):
                        self.subtest_wycheproof_vectors_case(pubkey, case)

    def subtest_wycheproof_vectors_case(self, pubkey, case):
        msghash = sha256(bytes.fromhex(case['msg'])).digest()
        sig = bytes.fromhex(case['sig'])
        result_str = case['result']
        comment = case['comment']

        result = result_str == 'valid'
        assert result or result_str == 'invalid'
        result_actual = ecdsa_verify_der_low_s(msghash, pubkey, sig)
        if result:
            self.assertEqual(result, result_actual, f"ECDSA test vector ({comment}): verification failed unexpectedly")
        else:
            self.assertEqual(result, result_actual, f"ECDSA test vector ({comment}): verification succeeded unexpectedly")
