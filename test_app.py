import time
import unittest

# The server implements its own TOTP and password hashing functions.
from webapp import (
    generate_password_hash,
    verify_password,
    generate_totp_secret,
    totp_token,
    verify_totp,
)


class TestAuthenticationComponents(unittest.TestCase):
    """Unit tests for critical authentication components."""

    def test_password_hashing(self):
        """Ensure password hashing and verification work correctly."""
        password = "s3cr3t"
        salt, hash_hex = generate_password_hash(password)
        # Hash should not equal the plain password
        self.assertNotEqual(hash_hex, password)
        # Correct password should verify
        self.assertTrue(verify_password(password, salt.hex(), hash_hex))
        # Incorrect password should fail
        self.assertFalse(verify_password("wrong", salt.hex(), hash_hex))

    def test_totp_generation_and_verification(self):
        """Ensure a generated TOTP can be verified within the valid window."""
        secret = generate_totp_secret()
        code = totp_token(secret)
        # Immediately verify the code
        self.assertTrue(verify_totp(code, secret))
        # Wait for the next interval (31 seconds) and verify new code with valid window
        time.sleep(31)
        new_code = totp_token(secret)
        # Old code should not verify with default window (valid_window=1 by default, so next and prev are accepted)
        # We'll test that we cannot verify a stale code if window=0
        self.assertFalse(verify_totp(code, secret, valid_window=0))
        # New code should verify with default window
        self.assertTrue(verify_totp(new_code, secret))


if __name__ == "__main__":
    unittest.main()