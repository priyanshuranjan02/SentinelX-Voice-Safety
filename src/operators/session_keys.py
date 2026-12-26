"""Versioned Fernet envelopes with a bounded legacy read window."""

import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken, MultiFernet


class SessionKeys:
    def __init__(self, active: str, previous: str = ""):
        self.keys = {}
        for secret in ([active, previous] if previous else [active]):
            if len(secret.strip()) < 32:
                raise ValueError("Invalid session encryption key")
            material = hashlib.sha256(secret.encode()).digest()
            kid = hashlib.sha256(b"sentinelx:key-id:" + material).hexdigest()[:32].encode()
            if kid in self.keys:
                raise ValueError("Duplicate session encryption key")
            self.keys[kid] = Fernet(base64.urlsafe_b64encode(material))
        self.active = next(iter(self.keys))

    def encrypt(self, value: bytes) -> bytes:
        return b"v1." + self.active + b"." + self.keys[self.active].encrypt(value)

    def decrypt(self, value: bytes) -> bytes:
        if b"." not in value:
            # The original persisted representation was a bare Fernet token.
            return MultiFernet(list(self.keys.values())).decrypt(value)
        version, _, body = value.partition(b".")
        kid, _, ciphertext = body.partition(b".")
        if version != b"v1" or kid not in self.keys or not ciphertext or b"." in ciphertext:
            raise InvalidToken
        return self.keys[kid].decrypt(ciphertext)
