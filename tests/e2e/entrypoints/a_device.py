"""A phone in software. It signs as a real one does, and also what a real one refuses to."""

import json
from dataclasses import dataclass, field
from hashlib import sha256
from secrets import token_bytes

import cbor2
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.hashes import SHA256
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url

SITE = "https://a.test"
PRESENT, VERIFIED, SYNCABLE, SYNCED, HAS_KEY = 0x01, 0x04, 0x08, 0x10, 0x40


@dataclass
class Device:
    is_synced: bool = True
    is_verified: bool = True
    """If it looked at the face, or only that someone touched it"""
    attachment: str = "platform"
    id: bytes = field(default_factory=lambda: token_bytes(16))
    uses: int = 0
    handle: str = ""

    def __post_init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())

    def _said(self, kind: str, options: dict, origin: str, **more) -> bytes:
        challenge = options["challenge"]
        said = {"type": f"webauthn.{kind}", "challenge": challenge, "origin": origin}
        return json.dumps({**said, "crossOrigin": False, **more}).encode()

    def _state(self, site: str, more: int = 0) -> bytes:
        flags = PRESENT | more
        flags |= VERIFIED if self.is_verified else 0
        flags |= SYNCABLE | SYNCED if self.is_synced else 0
        hashed = sha256(site.encode()).digest()
        return hashed + bytes([flags]) + self.uses.to_bytes(4, "big")

    def _credential(self, **response) -> dict:
        name = bytes_to_base64url(self.id)
        return {
            "id": name,
            "rawId": name,
            "type": "public-key",
            "authenticatorAttachment": self.attachment,
            "clientExtensionResults": {},
            "response": response,
        }

    def create(self, options: dict, origin: str = SITE, site: str = "", **more) -> dict:
        self.handle = options["user"]["id"]
        point = self.key.public_key().public_numbers()
        x, y = point.x.to_bytes(32, "big"), point.y.to_bytes(32, "big")
        key = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: x, -3: y})
        state = self._state(site or options["rp"]["id"], HAS_KEY)
        state += bytes(16) + len(self.id).to_bytes(2, "big") + self.id + key
        made = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": state})
        return self._credential(
            clientDataJSON=bytes_to_base64url(
                self._said("create", options, origin, **more)
            ),
            attestationObject=bytes_to_base64url(made),
            transports=["internal", "hybrid", "something-new"],
        )

    def get(self, options: dict, origin: str = SITE, site: str = "", **more) -> dict:
        said = self._said("get", options, origin, **more)
        state = self._state(site or options["rpId"])
        signed = self.key.sign(state + sha256(said).digest(), ec.ECDSA(SHA256()))
        return self._credential(
            clientDataJSON=bytes_to_base64url(said),
            authenticatorData=bytes_to_base64url(state),
            signature=bytes_to_base64url(signed),
            userHandle=self.handle,
        )


def spoil(text: str) -> str:
    """The same length, with one bit changed"""
    data = bytearray(base64url_to_bytes(text))
    data[-1] ^= 1
    return bytes_to_base64url(bytes(data))
