"""Persistent key store behind ``pqc-pdf ui --recording``.

Keys live in one private directory so fingerprints repeat across resets and restarts. A file
that is unreadable, damaged or holds another algorithm is treated as absent: the key is
regenerated, the file replaced atomically and the event reported in :attr:`notice`.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from pqc_sign.crypto_wrapper import KeyPair, UnifiedSigner, load_keypair, save_keypair


class RecordingKeys:
    def __init__(self, directory: Path):
        self.directory = Path(directory)
        self.notice: str | None = None

    def load(self, name: str, algorithm: str) -> KeyPair | None:
        """The stored key pair, or None (with a notice if a file was there but unusable)."""
        stem = f"{name}-{algorithm}"
        key_file = self.directory / f"{stem}.key.json"
        if not key_file.exists():
            return None
        try:
            kp = load_keypair(key_file)
            if kp.algorithm == algorithm:
                return kp
        except (ValueError, OSError):
            pass
        self.notice = f"regenerated {stem} (file was unreadable)"
        return None

    def save(self, name: str, kp: KeyPair) -> None:
        self._store(f"{name}-{kp.algorithm}", kp)

    def load_or_create(self, name: str, algorithm: str) -> KeyPair:
        kp = self.load(name, algorithm)
        if kp is None:
            with UnifiedSigner(algorithm) as s:
                kp = s.generate_keypair()
            self.save(name, kp)
        return kp

    def _store(self, stem: str, kp: KeyPair) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        self.directory.chmod(0o700)
        with tempfile.TemporaryDirectory(dir=self.directory, prefix=".tmp-") as tmp:
            pub, key = save_keypair(Path(tmp) / stem, kp)  # key file is created with mode 0600
            os.replace(pub, self.directory / pub.name)
            os.replace(key, self.directory / key.name)
