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

    def load_or_create(self, name: str, algorithm: str) -> KeyPair:
        stem = f"{name}-{algorithm}"
        key_file = self.directory / f"{stem}.key.json"
        if key_file.exists():
            try:
                kp = load_keypair(key_file)
                if kp.algorithm == algorithm:
                    return kp
            except (ValueError, OSError):
                pass
            self.notice = f"regenerated {stem} (file was unreadable)"
        with UnifiedSigner(algorithm) as s:
            kp = s.generate_keypair()
        self._store(stem, kp)
        return kp

    def _store(self, stem: str, kp: KeyPair) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        self.directory.chmod(0o700)
        with tempfile.TemporaryDirectory(dir=self.directory, prefix=".tmp-") as tmp:
            pub, key = save_keypair(Path(tmp) / stem, kp)  # key file is created with mode 0600
            os.replace(pub, self.directory / pub.name)
            os.replace(key, self.directory / key.name)
