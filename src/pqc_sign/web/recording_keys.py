"""Persistent key store behind ``pqc-pdf ui --recording``.

Keys live in one private directory so fingerprints repeat across resets and restarts. A file
that is unreadable, damaged or holds another algorithm is treated as absent: the key is
regenerated, the file replaced atomically and the event reported in :attr:`notice`.
Opening the store makes the directory private (0700) and removes temporary directories left by
an interrupted write.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

from pqc_sign.crypto_wrapper import KeyPair, UnifiedSigner, load_keypair, save_keypair


class RecordingKeys:
    def __init__(self, directory: Path):
        self.directory = Path(directory)
        self._events: list[str] = []
        self.directory.mkdir(parents=True, exist_ok=True)
        self.directory.chmod(0o700)
        for leftover in self.directory.glob(".tmp-*"):
            shutil.rmtree(leftover, ignore_errors=True)

    @property
    def notice(self) -> str | None:
        """What was regenerated since the last :meth:`clear_notice`, or None."""
        return "; ".join(self._events) or None

    def clear_notice(self) -> None:
        self._events.clear()

    def load(self, name: str, algorithm: str) -> KeyPair | None:
        """The stored key pair, or None (with a notice if a file was there but unusable)."""
        stem = f"{name}-{algorithm}"
        key_file = self.directory / f"{stem}.key.json"
        if not key_file.exists():
            return None
        try:
            kp = load_keypair(key_file)
        except (ValueError, OSError):
            self._events.append(f"regenerated {stem} (file was unreadable)")
            return None
        if kp.algorithm != algorithm:
            self._events.append(f"regenerated {stem} (file holds a {kp.algorithm} key)")
            return None
        return kp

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
        with tempfile.TemporaryDirectory(dir=self.directory, prefix=".tmp-") as tmp:
            pub, key = save_keypair(Path(tmp) / stem, kp)  # key file is created with mode 0600
            os.replace(pub, self.directory / pub.name)
            os.replace(key, self.directory / key.name)
