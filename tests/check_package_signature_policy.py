"""Run pacman signature policy checks against a built package on Arch."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def check_policy(package: Path, work: Path) -> None:
    readme = Path(__file__).resolve().parents[1] / "README.md"
    config, = re.findall(
        r"```ini\n(\[options\]\nInclude = /etc/pacman\.conf\n.*?)```",
        readme.read_text(),
        re.DOTALL,
    )
    host_config = work / "host.conf"
    host_config.write_text("[options]\nLocalFileSigLevel = Optional TrustAll\n")
    local_config = work / "doorman.conf"
    local_config.write_text(config.replace("/etc/pacman.conf", str(host_config)))
    policy = subprocess.check_output(
        ["pacman-conf", "--config", str(local_config), "LocalFileSigLevel"],
        text=True,
    ).splitlines()
    if set(policy) != {"PackageRequired", "PackageTrustedOnly"}:
        raise RuntimeError(f"Unexpected effective local signature policy: {policy}")

    signer = work / "signer"
    keyring = work / "pacman-gnupg"
    signer.mkdir(mode=0o700)
    keyring.mkdir(mode=0o700)
    db = work / "db"
    (db / "local").mkdir(parents=True)
    gpg = ["gpg", "--batch", "--no-tty"]
    signing_gpg = [*gpg, "--homedir", str(signer)]
    verifying_gpg = [*gpg, "--homedir", str(keyring)]
    identity = "Doorman CI package signer"
    signed = work / "signed.pkg.tar.zst"
    unsigned = work / "unsigned.pkg.tar.zst"
    tampered = work / "tampered.pkg.tar.zst"
    for target in (signed, unsigned, tampered):
        shutil.copyfile(package, target)
    signature = Path(f"{signed}.sig")

    pacman = [
        "pacman", "--config", str(local_config), "-U", "--print", "-dd",
        "--dbpath", str(db), "--gpgdir", str(keyring),
        "--logfile", str(work / "pacman.log"),
    ]

    def check(label: str, artifact: Path, error: str | None = None) -> None:
        result = subprocess.run(
            [*pacman, str(artifact)], capture_output=True, text=True,
            env={**os.environ, "LC_ALL": "C"},
        )
        if error is None:
            result.check_returncode()
        elif result.returncode != 1 or error not in result.stderr:
            raise RuntimeError(f"{label}: unexpected result {result.returncode}: {result.stderr}")
        print(f"ok: {label}")

    try:
        subprocess.run(
            [*signing_gpg, "--pinentry-mode", "loopback", "--passphrase", "",
             "--quick-generate-key", identity, "rsa2048", "sign", "1d"],
            check=True,
        )
        public_key = subprocess.check_output([*signing_gpg, "--export", identity])
        key_info = subprocess.check_output(
            [*signing_gpg, "--with-colons", "--list-keys", identity], text=True,
        )
        fingerprint = next(row.split(":")[9] for row in key_info.splitlines()
                           if row.startswith("fpr:"))
        subprocess.run([*signing_gpg, "--detach-sign", str(signed)], check=True)
        subprocess.run([*verifying_gpg, "--import"], input=public_key, check=True)
        verification = subprocess.check_output(
            [*verifying_gpg, "--status-fd", "1", "--verify", str(signature), str(signed)],
            text=True,
        )
        if f"VALIDSIG {fingerprint}" not in verification or "TRUST_UNDEFINED" not in verification:
            raise RuntimeError("Expected a valid signature with undefined key trust")

        check("valid signature from untrusted key rejected", signed, "PGP signature")
        subprocess.run(
            [*verifying_gpg, "--import-ownertrust"],
            input=f"{fingerprint}:6:\n", text=True, check=True,
        )
        check("valid signature from trusted key accepted", signed)
        check("missing signature rejected", unsigned, "missing required signature")
        shutil.copyfile(signature, Path(f"{tampered}.sig"))
        with tampered.open("ab") as file:
            file.write(b"\0")
        check("tampered package rejected", tampered, "PGP signature")
    finally:
        for home in (signer, keyring):
            subprocess.run(["gpgconf", "--homedir", str(home), "--kill", "all"])


if __name__ == "__main__":
    package, = sys.argv[1:]
    with tempfile.TemporaryDirectory(prefix="doorman-signature-policy-") as scratch:
        check_policy(Path(package), Path(scratch))
