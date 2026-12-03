# Traceability — review finding → change → proof → release

One row per finding or requirement. Update the row in the same change that
closes it; a row with an empty *Proof* cell is not closed. Verify a release
with `scripts/release-verify <pkg>`.

| ID | Source | Finding / requirement | Change (commit) | Proof | Release / reply |
|----|--------|-----------------------|-----------------|-------|-----------------|
| F-1 | marketplace #15997, HANCORE on `cb9fca6` (High) | Root installer consumed agent-writable checkout files (C source, broker, unit) → user→root | `232c5ec` delete `doorman-install-askpass`; `e4b3efd`/`0eecaac` package under `/usr/lib`; PR #2 merged `604f9b8` | no privileged script in the repo reads the checkout; CI `package` job builds and lists the 7 installed files | v0.1.0 (tag `f9dab88`); reply comment 7346750231 |
| F-1a | cloud review of PR #2 | AUR + sha256 still lets a same-user build be installed by `sudo pacman -U` | `438fe79` (design/plan/README/SPEC) → signed package model; `42124fc` signing key + fingerprint | `scripts/release-verify`: valid signature, one-byte-flipped copy rejected; live `pacman -U` rejected tampered, accepted signed | v0.1.0 release assets (pkg + `.sig`) |
| F-1b | namcap | Setgid helper lacked FULL RELRO | `cd277cf` `-fPIE -pie -Wl,-z,relro,-z,now` | `release-verify` "helper PIE + full RELRO"; namcap no `E:` | v0.1.0 |
| F-1c | live migration 2026-12-02 | Old `/etc` unit + `/usr/local/lib` install must migrate cleanly | `c6e5176` `.install` `_migrate_old_deployment` | old paths gone; service active as `doorman` from `/usr/lib/systemd/system`; sockets 0660 with expected groups; `doorman-sudo id` → `uid=0` (correct password only) | — |
| F-1d | [marketplace #15997, review of `fa56ec9`](https://github.com/omacom/omarchy-plugin-marketplace/issues/15997#issuecomment-7376595932) | A host can allow unsigned local packages | README install and update pass a root-owned pacman config with `LocalFileSigLevel = Required TrustedOnly` | `pacman-conf` reports `PackageRequired` and `PackageTrustedOnly`. With a temporary keyring and a host policy of `Optional TrustAll`, `pacman -U --print` accepted v0.1.0 only after trusting its signing key. It rejected the valid signature before trust was established, the unsigned copy, and the tampered copy with its original signature | Privileged retest and marketplace review pending |
| R-1 | SPEC §6 | Identity = peer effective GID (`SO_PEERCRED`); not contested by the reviewer | unchanged since PR #1 (`f108332`) | `tests/test_broker.py` (38 tests) | — |
