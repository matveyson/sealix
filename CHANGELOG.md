# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-09

First release.

### Added

- `sealix init`: scans file names for likely secret files, shows a preview you can edit, creates a passphrase-protected key and optionally seals right away.
- `sealix seal`: restores unchanged values from the reveal cache without a key and prompts once only for new or changed plaintext. Exits with `2` when anything is left unencrypted.
- `sealix reveal`: decrypts in place after a fresh passphrase. Original ciphertext is cached before any plaintext is written.
- `sealix env -- <command>`: runs a command with decrypted `.env` values in its environment, without writing plaintext files.
- `sealix status`: reports sealed, revealed and mixed files, stale and orphaned reveal caches, and likely secret files that aren't configured.
- `sealix check [--staged]`: keyless validation for CI and pre-commit hooks. `--staged` checks the Git index with the staged configuration.
- `sealix passwd`: master-key rotation with a recovery journal; an interrupted rotation finishes without a passphrase. `--no-rotate` only changes the passphrase.
- Values mode for `.env`, strict JSON and restricted YAML 1.2. Full-file mode for any file.
- `sealix-skip` directives and `skip:` lists in the config.
- v1 wire format: Argon2id key wrapping (`SLXKEY`), HKDF-SHA-256 value and file keys, XChaCha20-Poly1305 envelopes (`SLX`, `SLXFILE`) padded to 32 bytes. Test vectors and a malformed-input corpus are included.
- Safe writes: atomic and fsynced replacement and a 64 MiB file limit. Symlinks, files with several hard links and files edited during a run are refused. A per-project advisory lock prevents concurrent runs.
