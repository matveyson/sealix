# Sealix

Sealix is an offline command-line tool for committing encrypted secrets to a
repository. Key names, structure, comments and non-string values stay readable,
so diffs and code review still make sense.

```dotenv
# .env, as committed
DATABASE_URL=SLX[v1:str:oKGio6SlpqeoqaqrrK2ur7Cx...]
PORT=8080
# sealix-skip
LOG_LEVEL=debug
```

- **Offline.** It needs no server, KMS or account. A project key is protected by a passphrase.
- **Diff-free round trips.** After `reveal` and then `seal`, values you didn't change keep byte-identical ciphertext. Restoring them needs no passphrase.
- **Byte-exact restoration.** Quotes, escapes and formatting come back exactly as they were.
- **Secrets stay out of files at run time.** `sealix env -- <command>` passes decrypted `.env` values to the command's environment without writing them to disk.

## Install

```sh
cargo install --git <repository-url> sealix
```

Or, from a checkout, `cargo install --path .`. Rust 1.89 or later is required.

## Quick start

```sh
cd my-project
sealix init                    # finds likely secret files, shows a preview, asks for a passphrase
git add .sealixrc.yaml .env    # commit the config and the sealed files
sealix env -- npm start        # asks for the passphrase; secrets go to the child process only
sealix reveal                  # always asks for the passphrase; writes plaintext in place
sealix seal                    # restores unchanged values; asks only if something changed
```

## Commands

| Command | What it does |
|---|---|
| `sealix init` | Scans file names for likely secrets, previews the proposed `.sealixrc.yaml`, creates the passphrase-protected key and optionally seals right away. It never overwrites an existing key. |
| `sealix seal [FILE...]` | Encrypts plaintext that policy selects. Values unchanged since `reveal` get their original ciphertext back without the key. It prompts once only if new or changed plaintext needs encrypting. |
| `sealix reveal [FILE...]` | Decrypts configured files in place. It always asks for a fresh passphrase. |
| `sealix env [-f FILE]... -- CMD...` | Runs `CMD` with the decrypted `.env` values in its environment. Files load in config order, the last definition wins, and these values override inherited variables. |
| `sealix status [FILE...]` | Shows which files are sealed, revealed or mixed, plus stale reveal caches and likely secret files that aren't configured. |
| `sealix check [--staged]` | Validates without a key, for CI and hooks. It fails when a managed file contains plaintext or a broken envelope. `--staged` checks the Git index, using the staged config. |
| `sealix passwd [--no-rotate]` | Rotates the master key and re-encrypts all managed ciphertext. `--no-rotate` only changes the passphrase. |

Exit codes: `0` success, `1` error, `2` incomplete, unverified or blocked. For
example, `seal` exits with `2` when plaintext was left unencrypted because no
passphrase was available.

## Configuration

`.sealixrc.yaml` sits at the project root and is committed:

```yaml
version: 1
project: my-app
id: "6f1c2a7e-3b9d-4c8e-a1f0-5d2b7c9e4a31"
key: "SLXKEY[v1:...]"
files:
  - path: ".env*"
    mode: values
    exclude: [".env.example"]
  - path: "config/**/*.json"
    mode: values
    skip: ["host", "description"]
  - path: "secrets/*.pem"
    mode: full
```

- In `values` mode, only string scalars are encrypted. Numbers, booleans and nulls stay readable; to protect a numeric secret, quote it.
- In `full` mode, the whole file becomes one `SLXFILE[v1:...]` envelope. Use it for any file type.
- In globs, `*` stays within one directory and `**` crosses directories. If overlapping patterns give a file conflicting modes, Sealix stops with an error before changing anything.
- `skip:` lists exempt keys by exact name.

### Supported formats in `values` mode

- **`.env`:** split at the first `=`. Values can be quoted with `"` or `'`, with no escape sequences, and must fit on one line. `#` starts a comment only after whitespace. `export KEY=value` works. There is no `${VAR}` expansion.
- **JSON:** strict JSON. Ciphertext is written as a JSON string.
- **YAML (restricted):** block mappings and sequences, single-line plain or quoted scalars, and comments. YAML 1.2 core schema applies, so `yes` and `on` are strings and get encrypted. Anything outside this subset is rejected, and the file is left untouched: anchors, aliases, tags, block scalars, flow collections, merge keys and multiple documents.

### Directives

```dotenv
# sealix-skip: HOST, PORT      <- in the top comment block: skip these keys in the whole file
# sealix-skip                  <- skip the next value
LOG_LEVEL=debug
```

Unknown `sealix-*` comments produce a warning.

## Pre-commit hook

```sh
printf '#!/bin/sh\nexec sealix check --staged\n' > .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

## How it works

- Each project has a random 256-bit master key. It is wrapped with a key derived from your passphrase by Argon2id (64 MiB, 3 passes by default) and stored as `SLXKEY[v1:...]`.
- Separate value and file keys are derived from the master key with HKDF-SHA-256. Each value is encrypted with XChaCha20-Poly1305 and a fresh random nonce. Short values are padded to 32 bytes, so a PIN and a password look the same length.
- Envelopes carry no file, key or project binding, so ciphertext can be copied between fields of the same format.
- **Reveal cache.** `reveal` saves each original ciphertext and an HMAC fingerprint of its plaintext in your user state directory (outside the repository, private to you) before writing plaintext. `seal` restores values whose fingerprint still matches.
- **Recovery.** File writes are atomic and fsynced. Symlinks, files with several hard links and files edited while Sealix runs are refused. Key rotation keeps a recovery journal; if it is interrupted, run `sealix passwd` again to finish without a passphrase.

## Limitations

- Sealix guards against passive repository readers and accidental plaintext commits *while files are sealed*. It does not guard against malicious code running as your user, a running application that has received secrets, or files outside the configured scope.
- Encryption cannot remove secrets from existing Git history, backups or editor copies. After a rotation, old ciphertext in history can still be decrypted with the old passphrase. Rotate exposed credentials at their providers.
- Anyone with the repository can try to guess the passphrase offline. Use a strong one.
- Passphrases are read only from a terminal. There is no environment variable or argument for them yet.
- A value starting with `SLX[` is always treated as ciphertext, never as plaintext.
- `check` without a key validates structure only, so a fake `SLX[...]` value passes.
- JSON and YAML files are storage only: `env` injects `.env` files only.
- Release 0.1 has no background agent and no `set` command. Change secrets with `reveal`, edit, then `seal`.

## Prior art

[SOPS](https://github.com/getsops/sops) encrypts structured configuration and
runs commands with it. [dotenvx](https://dotenvx.com) encrypts dotenv files.
[git-crypt](https://github.com/AGWA/git-crypt) encrypts whole files
transparently in Git. Sealix aims at byte-exact scalar restoration, ciphertext
reuse without Git diffs, and simple offline passphrase onboarding.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option.
