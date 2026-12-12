<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/hero-dark.svg" />
  <img src="./assets/hero-light.svg" width="100%" alt="Sealix: your AI agent needs your code, not your credentials. API_KEY becomes an SLX envelope when sealed." />
</picture>

### Your AI agent needs your code, not your credentials.

Sealix keeps your secrets encrypted at rest and your config files readable and editable.<br>
Your app gets the secrets at runtime. 100% local: no servers, no accounts, no plaintext `.env` left lying around.

[![CI](https://img.shields.io/github/actions/workflow/status/matveyson/sealix/ci.yml?branch=main&style=flat-square&label=ci&labelColor=B9311A)](https://github.com/matveyson/sealix/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-1F2328?style=flat-square&labelColor=B9311A)](#license)
[![Rust](https://img.shields.io/badge/rust-1.89%2B-1F2328?style=flat-square&labelColor=B9311A&logo=rust&logoColor=white)](https://www.rust-lang.org)
[![Local](https://img.shields.io/badge/100%25-local-1F2328?style=flat-square&labelColor=B9311A)](#why)
[![Platforms](https://img.shields.io/badge/platforms-linux%20·%20macOS%20·%20windows-1F2328?style=flat-square&labelColor=B9311A)](#install)

[Why](#why) · [Install](#install) · [Quick start](#quick-start) · [Working with agents](#working-with-agents) · [Commands](#commands) · [How it works](#how-it-works) · [Limitations](#limitations) · [Testing](#testing)

</div>

<br>

```console
$ cat .env                          # what your agent reads
# Production database
DATABASE_URL=SLX[v1:str:oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3Udb42JNMpRmN…]
STRIPE_KEY=SLX[v1:str:oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3_iLyUkhlVFnb…]
# sealix-skip
LOG_LEVEL=debug

$ sealix reveal                     # an agent's command, with no terminal attached
sealix: error: a passphrase is required, but no terminal is attached

$ sealix env -- npm run dev         # you, at your terminal
Passphrase:                         # secrets go to the app's environment, not to disk
```

## Why

Coding agents read your working tree, and `.gitignore` doesn't stop them. A
plaintext `.env` is one `cat` or one "let me check the config" away from the
model's context. From there it can reach the provider's logs, a transcript, a
pasted snippet or a commit.

Agents aren't the only readers. A compromised dependency or a malicious install
script can read your development environment too. Keeping secrets encrypted
while you don't need them limits what any of these can find, without changing
how your project is laid out.

The usual fixes cost you something. You can hide the file from the agent, and
then it can't help with configuration. You can move secrets to a vault, and
then you have a service to run and every developer needs access to it. Or you
can encrypt whole files, and then nobody can review a diff.

Sealix takes a different route:

- **Values encrypted in place.** Keys, comments and structure stay readable, in `.env`, JSON and YAML, and so do numbers, booleans and nulls. Your agent still sees the shape and types of your config, so it can write a typed config loader or an env schema, or add a setting, without seeing a secret value.
- **Decrypting needs your passphrase, typed at a terminal.** Sealix never stores it and doesn't accept it from an environment variable, an argument or a file. Agent tools usually run commands without a terminal, so `sealix reveal` and `sealix env` stop before decrypting anything.
- **Clean Git diffs.** After `reveal`, edit, `seal`, values you didn't touch get their original ciphertext back, byte for byte, without the passphrase. `git diff` shows only the values you changed.
- **Secrets at runtime, 100% local.** `sealix env -- <command>` runs your app with the decrypted values in its environment, without writing a plaintext file. Sealix never touches the network: no external service, server or account, and it works offline.

| Sealix helps against | Sealix doesn't protect against |
|---|---|
| Secrets reaching an agent's context, and from there its logs, when it reads your files | Hostile code running as your user, or an agent that can type into your terminal |
| Plaintext secrets sitting in configured files | Secrets in a running process's environment, or in files you left revealed |
| Committing unencrypted values in managed files, with the [pre-commit hook](#pre-commit-hook) | Secrets already in Git history, backups or editor copies |
| | Someone who has, or guesses, your passphrase |

The details are in [Limitations](#limitations).

## Install

Prebuilt binaries for Linux, macOS and Windows are on the
[releases page](https://github.com/matveyson/sealix/releases/latest).

Or install it from [crates.io](https://crates.io/crates/sealix) with Cargo (Rust 1.89 or later):

```sh
cargo install --locked sealix
```

## Quick start

```sh
cd my-project
sealix init                    # finds likely secret files, previews the config, asks for a passphrase
sealix seal                    # encrypts the configured files (a no-op if init already sealed them)
sealix check                   # fails if any managed file still holds plaintext
sealix env -- npm run dev      # runs your app with the secrets, after a passphrase prompt

git add .sealixrc.yaml .env    # stage the config and the sealed files
sealix check --staged          # confirm that what you're about to commit is sealed
```

To change a secret, reveal, edit and seal again:

```mermaid
flowchart LR
    S["sealed files<br/>(committed)"] -- "sealix reveal<br/>passphrase, always" --> P["plaintext on disk"]
    P -- "edit" --> P
    P -- "sealix seal<br/>passphrase only if something changed" --> S
    S -- "sealix env -- cmd<br/>passphrase" --> C["child process<br/>environment"]
    P -. "ciphertext + fingerprints" .-> K[("reveal cache<br/>outside the repo")]
    K -. "unchanged values restored" .-> S
```

## Working with agents

| Your agent can | Your agent can't |
|---|---|
| Read and edit config structure, key names and comments | Read secret values in sealed files |
| Add a new key as plaintext, for you to seal | Decrypt from a command with no terminal attached |
| Run `sealix status`, `sealix check` and `sealix seal` | Get `seal` to report success while plaintext is left (exit `2`) |
| Restore unchanged values with `sealix seal`, without the passphrase | |

Tell your agent how it works, in `AGENTS.md`, `CLAUDE.md` or your tool's
equivalent:

```markdown
## Secrets
- Values like `SLX[v1:str:...]` are encrypted with Sealix. Don't edit, decode or delete them.
- `sealix status` and `sealix check` show what is sealed; you can run them.
- Running the app needs secrets: ask me to run `sealix env -- <command>`.
- To add a secret, add the key with a placeholder and ask me to set it and run `sealix seal`.
```

**Habits that keep the protection on:**
- Prefer `sealix env -- <command>` over `sealix reveal`. Revealed files are plaintext on disk, and your agent can read them.
- After a reveal, run `sealix seal` before you hand the session back. `sealix status` lists anything left revealed.
- Install the [pre-commit hook](#pre-commit-hook), so plaintext in managed files gets flagged before it's committed.

## Commands

| Command | What it does |
|---|---|
| `sealix init` | Scans file names for likely secrets, previews the proposed `.sealixrc.yaml` (you can add, remove or change entries), creates the passphrase-protected key and optionally seals right away. It never overwrites an existing key. |
| `sealix seal [FILE...]` | Encrypts plaintext that policy selects. Unchanged values are restored from the reveal cache. It prompts once only if new or changed plaintext needs encrypting. |
| `sealix reveal [FILE...]` | Decrypts configured files in place. It always asks for a fresh passphrase. |
| `sealix env [-f FILE]... -- CMD...` | Runs `CMD` with the decrypted `.env` values in its environment. Files load in config order, the last definition wins, and these values override inherited variables. |
| `sealix status [FILE...]` | Shows which files are sealed, revealed or mixed, plus stale reveal caches and likely secret files that aren't configured. |
| `sealix check [--staged]` | Validates without a key, for CI and hooks. It fails when a managed file contains plaintext or a broken envelope. `--staged` checks the Git index, using the staged config. |
| `sealix passwd [--no-rotate]` | Rotates the master key and re-encrypts all managed ciphertext. `--no-rotate` only changes the passphrase. |

**Exit codes:** `0` success · `1` error · `2` incomplete, unverified or
blocked. For example, `seal` exits with `2` when plaintext was left
unencrypted because no passphrase was available. It never claims success it
didn't achieve.

## Configuration

`.sealixrc.yaml` sits at the project root and is committed:

```yaml
version: 1
project: my-app
id: "6f1c2a7e-3b9d-4c8e-a1f0-5d2b7c9e4a31"
key: "SLXKEY[v1:...]"            # the master key, wrapped by your passphrase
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

| Mode | Encrypts | Leaves readable |
|---|---|---|
| `values` | String scalars | Keys, structure, comments, numbers, booleans, nulls |
| `full` | The whole file, as one `SLXFILE[v1:...]` | Nothing |

In globs, `*` stays within one directory and `**` crosses directories. If
overlapping patterns give a file conflicting modes, Sealix stops with an error
before changing anything. To protect a numeric secret, quote it.

<details>
<summary><b>Supported formats in <code>values</code> mode</b></summary>

<br>

- **`.env`:** split at the first `=`. Values can be quoted with `"` or `'`, with no escape sequences, and must fit on one line. `#` starts a comment only after whitespace. `export KEY=value` works. There is no `${VAR}` expansion.
- **JSON:** strict JSON. Ciphertext is written as a JSON string. Exceptions go in `skip:` lists, because JSON has no comments.
- **YAML (restricted):** block mappings and sequences, single-line plain or quoted scalars, and comments. YAML 1.2 core schema applies, so `yes` and `on` are strings and get encrypted. Anything outside this subset is rejected, and the file is left untouched: anchors, aliases, tags, block scalars, flow collections, merge keys and multiple documents.

</details>

<details>
<summary><b>Directives</b></summary>

<br>

```dotenv
# sealix-skip: HOST, PORT      <- in the top comment block: skip these keys in the whole file
HOST=localhost
# sealix-skip                  <- skip the next value
LOG_LEVEL=debug
```

Names match exactly. Unknown `sealix-*` comments produce a warning, so a typo
doesn't silently do nothing.

</details>

## Pre-commit hook

If you already have a `pre-commit` hook, or use a hook manager such as Husky,
Lefthook or pre-commit, add `sealix check --staged` to it. Otherwise, install
one:

```sh
(set -C; printf '#!/bin/sh\nexec sealix check --staged\n' > .git/hooks/pre-commit) &&
  chmod +x .git/hooks/pre-commit    # stops with "file exists" rather than replace a hook
```

The hook blocks commits that would contain plaintext in managed files, even if
you sealed the working tree after staging. It warns when `.sealixrc.yaml`
changes, because an edited config can quietly narrow what gets encrypted.

`git commit --no-verify` skips the hook, so also run `sealix check` in CI.

## How it works

```mermaid
flowchart TB
    PW["your passphrase"] -- "Argon2id<br/>64 MiB · 3 passes" --> WK["wrapping key"]
    WK -- "XChaCha20-Poly1305" --> SK["SLXKEY[v1:…]<br/>in .sealixrc.yaml"]
    SK -. "unwraps" .-> MK["master key<br/>256-bit, random"]
    MK -- "HKDF-SHA-256<br/>sealix/v1/value" --> VK["value key"]
    MK -- "HKDF-SHA-256<br/>sealix/v1/file" --> FK["file key"]
    VK --> V["SLX[v1:str:…]<br/>one per value"]
    FK --> F["SLXFILE[v1:…]<br/>one per file"]
```

- **Encryption.** Every value is encrypted with XChaCha20-Poly1305 and a fresh random nonce. The exact source bytes, quotes and escapes included, go inside the ciphertext. Values are padded to a multiple of 32 bytes, so ciphertext reveals a value's length only roughly.
- **No binding.** An envelope isn't tied to a file path or a field name, so ciphertext can be moved between fields and between files of the same format in one project. It still only decrypts under that project's master key. The trade-off: encryption proves a value is genuine, not that it sits in the field it was sealed in, so someone with write access could swap two sealed values unnoticed.
- **Reveal cache.** Before `reveal` writes any plaintext, it saves each original ciphertext and an HMAC fingerprint of its plaintext. The cache lives in your user state directory, outside the repository and private to you. `seal` restores a value when its fingerprint still matches.
- **Safe writes.** Files are replaced atomically and fsynced. Symlinks, files with several hard links and files edited while Sealix runs are refused. An OS advisory lock keeps two Sealix commands from running in one project at once.
- **Rotation.** `passwd` stages every re-encrypted file in a recovery journal before replacing anything. If it is interrupted, run `sealix passwd` again to finish without a passphrase.

## Limitations

Sealix keeps plaintext out of what an agent *reads* from sealed files. It is not
a sandbox for an agent, or any other code, that is actively trying to break out.

- **While files are revealed**, plaintext is on disk and anything running as your user can read it, agents included.
- **A process you started with `sealix env`** has its secrets in its environment. Same-user tools can inspect that environment, for example `/proc/<pid>/environ` on Linux, and so can the process itself, for example by logging it.
- **Your passphrase is the boundary.** An agent that can type into your terminal, or that you give the passphrase to, can decrypt. The terminal-only prompt is a guard against accidents, not a security boundary against hostile code running as you.
- **Files outside the configured scope** aren't protected. `sealix status` and `sealix check` warn about likely secret files that aren't configured.
- Encryption cannot remove secrets from existing Git history, backups or editor copies. After a rotation, old ciphertext in history can still be decrypted with the old passphrase. Rotate exposed credentials at their providers.
- Anyone with the repository can try to guess the passphrase offline. Use a strong one.
- Passphrases are read only from a terminal. There is no environment variable or argument for them yet.
- A value starting with `SLX[` is always treated as ciphertext, never as plaintext.
- `check` without a key validates structure only, so a fake `SLX[...]` value passes.
- JSON and YAML files are storage only: `env` injects `.env` files only.
- Release 0.1 has no background agent and no `set` command. Change secrets with `reveal`, edit, then `seal`. Both are [planned for 0.2](#roadmap).

## Testing

The tests cover the cases that matter most when a tool rewrites your secret
files:

| Case | Where |
|---|---|
| Without a terminal, `reveal` and `env` refuse to decrypt, and `seal` exits `2` instead of claiming success while plaintext is left | [`src/commands/reveal.rs`](src/commands/reveal.rs), [`src/commands/env.rs`](src/commands/env.rs), [`src/commands/seal.rs`](src/commands/seal.rs) |
| `reveal` then `seal` with no edits gives byte-identical files, without the passphrase | [`src/commands/seal.rs`](src/commands/seal.rs) |
| Fault injection stops `reveal`, `seal` and `passwd` after each write step; no ciphertext is lost, and an interrupted rotation finishes without the passphrase | [`src/commands/crash_tests.rs`](src/commands/crash_tests.rs) |
| Revealed values are the exact source bytes: quotes, escapes, CRLF | [`src/commands/reveal.rs`](src/commands/reveal.rs), [`src/transform.rs`](src/transform.rs) |
| `check --staged` judges the Git index, not the working tree | [`src/commands/check.rs`](src/commands/check.rs) |
| The v1 wire format matches fixed vectors, and malformed envelopes fail with the expected error | [`tests/crypto_vectors.rs`](tests/crypto_vectors.rs), [`tests/fixtures`](tests/fixtures) |

Run them all with `cargo test --locked`. The tests show these cases hold for the
scenarios they simulate; they aren't proof against every possible filesystem
failure.

**Know a case that isn't covered?** Open an issue, or better, a pull request
with a test. Malformed envelopes take one line each in
[`tests/fixtures/malformed`](tests/fixtures/malformed): `<expected error> <envelope>`.
Format edge cases, such as a quoting style, a YAML construct or a line ending,
go next to the parser tests in [`src/formats`](src/formats).

## Roadmap

Planned, not promised: details may change.

**0.2 (planned)**
- **Session agent.** `sealix unlock` keeps the master key in memory for a fixed time, 4 hours by default, so you don't type your passphrase for every command. `sealix lock` or `sealix seal` ends the session.
  - `reveal`, `unlock` and `passwd` still ask for your passphrase every time.
  - `env`, `seal` and `set` use the unlocked session without a prompt. That holds for any command running as your user, agents included: while a session is unlocked, an agent's `sealix env -- <command>` gets your secrets. Unlock only when you need to, and lock before you hand work to an agent.
  - Without a session, everything works as in 0.1.
- **`sealix set KEY [VALUE]`.** Change a single secret without revealing the file, while a session is unlocked.

**Later**
- More formats in `values` mode: TOML, INI, Java properties, JSONC and JSON5, and more of YAML (block scalars, anchors).
- A way to pass the passphrase in CI.
- Non-interactive `init`.

Missing something? [Open an issue](https://github.com/matveyson/sealix/issues).

## Prior art

- [SOPS](https://github.com/getsops/sops) encrypts structured configuration and runs commands with it.
- [dotenvx](https://dotenvx.com) encrypts dotenv files.
- [git-crypt](https://github.com/AGWA/git-crypt) encrypts whole files transparently in Git.

Sealix focuses on local development: offline onboarding with a passphrase,
config that stays readable, byte-exact restoration of every value, ciphertext
reuse so unchanged secrets don't show up in Git diffs, and decryption only at
an interactive terminal, to keep secrets away from coding agents.

## Reporting security issues

Please report vulnerabilities privately, through
[GitHub security advisories](https://github.com/matveyson/sealix/security/advisories/new),
not in a public issue.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option.
