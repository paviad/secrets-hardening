# secrets-hardening

A [Claude Code](https://code.claude.com) skill for keeping deployment credentials out of
source, transcripts and unattended reach on a Windows or macOS development machine.

The pattern: one YAML of secrets, bulk-encrypted with AES-256-GCM; the AES key wrapped by a
non-exportable key that demands a person at the screen on **every decrypt**: on Windows an
RSA key in the CNG key store with a `ProtectKey` UI policy (a consent dialog); on macOS a
Secure Enclave key with `.userPresence` (Touch ID or the login password). Nothing running
without a person at the desktop can read a value — an agent, a scheduled task or a stray
script gets a blocked prompt and a failure. The readers allowed to open the store are made
admin/root-write-only so they cannot be tampered with before a legitimate approval.

The skill gives Claude:

- standing conduct rules (never read a value, never invoke a store reader, never commit a
  literal, keep ignore tombstones, blank is missing, nothing on a command line);
- checklists for adding a credential, writing a script that needs one, setting up or porting
  the store, and auditing a repo for plaintext secrets;
- a Windows reference: the crypto envelope, condensed PowerShell templates for the four
  scripts (`secret-init`, `secret-get`, `secret-edit`, `harden-secret-scripts`), the NTFS ACL
  hardening, and sixteen gotchas met in practice;
- a macOS reference with a one-file Swift helper (`secret init|get|run|edit|…`) and a `sudo`
  hardening script, plus a test record — the Secure Enclave path itself is **not yet tested
  on real hardware**;
- guidance for machines with nobody at the screen (scheduled jobs, CI, home servers):
  per-job, scoped, limited credentials instead of the gated store.

## Install

As a plugin (recommended):

```
/plugin marketplace add paviad/secrets-hardening
/plugin install secrets-hardening@secrets-hardening
```

Or copy the skill folder by hand:

```
git clone https://github.com/paviad/secrets-hardening
copy the folder skills/secrets-hardening into ~/.claude/skills/
```

## Use

Open the repo you want hardened and ask Claude in plain English — the skill triggers on the
task, not on a command:

- `Harden the secrets in this repo` — set the store up from scratch, or port it here.
- `Audit this repo for plaintext secrets` — find literals, `.env` files, missing tombstones.
- `Add a credential for <service>` — wires the key path, runbook entry and accessor; you
  supply the value yourself with `secret-edit` (macOS: `secret edit`).

Claude never reads a value and never invokes a store reader — every decrypt needs you at the
desktop to approve a consent dialog (Windows) or a Touch ID / password prompt (macOS).

## Layout

```
.claude-plugin/plugin.json          plugin manifest
.claude-plugin/marketplace.json     lets `/plugin marketplace add` point at this repo
skills/secrets-hardening/SKILL.md   the skill: rules and checklists
skills/secrets-hardening/references/recipe-windows.md   Windows: mechanism, script templates, gotchas
skills/secrets-hardening/references/recipe-macos.md     macOS: mechanism, helper, gotchas, test record
skills/secrets-hardening/references/unattended.md       machines with nobody at the screen
skills/secrets-hardening/assets/macos/secret.swift      the macOS helper (one file)
skills/secrets-hardening/assets/macos/harden-secret-scripts.sh   root-owned install of the readers
```

## Requirements of the pattern itself

Windows: PowerShell 7 and a TPM or the software key storage provider. macOS: a real Mac with
a Secure Enclave (T2 or Apple silicon; not a VM) and Xcode or the Command Line Tools to build
the helper. Both: an off-machine backup of every value — the key is non-exportable, so a
rebuilt machine cannot recover the ciphertext. Read the gotchas section of your platform's
recipe before adopting it.

## License

MIT — see [LICENSE](LICENSE).
