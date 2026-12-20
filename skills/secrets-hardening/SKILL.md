---
name: secrets-hardening
description: Keep credentials out of source, transcripts and unattended reach using a consent-gated encrypted store - an AES-GCM file whose key is wrapped by a key that demands a person at the screen on every decrypt (Windows - CNG key with a ProtectKey UI policy; macOS - Secure Enclave key with Touch ID / password), with tamper-protected readers. Use when asked to harden secret storage, set up or port such a store (Windows or Mac), move API keys out of .env files or the Keychain, add or rotate a credential, write a script that needs a secret, give a scheduled job or server its own credentials, audit a repo for plaintext secrets, or when you meet a plaintext secret file, a hardcoded key, or a request to read a secret value.
---

# Secrets hardening

The mechanism, helper sources and every known gotcha are per platform:

- **Windows:** [references/recipe-windows.md](references/recipe-windows.md) — CNG `ProtectKey`
  key, four pwsh 7 scripts.
- **macOS:** [references/recipe-macos.md](references/recipe-macos.md) — Secure Enclave key,
  one Swift helper (`assets/macos/`). Its Secure Enclave path is not yet tested on real
  hardware; say so when you set it up (§7 there).
- **Nobody at the screen** (scheduled jobs, CI, home servers):
  [references/unattended.md](references/unattended.md) — no gated store; per-job credentials.

Names below (`secret-get` / `secret get`, `secret-edit` / `secret edit`, `bin\`, `scripts\`,
`secrets.yaml.example`, `SECRET_ROTATION.md`) are the conventions the recipes use; a repo may
call them differently — look for the equivalents before assuming a repo has none.

## Rules that always apply (agent conduct)

1. **Never read a secret value.** Not the store, not a plaintext copy, not a `.env`, not
   "just to find the key name". Grepping a plaintext secrets file for a key name puts every
   value on that line into the transcript. Key names come from the tracked `*.example` file
   or the runbook.
2. **Never invoke a store reader** — the reader itself or any script that calls it (deploy,
   registry login, key printers, DB helpers, `secret run …`) — not even a "names only" mode:
   it decrypts to enumerate, so it raises the consent dialog. A consent dialog appearing
   during an agent turn is refused by definition; the only outcome is an interruption. Say
   which key the maintainer must supply and stop. The same goes for OS secret stores:
   `security find-generic-password` / `find-internet-password`, `cmdkey`, `op read`, and the
   like.
3. **A secret literal never lands in a tracked file** — code, chart template, compose file,
   appsettings, test fixture, doc, shell history. Chart templates read `.Values.secrets.*`
   behind `required`; apps read env vars / config keys; compose reads a host-only `.env`.
4. **Ignore entries for secret paths are permanent tombstones.** Never remove a
   `.gitignore` / `.gitsecrets` / permission-deny entry because the path no longer exists;
   the path can come back (old branch, restore, habit) and the entry costs nothing.
5. **Treat any credential that ships to users as public** (compiled into an installer,
   served from a blob, embedded in a client). Ask what it unlocks; scope it to one endpoint.
6. **Blank is missing, not a key.** Compose substitutes an unset `${Var}` as `""` with only a
   warning; a `Require...()` accessor must reject whitespace and throw at startup, not at
   use time.
7. **Never put a secret on a command line** (`--value`, `-p`). Use `--file` with a temp
   materialised inside `try/finally`, `--password-stdin`, or a hidden prompt.
8. **Never print a secret at startup** ("Connection string: …" banners in console apps are
   a common leak into container logs).
9. **A reader hands values to one named command, never to a shell or a printer.** A runner
   pointed at `env`, `printenv`, `sh -c 'echo $X'` or a debug dump turns one approval into a
   printed value. Bind each key to the commands allowed to receive it (macOS:
   `secret-run.allow`), and remember that whatever the child prints, whoever launched it
   reads.
10. **After hardening, rotate.** A key that ever sat in a plaintext file must be assumed
    seen — by agents, backups, sync clients. Moving it into the store protects the next
    value, not this one. Tell the maintainer to rotate, and to search agent transcripts
    (`~/.claude/projects/`), shell history and git history for the old values.

## When adding a credential to an already-hardened repo

- Add the key path to the tracked `secrets.yaml.example` with a comment: what consumes it,
  which runbook section rotates it. Never the value.
- Add a numbered section to `SECRET_ROTATION.md`: where to rotate at the provider, which
  key path(s), which deployments/hosts to redeploy, how to verify, when to revoke the old one.
- Wire it through the chart (`required` guard → Secret → env var) or the compose `.env`
  (`.example` tracked). Add a `Require<Name>()` accessor that treats blank as missing.
- Tell the maintainer to put the value in with `secret-edit` / `secret edit`; you cannot.
- Ask whether it is a production key or a dev/test key. Dev/test keys with low limits that
  are cheap to rotate may live in an ignored `.env` (tracked `.example`) — fewer prompts, and
  the gated store keeps its meaning: one prompt means something that matters is being read.

## When writing a script that needs a secret

- It belongs in `bin\` (the hardened directory), never `scripts\`. Moving it there is the
  decision point; after the move the maintainer re-runs the hardening script elevated
  (macOS: `sudo`), which installs it with the other readers.
- Read through the one reader (Windows: `& (Join-Path $PSScriptRoot 'secret-get.ps1') <key.path>`;
  macOS: `secret run --env NAME=<key.path> -- <cmd>`, or `secret get` piped into a stdin
  reader), release as late as possible, delete any materialised temp in `finally` / a `trap`.
- Make the failure mode explicit: either fail loudly, or catch and fall back so an
  unattended caller lands somewhere sensible instead of a blocked prompt.
- Add its path to the protected list in the hardening script.
- Human-facing output to stderr, the value alone to stdout, so `| clip` / `| pbcopy` carries only the value.

## When setting up or porting the store

Follow the platform recipe's checklist (Windows §7, macOS §8). In short: create the readers
from the templates/sources, name the key/env/paths for the product, put the tracked
`.example` + runbook + ignore tombstones + `.claude/settings.json` deny rules in place,
`init` → verify (**a prompt must appear**) → off-machine backup → remove the plaintext, then
harden the readers elevated / with `sudo`. State the costs up front: one approval per run,
nothing automated can ever read it, an elevated shell to change the readers, and the
off-machine backup **is** the disaster recovery. Windows needs pwsh 7; macOS needs a real Mac
with a Secure Enclave (not a VM).

Readers protected only inside the repo can be shadowed by renaming a folder above them
(tested on both platforms, 2026-12-20) — install them outside the repo under an
admin/root-owned chain. The macOS script does; the Windows recipe documents the hole and
the fix (§5) but its script does not do it yet: tell the maintainer.

### Layers — what each one actually stops

| Layer | Stops | Does not stop |
| --- | --- | --- |
| Permission deny rules (`Read(...)`, `Bash(secret get*)`) | the agent's own tools, by name | the same read spelled differently (`sh -c`, a script, `python -c`) |
| Hooks matching Bash text | more spellings | any spelling the pattern misses — a speed bump |
| Claude Code sandbox (`sandbox.enabled`, `Read` deny rules apply inside it; `allowUnsandboxedCommands: false`) | file reads by sandboxed Bash, whatever the spelling | macOS, Linux, WSL2 only — not native Windows; the docs call it "not a security boundary" |
| Gated store | every unattended read: no person, no value | a person approving a prompt they did not cause |
| Tamper-protected readers | editing the reader before your next approval | anything elevated |

Deny rules and hooks are worth having; never present them as the protection. The store is.

## When a machine must read secrets with nobody at the screen

Scheduled jobs, CI, home servers: the gated store cannot serve them and must not be weakened
to. Follow [references/unattended.md](references/unattended.md): one scoped, limited,
preferably short-lived credential per job, owned by a separate OS user the agent never runs
as, with a runbook entry.

## When auditing a repo

Look for: hardcoded keys/connection strings in source and tests, secrets in
`appsettings*.json`, committed `.env`, shell history files, `tempkey.*` / signing keys,
Dockerfiles or compose files with literals, CI logs echoing values, scripts that print a
secret, and `--value`/`-p` on command lines. Report locations and the runbook section each
needs; never quote the value. Rotation retires a leaked value; deleting the file does not.
