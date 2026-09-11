---
name: secrets-hardening
description: Keep credentials out of source, transcripts and unattended reach using a consent-gated encrypted store (AES-GCM file, AES key wrapped by a Windows CNG key with a ProtectKey UI policy, admin-write-only reader scripts). Use when asked to harden secret storage, set up or port such a store, add or rotate a credential, write a script that needs a secret, audit a repo for plaintext secrets, or when you meet a plaintext secret file, a hardcoded key, or a request to read a secret value.
---

# Secrets hardening

Pattern, script templates and every known gotcha: [references/recipe.md](references/recipe.md).
Names below (`secret-get`, `secret-edit`, `bin\`, `scripts\`, `secrets.yaml.example`,
`SECRET_ROTATION.md`) are the conventions the recipe uses; a repo may call them differently —
look for the equivalents before assuming a repo has none.

## Rules that always apply (agent conduct)

1. **Never read a secret value.** Not the store, not a plaintext copy, not a `.env`, not
   "just to find the key name". Grepping a plaintext secrets file for a key name puts every
   value on that line into the transcript. Key names come from the tracked `*.example` file
   or the runbook.
2. **Never invoke a store reader** — the reader itself or any script that calls it (deploy,
   registry login, key printers, DB helpers) — not even a "names only" mode: it decrypts to
   enumerate, so it raises the consent dialog. A consent dialog appearing during an agent
   turn is refused by definition; the only outcome is an interruption. Say which key the
   maintainer must supply and stop.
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

## When adding a credential to an already-hardened repo

- Add the key path to the tracked `secrets.yaml.example` with a comment: what consumes it,
  which runbook section rotates it. Never the value.
- Add a numbered section to `SECRET_ROTATION.md`: where to rotate at the provider, which
  key path(s), which deployments/hosts to redeploy, how to verify, when to revoke the old one.
- Wire it through the chart (`required` guard → Secret → env var) or the compose `.env`
  (`.example` tracked). Add a `Require<Name>()` accessor that treats blank as missing.
- Tell the maintainer to put the value in with `secret-edit`; you cannot.

## When writing a script that needs a secret

- It belongs in `bin\` (the hardened directory), never `scripts\`. Moving it there is the
  decision point; after the move the maintainer re-runs the hardening script elevated.
- Read through the one reader (`& (Join-Path $PSScriptRoot 'secret-get.ps1') <key.path>`),
  release as late as possible, delete any materialised temp in `finally`.
- Make the failure mode explicit: either fail loudly, or catch and fall back so an
  unattended caller lands somewhere sensible instead of a blocked prompt.
- Add its path to the protected list in the hardening script.
- Human-facing output to stderr, the value alone to stdout, so `| clip` carries only the value.

## When setting up or porting the store

Follow the checklist in [references/recipe.md](references/recipe.md) §7. In short:
create the four scripts from the templates, name the key/env/paths for the product, put the
tracked `.example` + runbook + ignore tombstones + `.claude/settings.json` deny rules in
place, `init` → `-Verify` → off-machine backup → `-RemovePlaintext`, then harden `bin\`
elevated. State the costs up front: Windows + pwsh 7 only, one click per run, nothing
automated can ever read it, elevated shell to edit `bin\`, and the off-machine backup **is**
the disaster recovery.

## When auditing a repo

Look for: hardcoded keys/connection strings in source and tests, secrets in
`appsettings*.json`, committed `.env`, shell history files, `tempkey.*` / signing keys,
Dockerfiles or compose files with literals, CI logs echoing values, scripts that print a
secret, and `--value`/`-p` on command lines. Report locations and the runbook section each
needs; never quote the value. Rotation retires a leaked value; deleting the file does not.
