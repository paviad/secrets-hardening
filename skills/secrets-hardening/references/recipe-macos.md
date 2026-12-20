# The consent-gated secret store on macOS — mechanism, helper, gotchas

The macOS port of [recipe-windows.md](recipe-windows.md): same threat, same envelope shape,
same conduct rules. Sources: [`assets/macos/secret.swift`](../assets/macos/secret.swift)
(one-file Swift helper) and [`assets/macos/harden-secret-scripts.sh`](../assets/macos/harden-secret-scripts.sh).
Unattended machines are in [unattended.md](unattended.md).

> **Test status (2026-12-20).** Everything except the Secure Enclave path was exercised on a
> macOS 15.6 Intel VM, which has no Secure Enclave, including the prompt flow with a person
> at the screen (login-password dialog); see §7. Until §7's open rows are run on a
> real Mac, treat the Secure Enclave gate as designed, not proven.

## 1. Why this and not Keychain items, the Passwords app or 1Password

The requirement is the Windows one: **nothing unattended can read the values**, as a
capability an automated process lacks.

- **Secure Enclave key with `.userPresence`** is the counterpart of a CNG key with
  `ProtectKey`: non-exportable, and every private-key operation needs Touch ID or the login
  password at the screen. Wrapping uses the public key and never prompts; only unwrapping
  does — the right way round.
- **Passwords app:** a front end for iCloud Keychain; its items are in an Apple-only access
  group with no public CLI or API. Use it for human logins and as the off-machine backup,
  not as the store.
- **Plain Keychain items, "no trusted apps"** (the obvious first design) — rejected:
  - The system prompt does not say which command asked. Approving the agent's
    `security find-generic-password -w X` prints the value into its transcript.
  - "Always Allow" is one click; it adds the caller (often `/usr/bin/security`) to the
    item's ACL and every later read is silent.
  - The creator is trusted by default: `security add-generic-password` without `-T ""`
    records `/usr/bin/security` as trusted, and the value then reads over SSH without any
    prompt. **Tested** — see §7.
- **1Password `op run`:** a Touch ID unlock opens a session (~10 min) in which any `op`
  call, the agent's included, reads silently.

## 2. Crypto envelope

- Data: AES-256-GCM (CryptoKit `AES.GCM`, 12-byte nonce, 16-byte tag) under a random
  256-bit data key. Plaintext is the UTF-8 YAML.
- Wrap: ECIES to a Secure Enclave P-256 key — ephemeral P-256 key, ECDH, HKDF-SHA256
  (salt = ephemeral public ‖ recipient public, info = `secret-store v1 data-key wrap`),
  AES-GCM seal of the data key.
- SE key: `SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl:)` with
  `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` and `[.privateKeyUsage, .userPresence]`.
  `.userPresence` = Touch ID, or the login password when there is no sensor (Mac mini,
  clamshell). The file keeps the key's `dataRepresentation` — a handle encrypted by the
  Secure Enclave, usable only on this Mac. No Keychain item, so no entitlement or
  provisioning profile is needed for a CLI tool (to confirm on a real Mac, §7).
- Unwrap: `LAContext` with `localizedReason` set **per call** and
  `touchIDAuthenticationAllowableReuseDuration = 0` (never ride on an earlier touch).
- One prompt per run regardless of how many values. One approval releases the whole file
  to that process; the gate protects the store, not plaintext after release.

## 3. On disk

- Store: `~/Library/Application Support/<Product>/secrets.enc` (dir 0700, file 0600),
  override `SECRET_STORE_PATH`. JSON: `v`, `kind` (`se-p256`), `key` (b64 SE handle), `pub`
  (b64 x963 public key, so `update` encrypts without the private half), `eph`, `wrapped`,
  `box`. Written via temp file + atomic replace.
- Tracked in the repo, as on Windows: `secrets.yaml.example`, `SECRET_ROTATION.md`, ignore
  tombstones, the helper source and hardening script, and `.claude/settings.json`:

```json
{ "permissions": { "deny": [
    "Read(./deploy/secrets.yaml)", "Read(./.env)",
    "Bash(secret get*)", "Bash(secret list*)", "Bash(secret materialize*)",
    "Bash(secret run*)", "Bash(secret edit*)", "Bash(secret verify*)",
    "Bash(security find-generic-password*)", "Bash(security find-internet-password*)" ] },
  "sandbox": { "enabled": true, "allowUnsandboxedCommands": false } }
```

  The deny rules stop the agent *asking*; the Secure Enclave stops it *succeeding*. Deny
  rules on Bash text are a speed bump (`sh -c`, a script file) — see SKILL.md, "Layers".

## 4. The helper

Build on the Mac (Xcode or Command Line Tools): `swiftc -O -swift-version 5 secret.swift -o secret`.
Set `product` at the top of the file first.

| Command | Job | Prompts? |
| --- | --- | --- |
| `init --from F [--force]` | create SE key + encrypt; refuses without a Secure Enclave; `--force` = NEW key, every old copy unreadable | no |
| `update --from F` | re-encrypt with the same key (public half) | no |
| `verify` | decrypt round trip, prints a count, says "if no prompt appeared, stop" | **yes** |
| `get KEY` | one value on stdout (full dotted path or unique leaf) | **yes** |
| `list` | names — it must decrypt to enumerate | **yes** |
| `materialize` | whole YAML to a 0600 temp, path on stdout; caller deletes | **yes** |
| `run --env NAME=key.path … -- CMD ARGS` | `execv` CMD with the values added to its environment; the prompt shows the command | **yes** |
| `edit` | materialize → `$EDITOR` → Enter → hash compare → refuse empty / confirm drop → `update` → zero-fill + delete (SIGINT ignored so the wipe always runs) | once |
| `remove-plaintext F` | store must hold ≥ as many values as F, type `BACKED-UP`, zero-fill + delete | **yes** |

`--software-key-for-testing` (with `init`) swaps the Secure Enclave for a plain key stored in
the file plus an advisory LocalAuthentication prompt. It exists only to exercise the flow on
a VM. It protects nothing; the helper warns on every use.

### 4.1 Consumer patterns

```bash
# preferred: values go to the child only, never to our stdout
secret run --env OPENAI_API_KEY=secrets.openai.apiKey -- ./deploy.sh prod

# one value into a stdin-reading tool
secret get secrets.registry.password | docker login "$REG" -u "$USER" --password-stdin

# whole file for one external call: plaintext exists only until the trap
f=$(secret materialize) || exit 1
trap 'rm -f "$f"' EXIT
helm upgrade "$release" "$chart" -f values.yaml -f "$f"
```

### 4.2 `secret-run.allow`

Optional, next to the installed binary (root-owned, §5). Lines `<key.path> <command>`; the
command is resolved to an absolute path, symlinks followed. If the file exists, `run`
refuses any key/command pair not listed — **before** prompting, so a refused pairing never
asks. This is what stops `secret run --env K=… -- env` (or `sh -c 'echo $K'`) from turning
one approval into a printed value. A listed script must itself be root-owned, or the
allowlist only moves the problem. The key must be named exactly as in the file (a leaf
shortcut is refused).

## 5. Hardening the reader chain

The prompt stops unattended reads; it does not stop someone editing the helper (or a script
it runs) before your next legitimate approval. `harden-secret-scripts.sh`:

- `sudo … --apply` copies the readers to `/usr/local/libexec/secret-store` (override
  `SECRET_BIN_DEST`), `root:wheel`, 755/644; `--verify` (no sudo) checks the folder, **every
  ancestor up to `/`**, each file (owner, mode bits, ACL entries), and that the folder is
  first on PATH; `sudo … --undo` removes it.
- **Why outside the repo (tested):** macOS refuses to let a user rename a root-owned `bin/`,
  but the user can rename the repo folder above it and rebuild the same path with a shadow
  `bin/secret`. A lock is only as strong as the weakest folder on the path to it. The same
  hole exists on Windows, where the user can even rename the locked folder itself —
  recipe-windows.md §5.
- PATH lists the install folder first, so a writable folder can never shadow a reader.
- Not closed: anything with `sudo` undoes it; your shell rc files set PATH and are
  user-writable.

## 6. Gotchas

1. **No Secure Enclave in VMs** (VMware, Parallels, UTM) or on Intel Macs without a T2 chip.
   `init` refuses rather than create an ungated store.
2. **The prompt text is a hint, not proof.** The reason (`run "./deploy.sh prod" with
   OPENAI_API_KEY`) is set by whoever calls the Secure Enclave. Any process of yours can read
   the key handle from the file and raise a prompt with any text — and name its binary
   `secret`. It is still far better than Windows' fixed text: an honest helper shows the
   real command. Approve only a prompt you caused within the last few seconds.
3. **SSH and other no-screen callers fail fast, by design.** Tested over SSH with nobody
   logged in: `User interaction required`, exit 1, ~0.3 s — no hang. Being logged in at the
   screen does not change this for an SSH process: only a process inside the GUI session
   can prompt. The flip side: an agent running in your Terminal **is** inside the GUI
   session, so it can always raise a prompt — the prompt is a gate, not a filter.
4. **The key is bound to this Mac.** A new Mac, a logic-board swap or an erase-install loses
   the store; a Time Machine restore to another Mac does not bring the key along. The
   off-machine backup **is** the disaster recovery; `remove-plaintext` makes you say you
   have one.
5. **`--force` orphans every earlier copy of the store.** Rotation uses `update` or `edit`.
6. **GUI editors return at once** (`code` without `--wait`, `open -t`), which reads as
   "unchanged". `edit` waits for Enter after the editor exits; prefer a terminal `$EDITOR`.
7. **Zero-fill is not a secure erase on APFS** (copy-on-write, SSD). Rotation retires a value.
8. **Child output.** `run` keeps values off our stdout, not off the child's: a tool that
   echoes its config or a debug dump puts the value in front of whoever reads the output —
   the agent, if it launched it.
9. **Child environment.** Same-user `ps -E` and `sysctl KERN_PROCARGS2` returned nothing for
   another process on macOS 15.6 (tested on `/bin/sleep`, a platform binary). Not proven for
   every binary; an unhardened child can be attached with a debugger by the same user.
10. **Keychain items you create for other tools:** pass `-T ""`, then check the item's
    access list in Keychain Access; never click "Always Allow" for `security`.
11. **Touch ID reuse:** keep `touchIDAuthenticationAllowableReuseDuration` at 0. Any reuse
    window is a window in which a second caller rides on your touch.

## 7. Test record

macOS 15.6 (24G84), Intel VM, Swift 6.1.2, 2026-12-20. "Ungated build" = the helper with
the LocalAuthentication call removed, built on the VM only, to test the envelope.

| Behaviour | Result |
| --- | --- |
| Builds with no warnings (`-swift-version 5`) | pass |
| `init` without a Secure Enclave refuses | pass |
| `init` twice without `--force` refuses | pass |
| `update` never prompts | pass |
| `verify` / `get` over SSH, nobody at the screen: fails fast, no value | pass |
| Store 0600; no plaintext in it | pass |
| Round trip; full path / leaf / missing key; value with `$` and spaces (ungated build) | pass |
| `run`: value reaches child env, not our stdout; child exit code passes through | pass |
| Allowlist: listed pair runs; unlisted command / other key refused before prompting | pass |
| Allowlist found next to the real binary when run from PATH; planted file in cwd ignored | pass (bug found and fixed: was resolved from `argv[0]`) |
| Tampered store byte → clear refusal | pass |
| `edit`: change saved; unchanged skipped; emptied file refused; no temp left behind | pass |
| `remove-plaintext`: wrong word keeps the file; `BACKED-UP` deletes | pass |
| Keychain item without `-T`: `/usr/bin/security` trusted, silent read over SSH | confirmed |
| Keychain item with `-T ""`: read over SSH refused | confirmed |
| Hardened install: user cannot write, rename or add files; ancestors all root | pass |
| Root-owned `bin/` in a user-owned repo shadowed by renaming the repo folder | confirmed |
| **Secure Enclave key creation from an unsigned CLI** | **open — needs a real Mac** |
| **Every SE decrypt prompts; Cancel → refusal, no value** | **open** |
| **Reason text appears in the Touch ID / password dialog** | **open** |
| **No reuse: two runs in a row prompt twice** | **open** |
| Prompt flow with someone at the screen (VM, software key, login-password dialog): reason text shown; approve → value; Cancel → `Authentication canceled`, exit 1, no value | pass |
| `run`: dialog shows the real command (`run "./deploy.sh prod" with OPENAI_API_KEY`); child gets the value without printing it | pass |
| Two runs back to back prompt twice — one approval never covers the next run | pass (software key: a fresh `LAContext` per run; re-check on the SE path) |
| A process started over SSH cannot prompt even while the user is logged in at the screen; only one inside the GUI session can (`sudo launchctl asuser <uid> …` was needed to test from SSH) | confirmed |

## 8. Setup checklist

1. Build `secret` on the Mac; put it, `secret-run.allow` (if used) and
   `harden-secret-scripts.sh` in the repo's `bin/` (sources only — the readers run from the
   installed copy).
2. Tracked `secrets.yaml.example` (one comment per key: consumer + runbook section),
   `SECRET_ROTATION.md`, `.gitignore` + `.gitsecrets` tombstones, `.claude/settings.json`
   (§3).
3. `secret init --from <plaintext>` → `secret verify` (**confirm a prompt appeared**) →
   `secret list` → off-machine backup → `secret remove-plaintext <plaintext>`.
4. `sudo bin/harden-secret-scripts.sh --apply`; put `/usr/local/libexec/secret-store` first
   on PATH; `--verify`.
5. Wire consumers through `secret run` (§4.1) and list each pairing in `secret-run.allow`.
6. Tell the maintainer the costs: a real Mac with a Secure Enclave, one Touch ID or password
   per run, nothing automated can read it (agents included), `sudo` to change the readers,
   the backup is the disaster-recovery plan.
