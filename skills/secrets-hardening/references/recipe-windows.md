# The consent-gated secret store on Windows — mechanism, script templates, gotchas

Self-contained. The macOS counterpart is [recipe-macos.md](recipe-macos.md); unattended
machines are in [unattended.md](unattended.md). Names are conventions: `secret-init`, `secret-get`, `secret-edit`,
`harden-secret-scripts` in `bin\`; store at `%LOCALAPPDATA%\<Product>\secrets.enc`;
tracked `secrets.yaml.example`; runbook `SECRET_ROTATION.md`.

## 1. Why this and not a vault, DPAPI, Credential Manager or user-secrets

The threat is not git. A git-ignored plaintext file is still readable by every process running
as the user — including an agent grepping it for a key *name*, which puts the whole line in a
transcript. Ignoring stops commits; it does nothing about readers. The requirement becomes:
**nothing unattended can read the values**, as a capability an automated process lacks rather
than a rule it might route around.

Windows CNG keys can carry a UI policy. `CngUIProtectionLevels.ProtectKey` makes Windows show
a consent dialog on **every** private-key operation, and the dialog needs an interactive
desktop. So: encrypt the file with a random AES key, wrap only that AES key with a
non-exportable RSA CNG key that has the UI policy, and a decrypt cannot complete without a
person at the keyboard. DPAPI, `SecureString`, Credential Manager and `dotnet user-secrets`
all decrypt silently for any process running as the user — they solve "at rest", not
"unattended". A cloud vault solves it too, at the price of a credential that reaches the vault
(which is then the thing to protect) and of needing the network to deploy.

## 2. Crypto envelope

- Data: AES-256-GCM — 32-byte key, 12-byte IV, 16-byte tag, all from `RandomNumberGenerator.Fill`.
  Plaintext is the UTF-8 bytes of the YAML.
- Key: RSA 2048, `CngAlgorithm.Rsa`, `ExportPolicy = None`, OAEP-SHA256 wrap of the AES key.
- Providers tried in order: `Microsoft Platform Crypto Provider` (TPM-bound: this user AND this
  machine) then `Microsoft Software Key Storage Provider` (DPAPI under the profile). Windows
  Hello (`Microsoft Passport Key Storage Provider`) is not auto-tried; move to it deliberately
  with `-Provider` + `-Rewrap`.
- `ProtectKey`, not `ForceHighProtection` (that demands a password every time; a presence
  check is the goal).
- **Encryption uses the public half and never prompts; only decryption prompts.** Writing and
  rotating are unattended-friendly, reading is not — the right way round.
- One prompt per run regardless of how many values: only the AES key is unwrapped.
- Corollary: one approval releases the whole file for that run. The gate protects the store,
  not plaintext after release, so keep the release inside one `try/finally`.

## 3. On disk

- Store: `%LOCALAPPDATA%\<Product>\secrets.enc`, overridable by an env var
  (`<PRODUCT>_SECRETS_ENC`). UTF-8 JSON:

```json
{ "v": 1, "ksp": "<provider name>", "keyName": "<Product>Secrets",
  "wrappedKey": "<base64 RSA-OAEP of the AES key>", "iv": "<base64 12B>", "ct": "<base64>", "tag": "<base64 16B>" }
```

  Default inherited NTFS ACL — the file is useless without the private key, and the private
  key lives in the TPM/KSP store, not in a file you manage.
- Tracked in the repo: the `*.example` file (structure, `<placeholders>`, a comment per key
  naming its consumer and runbook section), the four scripts, the runbook, ignore tombstones
  for every plaintext location (with the reason in a comment), and `.claude/settings.json`
  deny rules so every agent session gets them:

```json
{ "permissions": { "deny": [
  "Read(./deploy/secrets.yaml)", "Read(./deploy/secrets.yaml.bak)",
  "Bash(secret-get*)", "Bash(./bin/secret-get.ps1*)", "Bash(bin/secret-get.ps1*)",
  "PowerShell(secret-get*)", "PowerShell(./bin/secret-get.ps1*)", "PowerShell(bin/secret-get.ps1*)" ] } }
```

- Local-only dev values: an ignored `.env` / `appsettings.Local.json` with a tracked
  `.example`, or `dotnet user-secrets`. Never a tracked per-environment file.
- Licence files (IdentityServer and the like) are "not a secret, never committed": git-ignored
  in the project folder, pulled in by a `Condition="Exists('…')"` `<Content Include>` so a
  machine without it still builds; the only signal of absence is one warning at start —
  document that, because nobody reads that line.

## 4. The four scripts

| Script | Job | Prompts? |
| --- | --- | --- |
| `secret-init` | create key + encrypt (`-From`); `-Update` re-encrypt with the same key; `-Verify` round trip (prints a line count only, warns if no dialog appeared); `-Rewrap` change provider without re-encrypting; `-RemovePlaintext` (proves the store releases ≥ as many values as the plaintext, requires typing `BACKED-UP`, zero-fills then deletes); `-Force` = NEW key, orphans every old ciphertext | init / `-Update`: no; `-Verify` / `-Rewrap` / `-RemovePlaintext`: yes |
| `secret-get` | `<dotted.path>` one value on stdout; `-Raw` whole YAML; `-Materialize` temp file, caller deletes in `finally`; `-List` names only | **always** (even `-List` — it must decrypt to enumerate) |
| `secret-edit` | `-Materialize` → launch editor → `Read-Host` "save, close, Enter" → SHA256 before/after → refuse empty, confirm if value count dropped → `secret-init -Update -From $tmp` → `finally` zero-fill + delete (also on Ctrl-C) | once, at the start |
| `harden-secret-scripts` | `-Verify` (no elevation), apply (ELEVATED), `-Undo` before a git pull that touches protected files | no |

### 4.1 `secret-init` core (create key, encrypt)

```powershell
#Requires -Version 7
param([string]$From, [switch]$Update, [switch]$Force, [string]$KeyName = '<Product>Secrets', [string]$Provider)
$ErrorActionPreference = 'Stop'
$encPath = if ($env:PRODUCT_SECRETS_ENC) { $env:PRODUCT_SECRETS_ENC } else { Join-Path $env:LOCALAPPDATA '<Product>\secrets.enc' }

function New-AesGcm([byte[]]$k) {           # one-arg ctor is obsolete on .NET 7+, tag size explicit
    try { return [System.Security.Cryptography.AesGcm]::new($k, 16) } catch { return [System.Security.Cryptography.AesGcm]::new($k) }
}
$candidates = if ($Provider) { @($Provider) } else { @('Microsoft Platform Crypto Provider', 'Microsoft Software Key Storage Provider') }

function New-GatedKey {
    foreach ($p in $candidates) {
        try {
            $params = [System.Security.Cryptography.CngKeyCreationParameters]::new()
            $params.Provider     = [System.Security.Cryptography.CngProvider]::new($p)
            $params.ExportPolicy = [System.Security.Cryptography.CngExportPolicies]::None
            if ($Force) { $params.KeyCreationOptions = [System.Security.Cryptography.CngKeyCreationOptions]::OverwriteExistingKey }
            $params.UIPolicy = [System.Security.Cryptography.CngUIPolicy]::new(
                [System.Security.Cryptography.CngUIProtectionLevels]::ProtectKey,
                '<Product> deployment secrets',
                'A script is asking to decrypt the <Product> deployment secrets. Allow only if you started a deploy or a dev script just now.',
                '<Product>', '<Product> deployment secrets')
            $params.Parameters.Add([System.Security.Cryptography.CngProperty]::new('Length', [BitConverter]::GetBytes(2048), [System.Security.Cryptography.CngPropertyOptions]::None))
            $k = [System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::Rsa, $KeyName, $params)
            return @{ Key = $k; Ksp = $p }
        } catch { Write-Host "  '$p' unavailable for a UI-protected key: $($_.Exception.Message)" -ForegroundColor DarkYellow }
    }
    throw "No provider accepted a UI-protected key."
}

if ($Update) {                              # same key: encrypt uses the public half, no prompt
    $existing = Get-Content $encPath -Raw | ConvertFrom-Json
    $KeyName = $existing.keyName
    $k = @{ Key = [System.Security.Cryptography.CngKey]::Open($KeyName, [System.Security.Cryptography.CngProvider]::new($existing.ksp)); Ksp = $existing.ksp }
} elseif ((Test-Path $encPath) -and -not $Force) {
    throw "$encPath exists. -Update re-encrypts with the SAME key; -Force replaces the key and makes the old ciphertext unreadable forever."
} else { $k = New-GatedKey }

$aesKey = [byte[]]::new(32); [System.Security.Cryptography.RandomNumberGenerator]::Fill($aesKey)
$iv     = [byte[]]::new(12); [System.Security.Cryptography.RandomNumberGenerator]::Fill($iv)
$plain  = [Text.Encoding]::UTF8.GetBytes((Get-Content $From -Raw))
$ct = [byte[]]::new($plain.Length); $tag = [byte[]]::new(16)
$g = New-AesGcm $aesKey; try { $g.Encrypt($iv, $plain, $ct, $tag) } finally { $g.Dispose() }
$wrapped = ([System.Security.Cryptography.RSACng]::new($k.Key)).Encrypt($aesKey, [System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
[Array]::Clear($aesKey, 0, $aesKey.Length); [Array]::Clear($plain, 0, $plain.Length)
New-Item -ItemType Directory -Force (Split-Path $encPath) | Out-Null
[ordered]@{ v = 1; ksp = $k.Ksp; keyName = $KeyName
    wrappedKey = [Convert]::ToBase64String($wrapped); iv = [Convert]::ToBase64String($iv)
    ct = [Convert]::ToBase64String($ct); tag = [Convert]::ToBase64String($tag)
} | ConvertTo-Json -Depth 5 | Set-Content $encPath -Encoding utf8
```

`-Verify` = the decrypt below, printing only a line count and reminding the operator to
confirm a dialog appeared. `-Rewrap` = decrypt the AES key with the old CNG key, create a new
one (new name = old + random suffix), re-wrap, write back; ciphertext untouched.
`-RemovePlaintext` = call `secret-get -List`, compare the count with the plaintext's value
lines, ask for the literal word `BACKED-UP`, overwrite with zeros, delete.

### 4.2 `secret-get` core (decrypt — THIS prompts)

```powershell
#Requires -Version 7
[CmdletBinding(DefaultParameterSetName = 'Key')]
param([Parameter(Position = 0, ParameterSetName = 'Key')][string]$Key,
      [Parameter(ParameterSetName = 'Raw')][switch]$Raw,
      [Parameter(ParameterSetName = 'Materialize')][switch]$Materialize,
      [Parameter(ParameterSetName = 'List')][switch]$List)
$ErrorActionPreference = 'Stop'
$blob = Get-Content $encPath -Raw | ConvertFrom-Json
if ($blob.v -ne 1) { throw "Unsupported secrets.enc version '$($blob.v)'." }
try { $cngKey = [System.Security.Cryptography.CngKey]::Open($blob.keyName, [System.Security.Cryptography.CngProvider]::new($blob.ksp)) }
catch { throw "Could not open CNG key '$($blob.keyName)' in '$($blob.ksp)'. The key is bound to this user/machine and not exportable; if the profile was rebuilt, restore the values from the off-machine backup and run secret-init again. $($_.Exception.Message)" }
try { $aesKey = ([System.Security.Cryptography.RSACng]::new($cngKey)).Decrypt([Convert]::FromBase64String($blob.wrappedKey), [System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA256) }
catch { throw "Decrypt was refused or cancelled - no secret was released. If you saw no prompt, this was a non-interactive caller; run it from a terminal you are sitting at. $($_.Exception.Message)" }
try {
    $ct = [Convert]::FromBase64String($blob.ct); $pt = [byte[]]::new($ct.Length)
    $gcm = try { [System.Security.Cryptography.AesGcm]::new($aesKey, 16) } catch { [System.Security.Cryptography.AesGcm]::new($aesKey) }
    try { $gcm.Decrypt([Convert]::FromBase64String($blob.iv), $ct, [Convert]::FromBase64String($blob.tag), $pt) } finally { $gcm.Dispose() }
    $yaml = [Text.Encoding]::UTF8.GetString($pt)
} finally { if ($aesKey) { [Array]::Clear($aesKey, 0, $aesKey.Length) }; if ($pt) { [Array]::Clear($pt, 0, $pt.Length) } }

function Get-Leaves([string]$text) {         # deliberately tiny: two mapping levels, scalar leaves, optional "quotes"
    $out = [ordered]@{}; $stack = @()
    foreach ($line in ($text -split "\r?\n")) {
        if ($line -match '^\s*#' -or $line.Trim() -eq '') { continue }
        if ($line -notmatch '^(\s*)([A-Za-z0-9_.-]+)\s*:\s*(.*)$') { continue }
        $indent = $Matches[1].Length; $name = $Matches[2]; $value = $Matches[3].Trim()
        while ($stack.Count -gt 0 -and $stack[-1].Indent -ge $indent) { $stack = $stack[0..($stack.Count - 2)] }
        if ($value -eq '') { $stack += , [pscustomobject]@{ Indent = $indent; Name = $name }; continue }
        if ($value.Length -ge 2 -and $value.StartsWith('"') -and $value.EndsWith('"')) { $value = $value.Substring(1, $value.Length - 2) }
        $out[(@($stack | ForEach-Object { $_.Name }) + $name) -join '.'] = $value
    }
    return $out
}
if ($List) { (Get-Leaves $yaml).Keys | ForEach-Object { $_ }; exit 0 }
if ($Raw)  { Write-Output $yaml; exit 0 }
if ($Materialize) {
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("secrets-{0}.yaml" -f [guid]::NewGuid().ToString('N'))
    [IO.File]::WriteAllBytes($tmp, [Text.Encoding]::UTF8.GetBytes($yaml)); Write-Output $tmp; exit 0
}
$leaves = Get-Leaves $yaml
if ($leaves.Contains($Key)) { Write-Output $leaves[$Key]; exit 0 }
$hits = @($leaves.Keys | Where-Object { $_.EndsWith(".$Key") })      # accept a unique leaf name
if ($hits.Count -eq 1) { Write-Output $leaves[$hits[0]]; exit 0 }
if ($hits.Count -gt 1) { throw "Key '$Key' is ambiguous: $($hits -join ', '). Use the full dotted path." }
throw "Key '$Key' not found. 'secret-get -List' prints the available paths (names only)."
```

### 4.3 `secret-edit` flow

```powershell
$tmp = & (Join-Path $PSScriptRoot 'secret-get.ps1') -Materialize          # one prompt
if (-not $tmp -or -not (Test-Path $tmp)) { throw 'Nothing was released - aborting, nothing changed.' }
try {
    $before = (Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash
    $keysBefore = @(Get-Content -LiteralPath $tmp | Where-Object { $_ -match '^\s*[A-Za-z0-9_.-]+\s*:\s*\S' }).Count
    $exe = if ($Editor -eq 'notepad') { "$env:SystemRoot\System32\notepad.exe" } else { $Editor }   # Store-app alias trap, §6
    Start-Process -FilePath $exe -ArgumentList $tmp                        # NOT -Wait, NOT -PassThru
    Read-Host 'Save and close the editor, then press Enter to re-encrypt (Ctrl-C aborts, and still wipes the temp)' | Out-Null
    if ((Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash -eq $before) { Write-Host 'Unchanged - nothing re-encrypted.'; exit 0 }
    $keysAfter = @(Get-Content -LiteralPath $tmp | Where-Object { $_ -match '^\s*[A-Za-z0-9_.-]+\s*:\s*\S' }).Count
    if ($keysAfter -eq 0) { throw 'The edited file has no values - refusing to encrypt; the old store is intact.' }
    if ($keysAfter -lt $keysBefore -and (Read-Host "Value count dropped $keysBefore -> $keysAfter. Type YES to encrypt anyway") -ne 'YES') { exit 0 }
    & (Join-Path $PSScriptRoot 'secret-init.ps1') -Update -From $tmp       # same key, no prompt
    if ($LASTEXITCODE -ne 0) { throw 'Re-encryption failed - the previous store is still in place.' }
}
finally {
    if (Test-Path $tmp) {
        try { [IO.File]::WriteAllBytes($tmp, [byte[]]::new((Get-Item -LiteralPath $tmp).Length)) } catch { }
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    }
}
```

### 4.4 Consumer patterns

```powershell
# whole file for one external call: plaintext exists only inside the try
$f = & (Join-Path $PSScriptRoot 'secret-get.ps1') -Materialize
if (-not $f) { exit 1 }
try { helm upgrade $release $chart -f values.yaml -f $f; $rc = $LASTEXITCODE }
finally { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
exit $rc

# one value, non-fatal: an unattended caller lands in a fallback instead of a blocked prompt
$pw = $null
try { $pw = & (Join-Path $PSScriptRoot 'secret-get.ps1') secrets.registry.password } catch { }
if ($pw) { $pw | docker login $registry -u $user --password-stdin; exit $LASTEXITCODE }
az acr login -n $registryName          # short-lived token fallback

# printing a key for a human to paste elsewhere: value alone on stdout, notes on stderr
[Console]::Error.WriteLine("Expected sha256 prefix: $hashPrefix")
Write-Output $value                    # so `script | clip` copies only the value
```

Apps never read the store. Deployed services get env vars from a k8s Secret rendered by the
chart behind `required` guards; compose services read a host-only `.env`; every consumer
reads through one `Require<Key>()` accessor that treats blank as missing:

```
some-key: {{ required "secrets.someKey missing (see secrets.yaml.example)" .Values.secrets.someKey | b64enc | quote }}
```

## 5. Hardening the reader chain (ACLs)

The prompt stops unattended reads. It does not stop someone editing a script you are about
to run and approve: two added lines in a reader and the next legitimate release also goes
elsewhere, behind a prompt you were expecting. So the reader, every script that calls it,
anything they dot-source, the hardening script itself and the PATH-setting script become
admin-write-only — and the **directory** too, because deleting a file needs
`FILE_DELETE_CHILD` on the parent and adding a shadow script needs only `ADD_FILE`:

```powershell
$ADMINS = '*S-1-5-32-544'; $SYSTEM = '*S-1-5-18'          # by SID, survives a localised Windows
# must run elevated: if a normal shell could apply it, a normal shell could undo it
icacls $file /inheritance:r /grant "${ADMINS}:(F)" "${SYSTEM}:(F)" "$($env:USERNAME):(RX)"
icacls $dir  /inheritance:r /grant "${ADMINS}:(OI)(CI)(F)" "${SYSTEM}:(OI)(CI)(F)" "$($env:USERNAME):(OI)(CI)(RX)"
# apply: files first, directory last (else the propagating grant overwrites the per-file ACEs)
# undo:  icacls $dir /reset /T /C ; then icacls $file /reset   (directory first, so files re-inherit an unlocked parent)
```

- `-Verify`: for each protected path, report `PROTECTED` when `AreAccessRulesProtected` and no
  non-admin identity holds `Write`; for the directory also check `DeleteSubdirectoriesAndFiles`
  and `CreateFiles`. Report the `$PROFILE` path separately.
- Allow-only, never Deny ACEs: a DENY on your own SID applies even when elevated (UAC filters
  only the Administrators SID) and locks you out of repairing your own files.
- Two script directories, and the split is the boundary: `bin\` may read secrets and is
  locked; `scripts\` may never read one and stays writable. PATH lists `bin\` BEFORE
  `scripts\` so a writable dir can never shadow a locked name. A script that grows a need for
  a secret moves to `bin\` — that move is where someone has to think.
- Cost: `git pull`/`checkout`/`stash` touching a protected file fails unelevated with a bare
  permission error. Cycle: `-Undo` → pull → re-apply. Do not extend the lock to the repo.
- Not closed: `HKCU\Environment` PATH and `$PROFILE` are user-writable and outside the repo;
  the same `icacls` line closes the profile. Anything elevated can undo all of it.
- **Known hole (tested 2026-12-20): a lock is only as strong as the weakest folder above it.**
  The user keeps `FILE_DELETE_CHILD` on the repo root, and that right alone lets them rename
  the locked `bin\` (`Rename-Item bin bin.old`, no elevation; NTFS does not consult the
  child's ACL), create a fresh `bin\` with a shadow `secret-get.ps1`, and PATH resolves to the
  shadow. Renaming the repo folder itself works the same way. `-Verify` as described above
  keeps reporting the renamed original as `PROTECTED`. Fix: have the elevated hardening script
  **copy** the readers to an admin-owned folder outside the repo whose every ancestor is
  admin-write-only (e.g. `C:\Program Files\<Product>\bin`), put that folder first on PATH, and
  make `-Verify` walk every ancestor up to the drive root and check the copies against the
  repo by hash. The repo `bin\` then holds sources only. (The macOS recipe does exactly this —
  `assets/macos/harden-secret-scripts.sh`; the Windows version of the fix is not yet written
  or tested.)

## 6. Gotchas

1. **pwsh 7 only** — `AesGcm` and `RSACng` OAEP-SHA256 are .NET Core+; Windows PowerShell 5.1
   fails with a type-not-found. Put `#Requires -Version 7` in every script.
2. **`-List` prompts** — it must decrypt to enumerate. Never document it as "safe anywhere".
   Key names live in the `.example`, not the store.
3. **Non-interactive callers** — no desktop = no dialog = `Decrypt` throws = exit 1, by design.
   Design consumers so an unattended run fails loudly or falls back, never hangs.
4. **Non-exportable key = no recovery from the ciphertext.** Windows reinstall, lost profile,
   dead motherboard (TPM provider) → `secrets.enc` is gone. The off-machine backup (password
   manager) is mandatory; `-RemovePlaintext` refuses until the operator types that they have
   it. `-Rewrap` moves providers but cannot rescue a key already gone. A second dev machine
   needs its own `init` from the backup; the key does not travel.
5. **`-Force` orphans every previous ciphertext.** Rotation uses `-Update`, always.
6. **Editor waiting on Windows 11** — `notepad` is a Store app behind an execution alias:
   `Start-Process -Wait` fails outright, `-PassThru` returns a stub that exits at once, which
   reads as "unchanged" and silently skips the re-encrypt. VS Code without `--wait` and any
   editor that hands off to a running instance behave the same. Hence `Read-Host` + hash
   comparison; resolve `notepad` to `System32\notepad.exe`.
7. **The manual cycle's last step is `Remove-Item`** — forgetting it leaves the whole file in
   `%TEMP%`; that is why the edit wrapper exists. Zero-fill is not a secure erase on SSD or
   journalling storage; rotation is what retires a value.
8. **The dialog cannot say who is asking.** Its text is fixed when the key is created, so the
   agent running `secret-get` looks exactly like your own deploy. Rule 2 of the skill forbids
   the agent from invoking a reader; nothing technical stops it. Approve only a dialog you
   caused within the last few seconds.
9. **Provider fallback is silent** — `-Verify` must tell the operator to confirm a dialog
   actually appeared; a provider that ignores the UI policy leaves a store that decrypts
   unattended.
10. **Command lines are visible** (process list, shell history) — value on stdout only, notes
   on stderr; hidden prompts on the receiving side; `--file`/`--password-stdin`, never
   `--value`/`-p`. A committed shell history file has leaked a registry password this way.
11. **Compose `.env` interpolation** — an unquoted value containing `$name` is silently
    truncated at `$name`, with only a warning for the undefined variable. Write the
    single-quoted form via a script and verify by hashing the value back out of the running
    container; never hand-edit those files.
12. **A container can look healthy on a stale key.** The provider refuses, the log says
    nothing unless the code logs the provider's answer. Compare a hash of the live value
    against the store's after every rotation, per host.
13. **Helm does not restart pods when only a Secret changed** — `kubectl rollout restart`
    after every rotation, and say so in the runbook.
14. **Empty string counts as missing** — helm `required` refuses it, and `Require<Key>()`
    accessors must reject whitespace, because compose substitutes an unset variable as `""`.
15. **Startup banners** — console apps that print their configuration at start put connection
    strings into container logs and log analytics. Print key names, never values.
16. **`Set-Content -Encoding utf8`** writes a BOM under Windows PowerShell 5.1 and none under
    pwsh 7; `ConvertFrom-Json` on `Get-Content -Raw` copes with both, but this is one more
    reason for the pwsh 7 requirement.

## 7. Setup / porting checklist

1. Create the four scripts in `<repo>\bin\` from the templates above; name the key, dialog
   strings, `%LOCALAPPDATA%` subfolder, env override var and default plaintext path for the
   product. `#Requires -Version 7` in each.
2. A `setvars.ps1` that puts `bin` then `scripts` on PATH; `scripts\README.md` with the split
   rule ("nothing here may read a secret; a script that needs one moves to `bin\`").
3. Tracked `secrets.yaml.example` (or the shape your deploy consumes) with one comment per key:
   consumer + runbook section.
4. `SECRET_ROTATION.md`: mechanism summary, read/change cycles, general rotation flow
   (rotate at provider → key path → redeploy → restart pods → verify → revoke old), one
   numbered section per credential, and a "local-only / dev values" section pointing at
   user-secrets or the ignored `.Local` file.
5. `.gitignore` + `.gitsecrets` tombstones for every plaintext location, reason in a comment.
6. `.claude/settings.json` (tracked) deny rules for the plaintext path and every reader.
7. `secret-init -From <plaintext>` → `-Verify` (confirm the dialog) → `secret-get -List`
   (every expected key present) → off-machine backup → `-RemovePlaintext`.
8. Wire consumers: chart `required` guards → Secret → env; compose `.env` + tracked
   `.example`; `Require<Key>()` accessors that reject blank; per-host key-hash verification
   script for compose targets.
9. Elevated: `harden-secret-scripts`; then `-Verify`. Add every future reader to its list.
10. Tell the maintainer the costs: Windows + pwsh 7, one click per run, nothing automated can
    read it (agents included), elevated shell to edit `bin\`, backup is the DR plan.
