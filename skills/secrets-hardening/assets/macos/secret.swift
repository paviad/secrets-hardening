// secret — consent-gated secret store for macOS. One file, no dependencies.
// Build: swiftc -O -swift-version 5 secret.swift -o secret
//
// Envelope: the YAML is sealed with AES-256-GCM under a random data key; the data key is
// wrapped (ECIES: ephemeral P-256 ECDH + HKDF-SHA256 + AES-GCM) to a Secure Enclave P-256
// key created with [.privateKeyUsage, .userPresence]. Wrapping uses the public key and never
// prompts; unwrapping needs the Secure Enclave, which demands Touch ID / the login password
// on every use. One prompt per run. The SE key never leaves the chip; the file holds only
// its encrypted handle (dataRepresentation), usable on this Mac only.
//
// --software-key-for-testing replaces the Secure Enclave with a plain P-256 key stored IN
// THE FILE plus a LocalAuthentication check. That check is advisory (any process can read
// the key from the file): it exists so the prompt flow can be exercised on a VM, which has
// no Secure Enclave. Never use it for real values.

import CryptoKit
import Foundation
import LocalAuthentication
import Security

// MARK: - plumbing

struct Fail: Error { let msg: String; init(_ m: String) { msg = m } }
func err(_ s: String) { FileHandle.standardError.write((s + "\n").data(using: .utf8)!) }

let product = "SecretStore"   // rename per product: folder under Application Support
let storePath: String = ProcessInfo.processInfo.environment["SECRET_STORE_PATH"]
    ?? (NSHomeDirectory() + "/Library/Application Support/\(product)/secrets.enc")
let hkdfInfo = Data("secret-store v1 data-key wrap".utf8)

struct Store: Codable {
    var v: Int
    var kind: String          // "se-p256" | "soft-p256-TEST-ONLY"
    var key: String           // b64: SE dataRepresentation, or soft raw private key
    var pub: String           // b64 x963 public key (encrypt without touching the private half)
    var eph: String           // b64 x963 ephemeral public key of the wrap
    var wrapped: String       // b64 AES.GCM combined box of the data key
    var box: String           // b64 AES.GCM combined box of the YAML
}

func b64(_ d: Data) -> String { d.base64EncodedString() }
func unb64(_ s: String) throws -> Data {
    guard let d = Data(base64Encoded: s) else { throw Fail("Corrupt store: bad base64.") }
    return d
}

func loadStore() throws -> Store {
    guard let d = FileManager.default.contents(atPath: storePath) else {
        throw Fail("No store at \(storePath). Create one with: secret init --from <plaintext.yaml>")
    }
    let s = try JSONDecoder().decode(Store.self, from: d)
    guard s.v == 1 else { throw Fail("Unsupported store version \(s.v).") }
    return s
}

func saveStore(_ s: Store) throws {
    let dir = (storePath as NSString).deletingLastPathComponent
    try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true,
                                            attributes: [.posixPermissions: 0o700])
    let enc = JSONEncoder(); enc.outputFormatting = [.prettyPrinted, .sortedKeys]
    let tmp = storePath + ".tmp"
    guard FileManager.default.createFile(atPath: tmp, contents: try enc.encode(s),
                                         attributes: [.posixPermissions: 0o600]) else {
        throw Fail("Could not write \(tmp).")
    }
    _ = try FileManager.default.replaceItemAt(URL(fileURLWithPath: storePath),
                                              withItemAt: URL(fileURLWithPath: tmp))
}

// MARK: - envelope

func kek(_ shared: SharedSecret, eph: Data, pub: Data) -> SymmetricKey {
    shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: eph + pub,
                                   sharedInfo: hkdfInfo, outputByteCount: 32)
}

/// Seal `plain` to the store's public key. Never prompts.
func seal(_ plain: Data, kind: String, key: String, pub: Data) throws -> Store {
    let recipient = try P256.KeyAgreement.PublicKey(x963Representation: pub)
    let dataKey = SymmetricKey(size: .bits256)
    let box = try AES.GCM.seal(plain, using: dataKey).combined!
    let ephKey = P256.KeyAgreement.PrivateKey()
    let ephPub = ephKey.publicKey.x963Representation
    let shared = try ephKey.sharedSecretFromKeyAgreement(with: recipient)
    let wrapped = try AES.GCM.seal(dataKey.withUnsafeBytes { Data($0) },
                                   using: kek(shared, eph: ephPub, pub: pub)).combined!
    return Store(v: 1, kind: kind, key: key, pub: b64(pub), eph: b64(ephPub),
                 wrapped: b64(wrapped), box: b64(box))
}

/// Open the store. THIS PROMPTS. `reason` is shown in the system dialog.
func unseal(_ s: Store, reason: String) throws -> Data {
    let eph = try P256.KeyAgreement.PublicKey(x963Representation: try unb64(s.eph))
    let shared: SharedSecret
    do {
        switch s.kind {
        case "se-p256":
            let ctx = LAContext()
            ctx.localizedReason = reason
            ctx.touchIDAuthenticationAllowableReuseDuration = 0   // never reuse an earlier touch
            let k = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                dataRepresentation: try unb64(s.key), authenticationContext: ctx)
            shared = try k.sharedSecretFromKeyAgreement(with: eph)   // the prompt happens here
        case "soft-p256-TEST-ONLY":
            err("WARNING: software test key - this store is NOT protected. Test values only.")
            try evaluate(reason)
            let k = try P256.KeyAgreement.PrivateKey(rawRepresentation: try unb64(s.key))
            shared = try k.sharedSecretFromKeyAgreement(with: eph)
        default:
            throw Fail("Unknown key kind '\(s.kind)'.")
        }
    } catch let f as Fail { throw f } catch {
        throw Fail("Decrypt was refused or could not prompt - no secret was released. "
            + "Run it from a logged-in session you are sitting at. (\(error.localizedDescription))")
    }
    do {
        let dataKey = try AES.GCM.open(try AES.GCM.SealedBox(combined: try unb64(s.wrapped)),
                                       using: kek(shared, eph: try unb64(s.eph), pub: try unb64(s.pub)))
        return try AES.GCM.open(try AES.GCM.SealedBox(combined: try unb64(s.box)),
                                using: SymmetricKey(data: dataKey))
    } catch {
        throw Fail("The store is corrupt or was modified (authentication tag mismatch). "
            + "Restore it from the off-machine backup with init --force.")
    }
}

/// LocalAuthentication presence check (test-key path only).
func evaluate(_ reason: String) throws {
    let ctx = LAContext()
    var laErr: NSError?
    guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &laErr) else {
        throw Fail("No way to ask for consent here: \(laErr?.localizedDescription ?? "unknown").")
    }
    let done = DispatchSemaphore(value: 0)
    var outcome: Error?
    ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, e in
        if !ok { outcome = e ?? Fail("refused") }
        done.signal()
    }
    done.wait()
    if let e = outcome { throw e }
}

func newKey(software: Bool) throws -> (kind: String, key: String, pub: Data) {
    if software {
        let k = P256.KeyAgreement.PrivateKey()
        return ("soft-p256-TEST-ONLY", b64(k.rawRepresentation), k.publicKey.x963Representation)
    }
    guard SecureEnclave.isAvailable else {
        throw Fail("No Secure Enclave on this Mac (a VM, or a Mac without T2 / Apple silicon). "
            + "Nothing here can gate a key; use the store on a real Mac.")
    }
    var cfErr: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                   [.privateKeyUsage, .userPresence], &cfErr) else {
        throw Fail("SecAccessControlCreateWithFlags failed: \(cfErr!.takeRetainedValue())")
    }
    let k = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: ac)
    return ("se-p256", b64(k.dataRepresentation), k.publicKey.x963Representation)
}

// MARK: - YAML leaves (deliberately tiny: nested mappings, scalar leaves, optional "quotes")

func leaves(_ text: String) -> [(String, String)] {
    var out: [(String, String)] = []
    var stack: [(indent: Int, name: String)] = []
    let re = try! NSRegularExpression(pattern: #"^(\s*)([A-Za-z0-9_.-]+)\s*:\s*(.*)$"#)
    for raw in text.components(separatedBy: .newlines) {
        let t = raw.trimmingCharacters(in: .whitespaces)
        if t.isEmpty || t.hasPrefix("#") { continue }
        let ns = raw as NSString
        guard let m = re.firstMatch(in: raw, range: NSRange(location: 0, length: ns.length)) else { continue }
        let indent = m.range(at: 1).length
        let name = ns.substring(with: m.range(at: 2))
        var value = ns.substring(with: m.range(at: 3)).trimmingCharacters(in: .whitespaces)
        while let last = stack.last, last.indent >= indent { stack.removeLast() }
        if value.isEmpty { stack.append((indent, name)); continue }
        if value.count >= 2, value.hasPrefix("\""), value.hasSuffix("\"") { value = String(value.dropFirst().dropLast()) }
        out.append(((stack.map { $0.name } + [name]).joined(separator: "."), value))
    }
    return out
}

func lookup(_ all: [(String, String)], _ key: String) throws -> String {
    if let hit = all.first(where: { $0.0 == key }) { return hit.1 }
    let hits = all.filter { $0.0.hasSuffix("." + key) }
    if hits.count == 1 { return hits[0].1 }
    if hits.count > 1 { throw Fail("Key '\(key)' is ambiguous: \(hits.map { $0.0 }.joined(separator: ", ")).") }
    throw Fail("Key '\(key)' not found. Key names are in the tracked secrets.yaml.example.")
}

// MARK: - files

func readFile(_ p: String) throws -> Data {
    guard let d = FileManager.default.contents(atPath: p) else { throw Fail("Cannot read \(p).") }
    return d
}

func wipe(_ p: String) {
    if let h = FileHandle(forWritingAtPath: p) {
        let n = h.seekToEndOfFile(); h.seek(toFileOffset: 0)
        h.write(Data(count: Int(n))); try? h.synchronize(); h.closeFile()
    }
    try? FileManager.default.removeItem(atPath: p)
}

func materialize(_ plain: Data) throws -> String {
    let p = NSTemporaryDirectory() + "secrets-\(UUID().uuidString).yaml"
    guard FileManager.default.createFile(atPath: p, contents: plain,
                                         attributes: [.posixPermissions: 0o600]) else {
        throw Fail("Could not write \(p).")
    }
    return p
}

func sha256(_ d: Data) -> String { SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined() }

func which(_ cmd: String) -> String? {
    if cmd.contains("/") { return URL(fileURLWithPath: cmd).standardizedFileURL.resolvingSymlinksInPath().path }
    for dir in (ProcessInfo.processInfo.environment["PATH"] ?? "").split(separator: ":") {
        let p = "\(dir)/\(cmd)"
        if FileManager.default.isExecutableFile(atPath: p) {
            return URL(fileURLWithPath: p).resolvingSymlinksInPath().path
        }
    }
    return nil
}

/// Allowlist next to the binary: lines "<key.path> <absolute command path>". If the file
/// exists, `run` refuses any pairing not listed. Keep it in the root-owned bin/ with the binary.
func allowed(key: String, cmdPath: String) throws -> Bool? {
    // The real executable, never argv[0]: run by name from PATH, argv[0] has no directory and
    // would resolve against the caller's working directory.
    guard let me = Bundle.main.executableURL?.resolvingSymlinksInPath() else {
        throw Fail("Cannot locate this executable to find secret-run.allow.")
    }
    let file = me.deletingLastPathComponent().appendingPathComponent("secret-run.allow").path
    guard let text = try? String(contentsOfFile: file, encoding: .utf8) else { return nil }
    for line in text.components(separatedBy: .newlines) {
        let parts = line.split(separator: " ", maxSplits: 1).map(String.init)
        if parts.count == 2, !parts[0].hasPrefix("#"), parts[0] == key,
           which(parts[1].trimmingCharacters(in: .whitespaces)) == cmdPath { return true }
    }
    return false
}

// MARK: - commands

func usage() -> Never {
    err("""
    secret init --from FILE [--force] [--software-key-for-testing]   create key + encrypt (no prompt)
    secret update --from FILE                 re-encrypt with the SAME key (no prompt)
    secret verify                             decrypt round trip, prints a count (PROMPTS)
    secret get KEY                            one value on stdout (PROMPTS)
    secret list                               key names (PROMPTS - it must decrypt to enumerate)
    secret materialize                        whole YAML to a 0600 temp file, path on stdout (PROMPTS)
    secret run --env NAME=key.path [...] -- CMD [ARGS]   exec CMD with the values in its env (PROMPTS)
    secret edit                               decrypt, edit in $EDITOR, re-encrypt (PROMPTS once)
    secret remove-plaintext FILE              after verify + backup, zero-fill and delete FILE (PROMPTS)
    store: \(storePath)  (override: SECRET_STORE_PATH)
    """)
    exit(2)
}

func opt(_ args: inout [String], _ name: String) -> String? {
    guard let i = args.firstIndex(of: name), i + 1 < args.count else { return nil }
    let v = args[i + 1]; args.removeSubrange(i...(i + 1)); return v
}
func flag(_ args: inout [String], _ name: String) -> Bool {
    guard let i = args.firstIndex(of: name) else { return false }
    args.remove(at: i); return true
}

func main() throws {
    var args = Array(CommandLine.arguments.dropFirst())
    guard !args.isEmpty else { usage() }
    let cmd = args.removeFirst()

    switch cmd {
    case "init":
        guard let from = opt(&args, "--from") else { usage() }
        let force = flag(&args, "--force"), soft = flag(&args, "--software-key-for-testing")
        if FileManager.default.fileExists(atPath: storePath) && !force {
            throw Fail("\(storePath) exists. 'update' re-encrypts with the SAME key; --force makes a NEW key "
                + "and every old copy of the store becomes unreadable forever.")
        }
        let k = try newKey(software: soft)
        try saveStore(try seal(try readFile(from), kind: k.kind, key: k.key, pub: k.pub))
        err("Encrypted \(leaves(String(decoding: try readFile(from), as: UTF8.self)).count) values to \(storePath) "
            + "(\(k.kind)). Next: secret verify - and confirm a system prompt appeared.")

    case "update":
        guard let from = opt(&args, "--from") else { usage() }
        let s = try loadStore()
        try saveStore(try seal(try readFile(from), kind: s.kind, key: s.key, pub: try unb64(s.pub)))
        err("Re-encrypted with the same key.")

    case "verify":
        let n = leaves(String(decoding: try unseal(try loadStore(), reason: "verify the secret store"), as: UTF8.self)).count
        err("Store opened: \(n) values. If no system prompt appeared, the store is NOT gated - stop and investigate.")

    case "get":
        guard let key = args.first else { usage() }
        let plain = try unseal(try loadStore(), reason: "print the secret \(key)")
        print(try lookup(leaves(String(decoding: plain, as: UTF8.self)), key))

    case "list":
        let plain = try unseal(try loadStore(), reason: "list the secret names")
        leaves(String(decoding: plain, as: UTF8.self)).forEach { print($0.0) }

    case "materialize":
        print(try materialize(try unseal(try loadStore(), reason: "write all secrets to a temporary file")))

    case "run":
        guard let dd = args.firstIndex(of: "--"), dd + 1 < args.count else { usage() }
        var head = Array(args[..<dd]); let argv = Array(args[(dd + 1)...])
        var pairs: [(env: String, key: String)] = []
        while let e = opt(&head, "--env") {
            let p = e.split(separator: "=", maxSplits: 1).map(String.init)
            guard p.count == 2 else { throw Fail("--env wants NAME=key.path, got '\(e)'.") }
            pairs.append((p[0], p[1]))
        }
        guard !pairs.isEmpty, head.isEmpty else { usage() }
        guard let exe = which(argv[0]) else { throw Fail("Command not found: \(argv[0])") }
        for p in pairs {   // before the prompt: a refused pairing never asks
            if try allowed(key: p.key, cmdPath: exe) == false {
                throw Fail("\(p.key) is not allowed for \(exe) (see secret-run.allow next to this binary).")
            }
        }
        let shown = argv.joined(separator: " ")
        let reason = "run \"\(shown.count > 80 ? String(shown.prefix(77)) + "..." : shown)\" with "
            + pairs.map { $0.env }.joined(separator: ", ")
        let all = leaves(String(decoding: try unseal(try loadStore(), reason: reason), as: UTF8.self))
        for p in pairs { setenv(p.env, try lookup(all, p.key), 1) }
        let cargs = argv.map { strdup($0) } + [nil]
        execv(exe, cargs)
        throw Fail("exec \(exe) failed: \(String(cString: strerror(errno)))")

    case "edit":
        let s = try loadStore()
        let tmp = try materialize(try unseal(s, reason: "edit the secret store"))
        defer { wipe(tmp) }
        let before = try readFile(tmp), countBefore = leaves(String(decoding: before, as: UTF8.self)).count
        // A terminal editor that blocks ($EDITOR) is the reliable path; GUI editors that hand off to a
        // running instance return at once - hence the explicit Enter below either way.
        let editor = ProcessInfo.processInfo.environment["EDITOR"] ?? "nano"
        let p = Process(); p.executableURL = URL(fileURLWithPath: "/bin/sh")
        p.arguments = ["-c", "\(editor) \"$0\"", tmp]
        try p.run(); p.waitUntilExit()
        err("Save and close the editor, then press Enter to re-encrypt (Ctrl-C aborts; the temp file is wiped).")
        _ = readLine()
        let after = try readFile(tmp)
        if sha256(after) == sha256(before) { err("Unchanged - nothing re-encrypted."); return }
        let countAfter = leaves(String(decoding: after, as: UTF8.self)).count
        if countAfter == 0 { throw Fail("The edited file has no values - refusing; the old store is intact.") }
        if countAfter < countBefore {
            err("Value count dropped \(countBefore) -> \(countAfter). Type YES to encrypt anyway:")
            if readLine() != "YES" { return }
        }
        try saveStore(try seal(after, kind: s.kind, key: s.key, pub: try unb64(s.pub)))
        err("Re-encrypted with the same key.")

    case "remove-plaintext":
        guard let file = args.first else { usage() }
        let plainCount = leaves(String(decoding: try readFile(file), as: UTF8.self)).count
        let storeCount = leaves(String(decoding: try unseal(try loadStore(), reason: "check the store before deleting the plaintext"), as: UTF8.self)).count
        guard storeCount >= plainCount else {
            throw Fail("The store has \(storeCount) values but \(file) has \(plainCount) - refusing.")
        }
        err("The store holds \(storeCount) values. The key cannot be exported: without an off-machine backup "
            + "(password manager) a lost Mac means lost values. Type BACKED-UP to delete \(file):")
        guard readLine() == "BACKED-UP" else { err("Not deleted."); return }
        wipe(file); err("Deleted \(file).")

    default: usage()
    }
}

// Ctrl-C during `edit` must still wipe the temp: ignore SIGINT in this process (the child editor
// gets its own), so readLine returns nil and the defer runs.
signal(SIGINT, SIG_IGN)
do { try main() } catch let f as Fail { err(f.msg); exit(1) } catch { err("\(error)"); exit(1) }
