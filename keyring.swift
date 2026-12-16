import Foundation
import Security
import Darwin

// MARK: - Helpers

func die(_ msg: String) -> Never {
    fputs("keyring: error: \(msg)\n", stderr)
    exit(2)
}

func jsonStr(_ s: String) -> String {
    let data = try! JSONSerialization.data(withJSONObject: s, options: .fragmentsAllowed)
    return String(data: data, encoding: .utf8)!
}

let errSecInteractionNotAllowed: OSStatus = -25308

func needsAuth(_ st: OSStatus) -> Bool {
    return st == errSecAuthFailed || st == errSecInteractionNotAllowed
}

func secErr(_ st: OSStatus) -> String {
    if let msg = SecCopyErrorMessageString(st, nil) { return msg as String }
    return "OSStatus \(st)"
}

func failWith(_ st: OSStatus) -> Never {
    fputs("keyring: \(secErr(st))\n", stderr)
    exit(1)
}

// Prompt on /dev/tty with echo disabled; returns the entered string.
func readTTYPassword(_ prompt: String) -> String {
    guard let tty = fopen("/dev/tty", "r+") else {
        fputs(prompt, stderr); fflush(stderr)
        var old = termios()
        tcgetattr(STDIN_FILENO, &old)
        var new = old; new.c_lflag &= ~UInt(ECHO)
        tcsetattr(STDIN_FILENO, TCSANOW, &new)
        let pw = readLine(strippingNewline: true) ?? ""
        tcsetattr(STDIN_FILENO, TCSANOW, &old)
        fputs("\n", stderr)
        return pw
    }
    defer { fclose(tty) }
    fputs(prompt, tty); fflush(tty)
    var old = termios()
    tcgetattr(fileno(tty), &old)
    var new = old; new.c_lflag &= ~UInt(ECHO)
    tcsetattr(fileno(tty), TCSANOW, &new)
    var buf = [CChar](repeating: 0, count: 4096)
    fgets(&buf, 4096, tty)
    tcsetattr(fileno(tty), TCSANOW, &old)
    fputs("\n", tty)
    var result = String(cString: buf)
    if result.hasSuffix("\n") { result.removeLast() }
    return result
}

// Unlock login.keychain-db via `security unlock-keychain -p`.
func unlockKeychain(_ password: String) {
    let kcPath = "\(FileManager.default.homeDirectoryForCurrentUser.path)/Library/Keychains/login.keychain-db"
    let proc = Process()
    proc.executableURL  = URL(fileURLWithPath: "/usr/bin/security")
    proc.arguments      = ["unlock-keychain", "-p", password, kcPath]
    proc.standardOutput = FileHandle.nullDevice
    proc.standardError  = FileHandle.nullDevice
    try? proc.run()
    proc.waitUntilExit()
}

// Prompt for the keychain password and unlock. Called when an operation returns an auth error.
func promptUnlock() {
    let pw = readTTYPassword("Enter password for keychain 'login': ")
    unlockKeychain(pw)
}

// MARK: - Keychain operations (return OSStatus so callers can detect auth errors)

// A nil account matches any account for the service.
func findPw(service: String, account: String?) -> (String?, OSStatus) {
    var out: AnyObject?
    var q: [String: Any] = [
        kSecClass       as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecReturnData  as String: true,
        kSecMatchLimit  as String: kSecMatchLimitOne,
    ]
    if let account = account { q[kSecAttrAccount as String] = account }
    let st = SecItemCopyMatching(q as CFDictionary, &out)
    guard st == errSecSuccess,
          let data = out as? Data,
          let pw   = String(data: data, encoding: .utf8)
    else { return (nil, st) }
    return (pw, st)
}

// delete-then-add mirrors keyring's set_generic_password; returns final add status.
func setPw(service: String, account: String, password: String) -> OSStatus {
    let base: [String: Any] = [
        kSecClass       as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
    ]
    SecItemDelete(base as CFDictionary)   // suppress error — item may not exist
    var add = base
    add[kSecValueData as String] = password.data(using: .utf8)!
    return SecItemAdd(add as CFDictionary, nil)
}

func delPw(service: String, account: String) -> OSStatus {
    let q: [String: Any] = [
        kSecClass       as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
    ]
    return SecItemDelete(q as CFDictionary)
}

// MARK: - Argument parsing

var listBackends = false
var disable      = false
var getMode      = "password"
var outputFmt    = "plain"
var operation: String? = nil
var service: String?   = nil
var username: String?  = nil

var i = 1
let argv = CommandLine.arguments
while i < argv.count {
    let arg = argv[i]
    func nextArg() -> String {
        i += 1; guard i < argv.count else { die("expected one argument") }; return argv[i]
    }
    switch arg {
    case "-p", "--keyring-path":    let _ = nextArg()   // ignored
    case "-b", "--keyring-backend": let _ = nextArg()   // ignored
    case "--list-backends": listBackends = true
    case "--disable":       disable = true
    case "--mode":
        let m = nextArg()
        guard ["password", "creds"].contains(m) else {
            die("argument --mode: invalid choice: '\(m)' (choose from 'password', 'creds')")
        }
        getMode = m
    case "--output":
        let f = nextArg()
        guard ["plain", "json"].contains(f) else {
            die("argument --output: invalid choice: '\(f)' (choose from 'plain', 'json')")
        }
        outputFmt = f
    case "-h", "--help":
        print("""
usage: keyring [-h] [-p KEYRING_PATH] [-b KEYRING_BACKEND] [--list-backends]
               [--disable] [--mode {password,creds}] [--output {plain,json}]
               [{get,set,del,diagnose}] [service] [username]
""")
        exit(0)
    case "get", "set", "del", "diagnose":
        guard operation == nil else { die("unrecognized argument: \(arg)") }
        operation = arg
    default:
        if arg.hasPrefix("-") {
            die("unrecognized argument: \(arg)")
        } else if operation == nil {
            die("argument operation: invalid choice: '\(arg)' (choose from 'get', 'set', 'del', 'diagnose')")
        } else if service == nil {
            service = arg
        } else if username == nil {
            username = arg
        } else {
            die("unrecognized argument: \(arg)")
        }
    }
    i += 1
}

// MARK: - Early exits

if listBackends { print("macOS Keychain (keyring.backends.macOS.Keyring)"); exit(0) }
if disable      { exit(0) }

if operation == "diagnose" {
    let home   = FileManager.default.homeDirectoryForCurrentUser.path
    let config = "\(home)/Library/Preferences/python-keyring"
    let exists = FileManager.default.fileExists(atPath: config)
    print("config path: \(config)\(exists ? "" : " (absent)")")
    print("data root: \(home)/Library/Keychains")
    exit(0)
}

guard let op = operation else { die("Specify operation (get, set, del, diagnose).") }

// MARK: - Validate positional args

if op == "get" && getMode == "creds" {
    guard service != nil else { die("get requires service") }
} else {
    guard service  != nil else { die("\(op) requires service and username") }
    guard username != nil else { die("\(op) requires service and username") }
}

let svc  = service!
let acct = username ?? ""

// MARK: - Execute with auto-prompt on auth failure

switch op {
case "get":
    let lookupAcct: String? = getMode == "creds" ? nil : acct
    var (pw, st) = findPw(service: svc, account: lookupAcct)
    if pw == nil && needsAuth(st) {
        promptUnlock()
        (pw, st) = findPw(service: svc, account: lookupAcct)
    }
    guard let pw = pw else { failWith(st) }

    if getMode == "creds" {
        outputFmt == "json"
            ? print("{\"username\": null, \"password\": \(jsonStr(pw))}")
            : { print("None"); print(pw) }()
    } else {
        outputFmt == "json"
            ? print("{\"password\": \(jsonStr(pw))}")
            : print(pw)
    }

case "set":
    let pw: String
    if isatty(STDIN_FILENO) != 0 {
        pw = readTTYPassword("Password for '\(acct)' in '\(svc)': ")
    } else {
        var s = String(data: FileHandle.standardInput.readDataToEndOfFile(), encoding: .utf8) ?? ""
        if s.hasSuffix("\n") { s.removeLast() }   // strip_last_newline
        pw = s
    }
    var st = setPw(service: svc, account: acct, password: pw)
    if needsAuth(st) {
        promptUnlock()
        st = setPw(service: svc, account: acct, password: pw)
    }
    if st != errSecSuccess { failWith(st) }

case "del":
    var st = delPw(service: svc, account: acct)
    if needsAuth(st) {
        promptUnlock()
        st = delPw(service: svc, account: acct)
    }
    if st != errSecSuccess { failWith(st) }

default: break
}
