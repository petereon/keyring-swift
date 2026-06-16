# keyring

A drop-in native replacement for the Python [`keyring`](https://github.com/jaraco/keyring) CLI on
macOS. Single Swift file, compiles to a ~80 KB binary, talks directly to the macOS Keychain via the
Security framework — no Python interpreter, no dynamic backend discovery, no import cost.

Useful for when your security policies enforce signed binaries and Python interpreter does not satisfy.

## Build

Requires the Xcode command-line tools (`swiftc`). [`just`](https://github.com/casey/just) is used
for convenience but optional.

```sh
just            # → swiftc -O -o keyring keyring.swift
# or
swiftc -O -o keyring keyring.swift
```

Install by copying the resulting `keyring` binary somewhere on `PATH` ahead of any Python-installed
`keyring`:

```sh
cp keyring ~/.local/bin/keyring
```

## Usage

```
keyring [-h] [-p KEYRING_PATH] [-b KEYRING_BACKEND] [--list-backends]
        [--disable] [--mode {password,creds}] [--output {plain,json}]
        [{get,set,del,diagnose}] [service] [username]
```

### Operations

| Operation  | Description                                                              |
| ---------- | ------------------------------------------------------------------------ |
| `get`      | Print the password for `service`/`username` to stdout.                   |
| `set`      | Store a password. Read from `/dev/tty` (no echo) if interactive, else from stdin. |
| `del`      | Delete the entry for `service`/`username`.                               |
| `diagnose` | Print config + data root paths (compatibility with Python's `diagnose`). |

### Flags

| Flag                        | Behaviour                                                                                  |
| --------------------------- | ------------------------------------------------------------------------------------------ |
| `--mode {password,creds}`   | `password` (default) returns the secret only. `creds` mimics Python's "find credentials": no `username` arg, prints `None\n<password>` in plain mode or `{"username": null, "password": "..."}` in JSON. |
| `--output {plain,json}`     | Output format for `get`. JSON matches Python's shape (`{"password": "..."}` or the `creds` variant above). |
| `--list-backends`           | Prints `macOS Keychain (keyring.backends.macOS.Keyring)` and exits 0.                      |
| `--disable`                 | No-op (exits 0). Present for CLI compatibility.                                            |
| `-p`, `--keyring-path`      | Accepted and **ignored** — there is only one backend (login Keychain).                     |
| `-b`, `--keyring-backend`   | Accepted and **ignored** — same reason.                                                    |
| `-h`, `--help`              | Print usage.                                                                               |

### Examples

```sh
# Set a password (interactive prompt on /dev/tty)
keyring set pypi alice

# Pipe a password in
printf 'hunter2' | keyring set pypi alice

# Get it back
keyring get pypi alice
# hunter2

# JSON output
keyring get --output json pypi alice
# {"password": "hunter2"}

# Find credentials by service only
keyring get --mode creds --output json pypi
# {"username": null, "password": "hunter2"}

# Delete
keyring del pypi alice
```

## Auto-unlock behaviour

When a Keychain operation returns `errSecAuthFailed` (-25293) or `errSecInteractionNotAllowed`
(-25308) — typically because the login Keychain is locked or the session has no GUI access — the
binary will:

1. Prompt on `/dev/tty` for the login Keychain password (echo disabled).
2. Shell out to `/usr/bin/security unlock-keychain -p <pw> ~/Library/Keychains/login.keychain-db`.
3. Retry the original operation exactly once.

If the retry still fails the underlying `OSStatus` is printed to stderr and the process exits with
status 1. This is the same behaviour Python's `keyring` gets implicitly via the Security agent
prompt, except here it works in non-GUI sessions (SSH, remote tmux) as well.

## Exit codes

| Code | Meaning                                                                   |
| ---- | ------------------------------------------------------------------------- |
| `0`  | Success.                                                                  |
| `1`  | Keychain operation failed (after one unlock retry). Error on stderr.      |
| `2`  | CLI usage error (bad/missing arguments, invalid choice).                  |

## Compatibility notes

- **Generic passwords only** (`kSecClassGenericPassword`). Internet passwords are not supported —
  none of the consumers this is meant to replace use them.
- `set` mirrors Python's `set_generic_password`: delete-then-add, so updating an existing entry
  doesn't accumulate duplicates and doesn't require modify-ACL permission on the old item.
- The `diagnose` output points at `~/Library/Preferences/python-keyring` (config) and
  `~/Library/Keychains` (data root) so tooling that greps the output keeps working.
- No write to the Keychain ACL is attempted; the new item is owned by this binary's code signature
  (or unsigned, if you built it yourself). If a previously-stored item was created by a different
  binary, the first `get` after a session unlock will trigger the standard Keychain
  "always-allow / allow once / deny" dialog — that's a macOS behaviour, not something this tool
  can suppress.

## Files

- `keyring.swift` — the entire implementation (~250 lines).
- `justfile` — `just` recipe wrapping `swiftc -O`.
- `keyring` — the built binary (gitignored).

## License

MIT — see [`LICENSE`](./LICENSE).
