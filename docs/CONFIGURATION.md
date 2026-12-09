# Configuration files and named profiles

Both applications accept the same explicit configuration file:

```powershell
.\wintun-socks.exe --config .\profiles.ini --profile work
```

Start with [examples/profiles.ini](../examples/profiles.ini). Configuration files
are **UTF-8 INI, not TOML**; no additional runtime or parser dependency is needed.
UTF-8 BOM, LF and CRLF are supported. Relative paths are relative to the process's
working directory, not the EXE or this documentation.

## File format

```ini
[defaults]
proxy = 127.0.0.1:1080
ipv6 = false
skip-as-source = true
run-seconds = 0

[work]
proxy = proxy.example:1080
default-route = true
ipv6 = true
bypass-addresses = 192.168.1.10,2001:db8::10

[selected]
skip-as-source = false
route = 203.0.113.10/32
route = 198.51.100.0/24
```

Replace the sample addresses with the intended proxy/destinations. Preferred
routes and explicit destination routes affect the whole computer. Merely naming
a profile does not isolate routing or create a kill switch.

- `[defaults]` is optional. Keys before the first section also belong to it.
- Every other section defines a named profile. Names are UTF-8, case-sensitive,
  may contain internal spaces, and cannot be empty or contain square brackets.
  Leading/trailing whitespace is trimmed. `defaults` is reserved: omit
  `--profile` to use only the common settings; the first named profile is never
  selected automatically.
- Use `key = value`, one setting per line. Key names are case-sensitive and match
  option names without `--`, except the positive `skip-as-source` boolean.
- Values are literal, **unquoted**, with leading/trailing spaces and tabs trimmed.
  There are no escapes, interpolation, includes, inheritance chains or commands.
  `${NAME}` and `%NAME%` are not expanded.
- A whole line starting with `#` or `;` after whitespace is a comment. There are
  **no inline comments**: `username = person#1` includes `#1` in the username.
- Booleans must be exactly `true` or `false`.
- Duplicate sections and duplicate scalar settings within a section are errors.
  `route` and `bypass-addresses` may repeat. Unknown keys, malformed values,
  non-UTF-8 data and embedded NUL/control characters fail before network setup.
  Individual values in **all** sections are validated, including unused ones.

## Supported settings

| Key | Value / built-in default |
| --- | --- |
| `proxy` | `[socks5://]HOST:PORT`, IPv4 or bracketed IPv6; required after merging. |
| `username` | SOCKS5 username, at most 255 UTF-8 bytes; empty means no authentication. |
| `password-env` | Name of the password environment variable; use together with `username`. |
| `ipv6` | `false`; enable tunneled IPv6 with `true`. |
| `skip-as-source` | `true`; `false` permits automatic Wintun source selection. |
| `default-route` | `false`; `true` prefers Wintun and implies `skip-as-source = false`. |
| `route` | One non-default IPv4 destination or CIDR per occurrence; initially empty. |
| `bypass-addresses` | Comma-separated numeric IPv4/IPv6 hosts; initially empty; requires `default-route = true`. |
| `self-test` | `false`; run the existing live self-test and exit with `true`. |
| `test-ip` | IPv4 self-test server; `1.1.1.1`. |
| `test-ipv6` | Global/ULA IPv6 self-test server; `2606:4700:4700::1111`; specifying this key requires IPv6 enabled in the effective settings. |
| `run-seconds` | `0` for no time limit, or 1–86400 seconds. |

No literal `password` key is accepted. DNS management, custom idle timeouts and
instance-alias overrides are not implemented by this configuration feature.

## Precedence and list replacement

Settings are merged in this order, from lowest to highest priority:

1. Built-in defaults.
2. Global keys / `[defaults]`.
3. The section explicitly selected with `--profile NAME`.
4. Command-line options, regardless of where `--config` and `--profile` occur.

Omitted values inherit. A scalar replaces the lower-priority scalar, including
`false`, an empty credential field, or `run-seconds = 0`. A proxy supplied on the
command line replaces the configured proxy; positional and `--proxy` syntax are
both supported, but supply only one CLI proxy.

The **first occurrence** of `route` or `bypass-addresses` in a higher-priority
layer replaces the entire inherited list. Subsequent occurrences in that layer
append unique entries, in order. For example, a CLI `--route` never silently keeps
unrelated routes from a profile. Normalized duplicate IPv4 routes are collapsed.
An empty `route =` or `bypass-addresses =` clears that layer's list; subsequent
occurrences can populate it again.

CLI counterparts for undoing inherited values:

| Option | Effect |
| --- | --- |
| `--no-ipv6` | Set `ipv6 = false`. |
| `--no-default-route` | Set `default-route = false`; clear incompatible bypasses separately. |
| `--no-self-test` | Set `self-test = false`. |
| `--skip-as-source` | Set `skip-as-source = true`, unless the effective preferred-default mode implies `false`. |
| `--clear-routes` | Empty the explicit route list. |
| `--clear-bypass-addresses` | Empty the bypass list. |
| `--run-seconds 0` | Remove the configured time limit. |

List clears take effect in argument order. To disable inherited authentication,
pass both `--username ''` and `--password-env ''`, or set both keys empty in the
selected profile. Older Windows PowerShell/native argument forwarding can drop
empty arguments; empty INI values work independently of the shell version.

An example overriding a full-tunnel profile without editing the file:

```powershell
.\wintun-socks.exe --config .\profiles.ini --profile work --proxy 127.0.0.1:1080 --no-ipv6 --no-default-route --clear-bypass-addresses
```

Final constraints are checked **after merging**: bypasses still require preferred
defaults, an explicit IPv4 `/32` cannot also be bypassed, explicit `/0` routes are
forbidden, and configured `test-ipv6` requires effective IPv6. Disabling
`default-route` only removes its implied source policy; an independently
configured `skip-as-source = false` is still inherited.

## Checking and listing without changing the network

```powershell
.\wintun-socks.exe --config .\profiles.ini --profile work --check-config
```

`--check-config` validates the file, the selected effective options and selected
password environment variable, including SOCKS5 credential byte lengths. It
returns `0` for success or `1` for invalid/missing configuration or credentials.
It also works with CLI-only settings. It does **not** initialize Wintun, claim an
instance mutex, create/reset Stop/Completed events, inspect/modify system routes,
resolve hostnames, contact the proxy or run the live self-test. Consequently it
cannot prove connectivity, proxy availability, bypass reachability, or detect a
hostname proxy lying inside an explicit route. Runtime startup checks still apply.

```powershell
.\wintun-socks.exe --config .\profiles.ini --list-profiles
```

The console application prints one named section per line, in file order,
excluding `[defaults]`. Listing validates syntax and individual values but does
not require a proxy in `[defaults]`, validate cross-field dependencies or read
any password environment variable. Partial profiles can be completed by CLI
options when running/checking. An empty file lists no profiles. Missing files,
unknown requested profiles and invalid files fail instead of falling back.

`--list-profiles` requires `--config`; `--profile` also requires `--config`.
Check/list actions are mutually exclusive. Both EXEs retain their Windows UAC
manifest and direct `wintun.dll` import, so elevation/runtime requirements still
apply to these commands. `--help` and `--version` do not load a config file.

The background EXE remains completely silent on success and failure, including
list/check operations. Use the console EXE for text or inspect the process exit
code from a controller. No effective-configuration/password dump is produced.

## Credentials, identity and file lifetime

```ini
[authenticated]
proxy = proxy.example:1080
username = user
password-env = SOCKS_PASSWORD
```

Set the environment variable in the process that starts the application:

```powershell
$env:SOCKS_PASSWORD = 'your-password'
```

```powershell
.\wintun-socks.exe --config .\profiles.ini --profile authenticated
```

Only the selected effective environment reference is read, after CLI overrides.
Unused profiles need not have their credentials present. The file stores no
password, and errors do not echo rejected literal-password values. SOCKS5 itself
does not encrypt authentication or traffic; use a trusted proxy connection.
Treat config files as private: they can contain proxy addresses, usernames and
routing policy. Keep them writable only by trusted users, especially when an
elevated launcher uses them.

Profile names are configuration selectors, **not** adapter aliases. Adapter,
mutex and event identities continue to depend on the effective proxy,
credentials and IPv6 flag, as documented in [INTEGRATION.md](INTEGRATION.md).
Two differently named profiles with the same identity cannot run simultaneously.
Existing CLI-only invocations and controller event names remain compatible.

Configuration is parsed before any network/lifecycle initialization, so an
invalid file cannot reset control events belonging to another running instance.
The selected profile does not need to be physically adjacent to `[defaults]`;
section order only controls the order printed by `--list-profiles`.

The file is read once, only when `--config` is explicitly supplied; there is no
automatic discovery, file watcher, reload or polling timer. Editing the file does
not change a running instance: stop it gracefully and start it again.
