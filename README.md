# killsis-antivirus

Windows antivirus I wrote in plain Python, no dependencies. Signature scanning plus a heuristic engine that actually parses PE files by hand, a background guard that watches your download folders, quarantine, the works. Builds to a real .exe with PyInstaller.

It is not a Defender replacement and I won't pretend otherwise. The shipped signature database is small on purpose (see below), the heuristics do the heavy lifting, and heuristics can false-positive. Run it next to Defender, not instead of it.

## What it catches

- Known-bad files by SHA-256 hash and byte-pattern signatures with wildcards (`signatures.json`)
- Process injection: imports like VirtualAllocEx + WriteProcessMemory + CreateRemoteThread together
- Packed/obfuscated binaries: high-entropy sections, RWX sections, packer section names, big overlays, missing import table
- Downloaders and keyloggers by API combination, not just single imports
- Disguises: `invoice.pdf.exe`, executables renamed to `.docx`, documents renamed to `.exe`
- Executables sitting in Temp/AppData/Public/Downloads, and files with the "downloaded from internet" mark
- Malicious scripts: powershell `-enc`, download cradles, `certutil -urlcache`, shadow-copy deletion, hidden windows, execution-policy bypass, long base64 blobs
- Office documents with macro auto-run markers, shortcuts pointing at powershell/cmd/mshta
- Bad files hiding inside zip/jar/apk archives, scanned recursively
- Suspicious running processes (running from Temp/AppData, known tool names)
- Persistence: Run/RunOnce keys, Startup folder, scheduled tasks pointing at scripts or temp paths

## How scoring works

Every check adds points, all weights live in `config.json`. Under 40 is clean, 40-79 is suspicious (reported), 80+ is malicious (quarantined if auto-quarantine is on). A signature hit is an instant malicious verdict. Nothing is ever deleted unless you set `auto_delete: true`, and processes are never killed unless you set `kill_processes: true`. Both default off.

Quarantined files are XOR-obfuscated so they can't run by accident, with a metadata index so restore puts them back exactly where they were.

## Get the .exe

Easiest: grab `killsis-antivirus-windows` from the Actions tab artifacts, or from Releases when a version tag is pushed. You get two executables:

- `killsis-antivirus.exe` - the CLI scanner
- `killsis-guard.exe` - real-time protection, no window, runs in the background

Build it yourself on Windows:

```
build.bat
```

That installs PyInstaller, builds both exes into `dist\`, and drops a starter `config.json` next to them. Edit that config before first run, at minimum check the paths.

From source (any OS, Python 3.10+):

```
cp config.example.json config.json
python antivirus.py status
```

## Usage

```
killsis-antivirus scan C:\Users\me\Downloads
killsis-antivirus scan suspicious.exe --json
killsis-antivirus quick
killsis-antivirus full
killsis-antivirus scan-procs
killsis-antivirus audit
killsis-antivirus quarantine list
killsis-antivirus quarantine restore <id>
killsis-antivirus quarantine delete <id>
killsis-antivirus update
killsis-antivirus status
```

Exit codes: 0 clean, 1 threats found, 2 error. Handy for scripts.

## Real-time guard

```
killsis-guard.exe
killsis-antivirus install-autostart
```

The guard polls the folders in `guard_paths` (Downloads, Desktop, Temp, Startup by default), waits for a file to finish writing, scans it, and quarantines it if it's malicious. Everything goes to `killsis-av.log` with rotation. `install-autostart` adds it to the registry Run key so it starts at logon; `uninstall-autostart` removes it. Only one guard instance runs at a time.

## Test it with EICAR

EICAR is the industry-standard harmless test file every AV is supposed to catch. Create `eicar.com` with this exact content, then scan it:

```
X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*
```

It should come back malicious by signature and land in quarantine. Restore it from quarantine if you want to play more.

## Signatures

`signatures.json` ships with the EICAR entries so you can verify detection works. Add your own hashes/patterns in the same format, or host a bigger list somewhere and set `signatures_url` in config, then `killsis-antivirus update` fetches and validates it (old file kept as `.bak`).

## Config

Everything tunable is in `config.json`: thresholds, every heuristic weight, API weights and combos, script regex patterns, risky paths, guard folders and timing, exclusions, worker threads, cache, logging. `config.example.json` is the reference. Bad config fails loudly with the exact problem instead of silently scanning wrong.

## Limits, honestly

- Signature DB is a starter, not a feed. Without your own list it leans on heuristics.
- Heuristics will occasionally flag legit packed installers and admin tools. That's why quarantine has restore and nothing auto-deletes.
- No kernel driver, no AMSI, no cloud lookup. The guard polls folders, it doesn't intercept every file open like Defender does.
- Unsigned exe, so SmartScreen will complain on first run. Build it yourself if that bothers you, the source is right here.
- Archive scanning covers zip-based formats, depth-limited, no password-protected archives.

## Tests

```
python tests/test_antivirus.py
```

Covers EICAR by hash and pattern, synthetic injection PE, clean PE staying clean, script cradles, macros, archives, quarantine roundtrip, cache, config validation.

MIT license. By KillSiS.
