<p align="center">
  <img src="assets/sshspan-readme-hero.svg" alt="SSHSpan - encrypted SSH key management" width="100%">
</p>

# SSHSpan

Cross-platform SSH key manager, SSH client, and SFTP file transfer tool for the desktop -
built on **Rust + Tauri v2** (Windows and Linux).

SSHSpan gives you a single, encrypted home for every SSH key you own, a PuTTY-grade terminal
to use them, and a FileZilla-style file browser over the same live connection. Generate new
keys, import existing ones, organize keys and servers into separate category trees, deploy
keys to `~/.ssh/` with matching `Host` blocks in SSHSpan's managed SSH config (you add one
`Include` line to your own `~/.ssh/config` to use them), connect to your servers, and move
files - all from one keyboard-friendly app. Private keys are encrypted at rest with
AES-256-GCM behind a master password; the master password itself lives only in memory and the
vault auto-locks after 15 minutes without a key press, click, scroll or touch by default
(locking closes every live SSH session; file transfers go on until they are done, unless you
switch that off. A warning appears 60 seconds before an idle lock, and a lock you start in the
window asks first when it ends something).

All sensitive logic - crypto, vault, database, SSH, SFTP - runs in a compiled **Rust** core.
The UI is vanilla HTML/CSS/JS in your OS webview: no Electron, no bundled Chromium, no Node
runtime, and no WebView DevTools in release builds. The Windows installer is ~9 MB. There is no
telemetry and no cloud service. The network connections SSHSpan can make are: SSH/SFTP sessions
to the servers you use, the update check against GitHub (on by default, disableable in
Settings) and - only if you enable them - Bitwarden sync (to the server you configure), an AI
provider (your chat, session details and recent terminal text) and MCP servers. See
[docs/PRIVACY.md](docs/PRIVACY.md). Installers are checked against a SHA-256 digest and a
minisign signature before they run and a missing or invalid signature refuses the update;
[docs/SECURITY.md](docs/SECURITY.md) explains what that does and does not protect.

## What's new

- **v1.12.0** - A new file browser: local and remote files side by side with folder trees, keyboard
  control, compare and synchronized browsing, and one list of transfers with pause, resume and the
  reason of each failure. Nothing replaces a file without your choice. Transfers go on after a lost
  connection, and while the vault is locked. Distant servers are several times faster, and accounts
  that allow only SFTP work. SSH gets a post-quantum key exchange with OpenSSH 8.5 to 9.8 too, and a
  changed host key asks instead of refusing. Dependency security updates. Some things behave in
  another way than before: see "Changed" in [every change](CHANGELOG.md#1120---2027-01-01).
- **v1.11.1** - The Linux AppImage works again: it could not be run by an unprivileged user at
  all (the inner launcher shipped mode 0770 and its directories 0700, root-owned - the AppImage
  catalog's automated test caught this), and it required glibc 2.39 so Ubuntu 22.04 could not
  start it; it is now built on Ubuntu 22.04 with world-executable launchers and directories, and
  CI verifies both on every pull request. Dependency security updates (`cookie`, `url`). See
  [every change](CHANGELOG.md#1111---2026-11-28).
- **v1.11.0** - Quick connect (connect to a host without saving it first; tick "Save for future
  reconnects" to keep it), `sshspan://` links and the PMXSpan integration (import servers, host-key
  proposals, "Manage in PMXSpan"), fixes for every confirmed finding of a full security audit, and
  dependency security updates (`russh` 0.65, `quinn`, `tokio`, `rustix`). See
  [every change](CHANGELOG.md#1110---2026-11-17).
- **v1.10.0** - A flaw-remediation pass over v1.9.1 driven by an eight-area internal audit
  ([report](docs/audit/2026-10-09/REPORT.md), [finding index](docs/audit/2026-10-09/README.md),
  [every change](CHANGELOG.md#1100---2026-10-18)). Confirmations and the idle auto-lock now work
  (the native `confirm()` guards were no-ops and the idle lock never fired); secret files can be
  written on Windows; backups are written and read by Rust behind native dialogs; the AI
  assistant can no longer press Enter and MCP approvals are bound to the definition you
  reviewed; deploy shows and writes the same OpenSSH-safe text and removes what it wrote;
  editing a server keeps its saved password and "Config" import reads your real
  `~/.ssh/config`; there is a Quit command, an exit teardown and an updater that binds the
  signature to the release; Bitwarden sync keeps data and reports what it did; SFTP transfers
  report a short copy as an error (SHA-256 verification is opt-in), edit-in-editor saves are
  checked for conflicts and local paths are confined; and the app has keyboard and
  screen-reader support (not tested with a screen reader).
  The SFTP file browser fits the default (1100x720) and minimum (880x560) window sizes, and
  in-page drag and drop uses pointer events, so it does not depend on the HTML5 drag events the
  Windows webview withholds; every drag also has a menu command.
  Credentials are bound to their destination by native questions that the page cannot answer
  (on Windows the default button is "Don't allow"; the GTK dialog on Linux sets none),
  and the Bitwarden sync now asks which server and account it may upload your keys and saved
  passwords to. A saved SSH password follows its account only, an approval for Bitwarden changes
  applies exactly the list you were shown, "Stop editing" no longer deletes changes the server does
  not have, and the deploy sheet shows the warnings and your own matching `Host` lines.
  Bitwarden accounts that use Argon2id can log in: SSHSpan read the memory setting in the wrong
  unit, so only accounts set to 16 MiB could. A server whose key file is
  protected by a passphrase says what to do instead of failing with a decoding error, and save
  dialogs open in your Downloads folder. A path picked in a save dialog is checked against the
  protected places like a typed one, and that now holds for the private-key export and "Create
  backup..." too (`~/.ssh` stays allowed for them). On Windows a key file is read only from this
  computer's drives.
- **v1.9.1** - Remote MCP servers for the AI assistant, plus fixes to the
  assistant panel and MCP integration. The assistant can attach remote MCP
  servers over Streamable HTTP (MCP 2025-11-25) and use their tools next to
  the built-in ones: per-tool approval with a SHA-256 pin that disables and
  demands re-approval if a definition changes, static auth (none / bearer /
  custom header / environment variable), a Rust-side call gate by access
  level (the human approval click itself is attested by the renderer),
  every result wrapped as untrusted data,
  and audit logging of every call by argument hash. MCP audit fixes cover
  credential origin binding, vault-lock generation checks, authenticated
  session teardown, input-schema persistence, aggregate tool caps, canonical
  collision handling, and immediate list-change refresh. The active access-level
  button and YOLO dialog are now legible, and MCP command argument casing is
  explicit and runtime-tested.
- **v1.9.0** - Audit remediation and the AI assistant. Two critical defects
  fixed: Bitwarden sync aborted every healthy run with a bogus "vault was locked"
  error (an inverted flag in the lock gate), and restoring a backup silently dropped
  each server's Bitwarden linkage - the next sync then pushed duplicates of every
  server into the vault (a SQL INSERT that bound 17 values against 14 placeholders,
  which sqlx swallows without erroring). Also: a vault lock racing an in-flight SFTP
  open no longer leaves a live channel behind, right-click at the prompt no longer
  pastes unconfirmed multi-line clipboard contents (and no longer double-pastes via
  the context menu), "Restart session" on a live tab no longer doubles every
  keystroke and loses close-detection, window resizes no longer steal focus from
  dialogs, the wheel no longer prints `^[[A^[[A` garbage inside `screen`/`tmux`,
  Split mode no longer half-disables the file browser, "Confirm before deleting a
  key" and the update-check opt-out actually take effect now, and the keyboard
  compatibility settings (rxvt Home/End, application cursor keys, keypad) were
  said to take effect (the audit later found they changed only the local display, not the
  session; fixed in v1.10.0 above). The AI assistant lands in this release: a
  chat panel docked beside the terminal (Ctrl+Shift+A) for OpenAI- and Anthropic-compatible
  providers, with a per-tab access level (Read / Draft / Execute / YOLO) chosen
  on a color-coded control - YOLO behind a red opt-in dialog - a vault-sealed
  API key, a Rust-side gate that refuses command execution below the Execute
  level, and audit logging of every command.
  Terminal output reaches the model only as untrusted data (a per-turn
  nonce-wrapped block the payload cannot forge), so text printed on the remote
  cannot pose as instructions.
- **v1.8.0** - UX pass over the whole renderer. The navigation is two objects (Keys,
  Servers) plus Settings: Deploy is now an action on the keys you have selected rather
  than a destination you visit afterwards, and the audit log is a Settings section. A Ctrl+K
  command palette searches keys, servers and categories and runs actions. The key list
  leads with each key's comment instead of its fingerprint, export moves to its own tab
  with a per-format Secret/Sealed/Public marker and a passphrase field that appears only
  when the format uses one, sessions gain a Shell/Files/Split surface control, the remote
  path is a clickable breadcrumb, and Settings is sectioned with one toggle component
  throughout. Two bugs fixed along the way: the search box did nothing in the default
  grouped key view, and the deploy preview joined its lines on a literal `\n`.
  Also in this release: the Send-to folder scan is bounded by progress rather
  than a flat 120s cap, and rustls is bumped to 0.23.45 for RUSTSEC-2026-0285.
- **v1.7.3** - Security release resolving a full source audit: the renderer-to-native
  executable-staging chain is closed, a vault lock now revokes in-progress connects/exports/
  syncs (not just live sessions), master-password rotation is atomic and covers the
  Bitwarden credential, download resume can no longer follow a planted `.part` symlink,
  recursive uploads re-check every descendant, backups no longer import local deletion
  paths, the updater resolves the signature from the right URL and binds the version to the
  asset, and Bitwarden Argon2id now matches the official client. Plus the SFTP queue's
  pause/resume, auto-retry, throttle, persistence, and integrity verification, richer remote
  listings, and a round of renderer/UI fixes.
- **v1.7.2** - Signed auto-updates (minisign-verified installers, fail-closed), consent-based
  host-key trust with strict refusals, private-key export straight to a file (never through
  the UI process), brute-force backoff, hardened staging and paths, and for SFTP: resumable
  transfers, conflict dialogs, directory comparison with synchronized browsing, drag & drop, and
  timestamp preservation.
- **v1.7.1** - Security patch: real PBES2 PKCS#8 export, SSRF and data-loss fixes, a verified
  auto-update path, and an XSS fix.
- **v1.7.0** - PuTTY-style terminal utilities: right-click terminal/tab context menu, copy
  all, paste confirmation, duplicate/restart sessions, configurable scrollback, bell
  behavior, keyboard compatibility settings, SSH keepalive, and normal remote Tab
  completion through an explicit `TERM=xterm-256color` + UTF-8 PTY setup.
- **v1.6.0** - Separate key and host categories: the Keys view and the Servers view
  each get their own category tree with independent recursive filters and uncategorized
  counts. Scope is enforced everywhere (assignments, parents, backup/restore) and syncs to
  Bitwarden under a separate `Hosts-` namespace. Plus a compact, keyboard-accessible
  category picker.
- **v1.5.0** - SFTP gets a background transfer queue, dual-pane browsing, a chmod dialog,
  recursive search, per-server bookmarks, multi-select, sorting, remote disk usage, and SFTP
  keep-alive.
- Full history in the [changelog](CHANGELOG.md).

## Known limitations

What v1.10.0 does not do or does not guarantee, with the reason. The security-relevant ones
are explained further in [docs/SECURITY.md](docs/SECURITY.md#accepted-risks-and-limitations),
which lists every accepted risk; the status of every audit finding is in the
[finding index](docs/audit/2026-10-09/README.md).

- **Key import formats.** Only OpenSSH private keys and PuTTY `.ppk` files can be imported,
  because each new key parser needs its own review (A7-03). PKCS#1, SEC1 and PKCS#8 private keys
  are refused with a message that says how to convert them; public keys and `authorized_keys`
  lines are refused with a message that asks for the matching private key.
- **No migration of Electron-era vaults.** The Rust app (1.3.6 and later) seals its vault
  differently from the Electron app (1.2.0 and earlier; Argon2id and HKDF instead of scrypt) and
  keeps it in a different place, and there is no importer. Export the keys from the Electron app
  and import them (A7-58).
- **Local paths are deny-listed, not granted.** SFTP download destinations, upload sources and
  local-pane changes are paths the page supplies. Paths built from remote names are confined to
  the folder you chose, and every path is checked against a list of protected locations, but a
  location that is not on the list (for example `~/.aws`) is still reachable by a compromised
  page; no SFTP local path is bound to a native dialog: "Download as..." uses up the save dialog's
  one-use grant when there is one, but a target without one is accepted under the same deny-list
  (A6-02). On Windows a path given as a network share (`\\host\...`) for an SFTP local path, or for
  a file to open with the system's default program (`system_open_external`), can make Windows sign
  in to that host when SSHSpan checks it; shares are not refused, so browsing a NAS in the local
  pane keeps working.
- **Approvals are attested by the page.** A compromised page can claim that a human clicked
  Approve for an AI command, an MCP tool call or an update, and Rust cannot observe the click.
  Destinations for secrets are therefore bound in Rust where that matters (the native
  questions - for an MCP credential, a stored API key and the Bitwarden sync destination - the
  saved-password account binding, the Bitwarden approval token); the rest is
  documented here and in [docs/SECURITY.md](docs/SECURITY.md#accepted-risks-and-limitations)
  rather than claimed as a control.
- **Sleep does not lock the vault.** Tauri v2 exposes no suspend or lock event of the operating
  system on the desktop, so suspending or locking the computer leaves the vault unlocked until
  the idle timer, the lock command or the tray's Lock ends it. A computer that sleeps also stops
  its transfers. If their connection is gone when it wakes up, they wait, and go on after you connect
  again.
- **Secrets in memory.** The master password and decrypted keys are in memory while the vault is
  unlocked, so a memory dump taken then exposes them. The SSH library keeps a password or
  keyboard-interactive answer in its send buffer until it is overwritten, and SSHSpan cannot
  wipe that copy (A6-11).
- **Updates.** The download shows no progress bar (A5-22). The verified installer is started by
  path from your temp folder, so code running as you could swap it in that moment; the Windows
  UAC prompt is not a boundary against that.
- **Key files on Windows.** A server's key file is read from any drive letter, a mapped network
  drive included (`C:\...`, `C:/...`, `\\?\C:\...`); every other spelling is never opened: a share
  or device (`\\server\share\...`, `\\?\UNC\...`, `\??\...`, `\\.\...`), another prefix
  (`\\?\Volume{...}`, `\\?\C:/...`) or a relative path (`key`, `\key`, `D:key`). The save warns and
  Connect and Test connection refuse, so a key on a share needs a mapped drive letter or a local
  copy.
- **Replacing a file by a transfer.** It needs write permission in the file's folder and puts a new
  file in its place, so ACLs and hard links are not kept. A transfer needs room for a name 13
  characters longer than the file's. If the connection breaks just as an upload or a "Send to" is
  complete, and SSHSpan is restarted before the transfer goes on, or if you quit just then, the next
  attempt can ask about the file as if it were another one. With OpenSSH (on Windows from version
  8.6), and with other servers that can replace a file by posix-rename, the new file takes the place
  of the old one in one step. On other servers, and when the server refuses that step, the old file
  is removed just before the new one gets its name. A connection that breaks between the two leaves
  the new content in `<name>.sshspan-part` until the transfer goes on. And if the server's own
  process hangs in that step and wakes up only after the file was sent again over a new connection,
  it can still carry out the old request: the name then holds an unfinished file until the new
  transfer is complete, or an older save of an edited file, or on servers without posix-rename no
  file. If that new transfer is cancelled or fails, the unfinished file stays. It counts as newer
  than its source, so send the file again with Overwrite and not with "If newer". Links to folders
  on the server are followed, so files can be replaced or added where such a link leads.
- **"If newer" trusts the clocks of both computers**, so a wrong clock can make it keep an old file
  or replace a new one. Without "Keep file times" (in More), and always after "Send to", a copy has
  the time of its transfer and counts as newer than its source. So a file that you save again while
  it is being sent can be left out by the "If" choices; send it again with Overwrite.
- **A file that changes while its transfer is paused**, waits for its connection or is tried again.
  The transfer starts over when the size or the time of the file is another one, or when it differs
  from the partial file in 64 KiB before the place where it goes on. After a restart of SSHSpan the
  size and time from before are not known. A change that keeps both, or that is older than the
  restart, and that is only before that block goes unnoticed: the finished copy then mixes both
  versions, and the "If" choices can leave it alone. SHA-256 checking, which is off by default,
  finds this.
- **Two transfers to one file** run one after the other. Only the one that began its partial file
  last goes on from it, and the other one starts over. SSHSpan knows by the server and the path that
  they have one destination. It does not see that when they reach the file in two ways: through a
  link to it or to its folder, by another path because a folder was renamed in between, as two saved
  servers that are one computer, or from another computer. Then one transfer can go on from the
  partial file of the other one. When both files are equal in the 64 KiB before that place, as two
  versions of one file can be, the finished copy mixes them. SHA-256 checking, which is off by
  default, finds this.
- **Edit in your editor.** Saving needs write permission in the file's folder and replaces the
  file, so ownership, ACLs and hard links are not kept. A conflict is detected by size and
  modification time (in whole seconds), so a same-size change in the same second is not noticed.
  Closing the tab, disconnecting or losing the session, or locking the vault ends every edit at
  once and deletes the local copies, saves that did not reach the server included; only "Stop
  editing" asks first. A save that lands in the instant between the "Stop editing" check and the
  delete is lost, and an Edit of the same file that lands in the instant before "Stop editing"
  marks it as being closed hands your editor a copy that the stop then deletes.
- **Bitwarden.** The server must be reachable over HTTPS by a public hostname. Deletions are never
  propagated. Test connection needs an unlocked vault. An older copy of a server stays
  reported on every sync until you delete it in Bitwarden. A category change waiting for the
  next sync is remembered on this computer only: it is not in a backup, so a restore does not
  carry it and the next category change marks again. With a system proxy set (`HTTP_PROXY` and
  `HTTPS_PROXY`, or the Windows proxy setting) the proxy resolves the vault's host name, so the
  connect-time check against private addresses does not apply; the check when the URL is saved or
  tested still runs ([docs/SECURITY.md](docs/SECURITY.md#accepted-risks-and-limitations)).
- **MCP servers.** Streamable HTTP only. The backend does not check a tool call's arguments for
  characters that disguise text; the approval card shows them escaped. Revoking a tool while its
  call is already on the wire cannot stop that call. The tools of a server that is not confirmed
  are still offered to the model; the backend refuses every call to it. The stored record is
  checked right before each request, never during one: a request already out is not recalled,
  and the "method not found" answers to a server's own requests inside an open response and the
  DELETE that ends a session are not checked against the record (the answers go to the same
  endpoint within the same exchange, at most eight per response, and stop at a vault lock; a
  DELETE only ends a session). When more than 16 session teardowns are pending at once, the rest
  are not sent and those sessions expire on their servers.
- **Native credential questions.** An "Allow" counts only after the dialog has been open for one
  second, measured from the moment the dialog is requested on the main thread. On Linux (GTK)
  the dialog is created from an idle callback, so a flooded main loop can use up part of that
  second before the dialog is visible. On Windows a stray Enter answers "Don't allow"
  (the default button); the GTK dialog sets no default button, so only a deliberate click on
  "Allow" can come early.
- **Locking.** Locking ends live sessions, so a long unattended job in a terminal is still cut at the
  idle timeout. File transfers go on (Settings, "Keep transferring files when the vault locks"). After
  the unlock their tab is not there any more: open the files of any server to see the list. If their
  connection is lost while the vault is locked, they wait until you unlock and connect again; with a
  Quick connect server that you did not save they fail, and you send them again. Its files that wait
  for your answer fail as soon as its connection has ended. A folder that was still being read then
  can be missing from the list, or a part of it: a message after the unlock says so. With the
  setting off, a lock pauses the transfers, also those that waited for a lost connection or for your
  answer. After the unlock, reconnect and press Resume all, which also starts the files that you had
  paused or only added. To go on with some of them, select their rows and press Resume. If they are
  of a Quick connect server that you did not save, they fail when you connect again, with the reason.
- **PMXSpan links: registration and discovery.** On Linux the registration writes a desktop entry
  under `~/.local/share/applications` and asks `xdg-mime` to make it the `sshspan` handler; on
  Windows it writes `HKCU\Software\Classes\sshspan`. An AppImage or a moved binary registers the
  path it runs from, so a stale entry can point at an old copy until SSHSpan runs again; a failure
  is logged, not shown, and links still arrive when PMXSpan starts SSHSpan directly. On macOS the
  scheme comes from the app bundle only, and whether `pmxspan://` has a handler cannot be checked,
  so PMXSpan is found by path there. Discovery reads the disk (and runs `xdg-mime` on Linux) only
  when Settings > Integrations or a PMXSpan action needs it.
- **PMXSpan: what is attested by whom.** A `connect` link or bundle comes from whatever program
  started SSHSpan with it; SSHSpan validates its form but cannot tell PMXSpan from another local
  program. That is why a received host key is only ever a proposal checked against the live key,
  why a key that differs from it is never trusted on PMXSpan's word, and why nothing is saved
  without the dialog. A proposal stored by an import applies to its `host:port` until that host is
  pinned; proposals are machine-local and not in backups. An origin (`origin_*` columns) is stored
  as PMXSpan named it, is in backups, and is not synced to Bitwarden.
- **What the tests do not exercise.** The renderer suites run in headless Chromium against stubbed
  IPC. Native dialogs, the tray, WebView2 and WebKitGTK rendering, screen readers, and real SFTP,
  Bitwarden and MCP servers were not exercised. A real SSH server is exercised by one CI check
  only, which connects to OpenSSH, runs a command and rekeys (see
  [docs/SECURITY.md](docs/SECURITY.md#ssh-key-exchange)). The Rust library and integration tests
  have also run natively on Windows 11, from test executables cross-built in WSL (see
  [CONTRIBUTING.md](CONTRIBUTING.md)). The `windows-latest` CI job passed on a runner for the
  first time on 2026-10-17, at `38e586e` (743 library, 47 integration and 20 MCP integration tests,
  natively); its first run had failed five tests that assumed Unix paths or a single ACL entry,
  since fixed. Its next run, at `fd4765d`, failed one test, because a database read gave up behind
  a run of writes on the loaded runner (since fixed), so the job stays `continue-on-error` until it
  passes consistently. Drag and drop is emulated: the suites remove the HTML5 drag events the
  Windows webview withholds and drive a real mouse, and no real WebView2 drag was run. The
  exit-time wait for MCP session teardowns (quit with a connected MCP server) needs a manual check
  on Windows.

## Screenshots

Taken with sample data.

<table>
  <tr>
    <td width="50%"><img src="screenshots/keys-view.png" alt="Keys: SSH keys of three types grouped by category, with the details of the selected key beside the list"></td>
    <td width="50%"><img src="screenshots/ssh-view.png" alt="Servers: the list of saved servers, two open sessions as tabs, and a shell in the terminal that names its post-quantum key exchange"></td>
  </tr>
  <tr>
    <td align="center"><strong>Keys and categories</strong><br>Keys in a category tree. The selected key shows its details, and Export has its own tab.</td>
    <td align="center"><strong>SSH client</strong><br>Saved servers and a tab for each session. The terminal names the key exchange.</td>
  </tr>
  <tr>
    <td width="50%"><img src="screenshots/sftp-view.png" alt="Files: local and remote files side by side, each with a folder tree, the activity log above and the transfers below"></td>
    <td width="50%"><img src="screenshots/deploy-view.png" alt="Deploy: a sheet over the key list with the host fields and a preview of the files and the Host block"></td>
  </tr>
  <tr>
    <td align="center"><strong>File browser</strong><br>Local and remote files with folder trees, the activity log and the list of transfers.</td>
    <td align="center"><strong>Deploy</strong><br>A sheet over the key list. It shows what it will write before it writes anything.</td>
  </tr>
  <tr>
    <td width="50%"><img src="screenshots/audit-view.png" alt="Settings, Audit log: a table of events with time and detail, with filters, CSV export and Clear log"></td>
    <td width="50%"><img src="screenshots/settings-view.png" alt="Settings, General: auto-lock, interface scale, confirmations, updates and file transfers"></td>
  </tr>
  <tr>
    <td align="center"><strong>Audit log</strong><br>A section of Settings. It records key, vault and connection events, with a filter and a CSV export.</td>
    <td align="center"><strong>Settings</strong><br>Auto-lock, interface scale, confirmations, updates and file transfers.</td>
  </tr>
</table>

## Features

### Keys
- **Generate** - RSA (the dialog offers 3072, 4096 and 8192 bits; the backend accepts
  2048-8192), Ed25519, ECDSA (nistp256/384/521), via the audited RustCrypto crates (`ssh-key`,
  and `p256`/`p384`/`p521` for ECDSA).
- **Import** - browse or paste an **OpenSSH private key** (passphrase-protected too) or a
  **PuTTY `.ppk`** (v3 and legacy v2, passphrase-protected too). Nothing else is imported:
  PKCS#1/SEC1/PKCS#8 PEM, public keys and `authorized_keys` lines are refused with a message
  naming what they are. To convert a private PEM, run `ssh-keygen -p -o -f <copy-of-the-key-file>`
  on a **copy** - it rewrites the copy in OpenSSH format and asks for a passphrase to keep or
  set (do not use `-N ""`, which removes the passphrase) - or save a `.ppk` from PuTTYgen. The
  Import dialog names the two supported formats and explains the conversion when it recognises
  another one. PuTTY files are checked for damage (the MAC of an unencrypted `.ppk` is verified
  and a missing one is refused).
- **Export** - OpenSSH new-format private, PuTTY `.ppk` v3, PKCS#8 PEM (plain, or encrypted -
  encrypted refuses an empty passphrase), SPKI PEM public, `authorized_keys` lines. Private
  exports are written by Rust straight to the file you choose; public exports go through the
  native save dialog too, so a cancel exports and audits nothing (save dialogs open in your
  Downloads folder, or your home folder if there is none). OpenSSH and PPK exports take an
  optional passphrase (the tab says the file is unprotected without one). Legacy v2 `.ppk`
  imports are written back as v3, and a passphrase-protected `.ppk` export opens in PuTTY.
- **Names and sizes** - key names must be unique (ignoring case) on create, import and rename;
  RSA sizes outside 2048-8192 are refused and the dialog warns that 4096 and 8192 can take a
  minute.
- **Encrypted vault** - AES-256-GCM envelopes with an Argon2id-derived key (64 MiB, 3 passes,
  4 lanes); the master password is never stored.

### Categories
- Two independent trees: **key categories** for keys, **server categories** for saved servers -
  any depth, drag-and-drop in the sidebar, breadcrumbs, grouped lists, and a shared category
  picker with search and full keyboard navigation (a key can be in several key categories, so
  its picker is multi-select; a server is in one category, so its picker is single-select). A new
  server starts in the host category the list is filtered by, and a saved server that the filter
  hides is announced, as for a new key.
  Dragging uses pointer events, not the HTML5 drag events the Windows webview withholds, and
  every move also has a menu command (Move to..., Move up, Move down; `Alt+ArrowUp` and
  `Alt+ArrowDown` on a focused row do the last two). A drag, Move up or Move down writes the
  order of the whole list it lands in as one `category_set_order` (which never changes a
  parent; a new parent is set first with `category_reparent`, which is all Move to... does), so
  a category dropped beside the root of a restored loop lands where it was dropped and no other
  row changes place (a restored category whose saved parent is in the other tree counts as top
  level in its own).
- The Keys view and Servers view each filter through their own tree, with explicit
  "uncategorized" entries and live recursive counts. A category loop restored from a backup is
  shown and can be repaired, and moving a category into a loop is refused.
  Renaming, moving or deleting a category, or changing a key's categories, marks it for the next
  Bitwarden sync, which uploads the new category path only while Bitwarden's item is unchanged;
  if Bitwarden changed the item too, that change is listed for approval first and the category
  goes up at the next sync. The marks stay on this computer and are not in backups.
- Both trees **sync with Bitwarden**: key categories are encoded into cipher `notes`, server
  categories travel under a separate `Hosts-` namespace, so two SSHSpan installs (or a
  reinstall) converge on the same structure.

### Servers - embedded SSH client
- **Saved servers** with per-server username + SSH-key binding; optional password storage
  (sealed with your vault master, unsealed only in-process at connect time). Editing a server
  keeps its saved password; "Remove saved password" clears it. A saved password belongs to the
  account it was saved for: changing the host, port, user name or authentication method asks for
  the password again (the dialog says so at once and Save stops at the password field until you
  type it or remove the saved one; a key sign-in never asks), the backend refuses an edit that
  skips it, and connecting as another user does not use the saved password.
- **Quick connect** - the Quick button beside New, the command palette and `Ctrl+Shift+N` open a
  dialog for a host you have not saved: host, port, user name and the server dialog's sign-in
  choices (vault key, key file, password, keyboard-interactive) with the same key-file rules.
  Unticked, "Save for future reconnects" connects without writing anything to the vault: the
  server lives in the backend's memory for as long as a tab uses it (Reconnect, Restart, New
  session, Files and Split all work), a password typed in the dialog is kept there for that
  server's tabs only - never sealed or stored - and it is forgotten when its last tab closes or
  the vault locks. The tab is titled `user@host`, and its menu offers "Save this server..." (the server
  dialog, prefilled; the tab then belongs to the saved server). Ticked, a name and a category
  appear and the server is saved through the server dialog's own save - every check and warning
  applies - and then connected. The dialog remembers the tick. Host-key pinning, the connect and
  sign-in time limits, the vault gate and the audit log (`connect.quick`) apply as for a saved
  server; an unsaved server keeps no SFTP bookmarks and no remembered folders.
- **Config import** reads your own `~/.ssh/config` (read-only, one level of `Include`, patterns
  and `Match` blocks skipped) and names the file it read; the host you pick prefills the server
  form, and that form's Save saves it.
- **PuTTY import** (Windows) - the PuTTY button lists the SSH sessions saved in PuTTY (up to
  1,000) with their name, host, port, username and key file, each with a checkbox. A session
  already saved as a server is marked "Already in SSHSpan" and starts unticked, and so does a
  session whose name or host has characters that do not show (they are spelled out, like
  `<U+202E>`). A username PuTTY does not have is typed in the session's username field, or put in
  every empty one with Fill. Import saves the ticked sessions one at a time with the server
  dialog's save, so the key-file rules and warnings below apply. A proxy or jump host (SSHSpan
  connects directly), port forwarding, agent forwarding and X11 forwarding are not imported, and
  the row says so; sessions that cannot be imported (another protocol, no host name, ...) are
  listed with the reason. It reads PuTTY's settings without changing them, never opens a key file
  while listing, and is refused while the vault is locked.
- **Key files** - a server can sign in with a key file (a `.pem` path) instead of a vault key.
  SSHSpan cannot ask for a passphrase while connecting, so a key file protected by one (OpenSSH,
  PKCS#8, traditional PEM or PuTTY) is refused at connect with "This key file is protected by a
  passphrase, which SSHSpan cannot ask for when connecting." and what to do: import it under Keys
  (New key > Import asks for the passphrase) and choose that key for the server, or remove the
  passphrase from the file. Saving such a server saves it all the same, and the answer to the save
  carries the same advice as a warning, which the server dialog (the Config import only prefills
  it), the deploy's "Also save these as servers" and the PuTTY import show (the last two in one
  toast with the server's name on each line; after a vault lock the PuTTY import only says how
  many). On Windows SSHSpan reads a key file only
  from this computer's drives: a path like `C:\...` (a mapped drive too) is read; any other
  spelling - a network or device path (`\\server\share\...` and the like), another prefix or a
  relative path (`key`, `D:key`) - is never opened. Saving such a server saves it and
  warns "SSHSpan reads key files only from this computer's drives (like C:\...). Copy the key to a
  local folder, or import it under Keys.", and Connect and Test connection refuse with the same
  text. Linux and macOS are unchanged.
- **Interactive terminal** (xterm.js + the `russh` Rust SSH library): full ANSI colors,
  configurable scrollback, resizable grid, explicit UTF-8 PTY, and `TERM=xterm-256color`.
- **PuTTY behaviors**: select text to copy instantly, right-click terminal/tab menu,
  Copy All, paste with optional multi-line confirmation, Ctrl+Shift+C/V, duplicate and
  restart sessions, clear/reset terminal, visual or sound bell, keyboard compatibility
  settings, and optional SSH keepalive.
- **Host-key pinning** - the first connection to a host asks for explicit confirmation in a
  native backend dialog; the backend refuses unpinned hosts without it. The one exception is a
  key PMXSpan proposed for that host beforehand: when the host presents exactly that key it is
  pinned without a dialog (see "Host keys from PMXSpan are proposals, never pins" below). Pins
  are scoped to `host:port`. When a pinned host later presents another key - after a reinstall,
  say - Connect and Test show a native warning with the stored and the presented key (type and
  SHA256 fingerprint), as PuTTY does: "Don't connect" is the default button on Windows and macOS
  (GTK on Linux sets none), and only a click on "Accept new key" replaces the pin, so Settings >
  Known hosts > Forget is no longer needed for it. Every answer is recorded in the audit log, and
  a connect with no one to ask is refused.
- **Shell, Files or Split** - a session shows the terminal, the file browser, or both: the files
  above and the terminal below. The control is labelled with the surface you are on, not the one
  you would switch to. In Files and Split the files get the window: the sidebar is a thin rail of
  icons, and the servers open as a drawer over the files (Servers in the rail, Ctrl+2, or + beside
  the tabs).
- **Tabs** - one for each session, whatever it shows. A middle click closes a tab, with the same
  question as its close button. Drag a tab to another place in the bar; the order is not kept after
  a restart. A new tab starts with the local folder of the tab that was in front, unless its server
  remembers one. The tooltip of a tab names the keys, which work wherever the bar is on the screen,
  in the terminal too (the shell does not get them):

  | Key | For the tabs |
  | --- | --- |
  | Ctrl+Tab, Ctrl+Shift+Tab | next, previous tab |
  | Ctrl+Shift+Page Up/Down | move the tab one place |

  On a Mac it is Ctrl too. Shift+Page Up/Down still scrolls the terminal and selects in a list.
- **Right-click any key -> "Use this key to connect..."** - pick a saved server (its username
  + your clicked key) or create a new server pre-filled with that key.
- **Vault-gated**: locking the vault closes every live session; only files in the queue go on, and a
  command of the file browser that already runs, such as the delete of a folder (a lock you start in
  the window asks first when it ends something).
- Test button per server (open -> authenticate -> close, with latency); it asks for a password
  when none is saved.
- **Connect lifecycle** - connecting times out after 20 seconds and authentication after 30 (time
  spent in a host-key dialog does not count); a changed host key refused as a possible
  man-in-the-middle and a declined host-key dialog or warning have different messages; closing or
  cancelling a tab mid-connect disconnects the session that arrives late; Reconnect and Restart keep
  the tab's key and scrollback, and Files or Split with its two folders. SSHSpan does not reconnect
  by itself. Once connected, the terminal names the key exchange agreed at connect and whether it is
  post-quantum ([docs/SECURITY.md](docs/SECURITY.md#ssh-key-exchange)).
- **Links and paste** - every link in the terminal asks first and shows the real site; links
  that hide their address behind a user name or password are refused; only http and https open.
  Pasted text is stripped of control characters (a tab, carriage return and line feed stay) and
  bracketed-paste markers.
- **Quit and tray** - Quit is in the vault menu, the command palette and `Ctrl+Q` (in a focused
  terminal `Ctrl+Q` stays the shell's). Closing the window hides SSHSpan to the tray (with a
  one-time notice); without a tray it quits. Locking or quitting from the window asks first when it
  ends live sessions or pauses transfers. The tray's Quit asks only while files are being
  transferred, also when the vault is locked. The tray's Lock and the idle lock do not ask; the idle
  lock warns 60 seconds ahead. Every exit runs the same teardown as a lock, and always pauses the
  transfers.

### PMXSpan integration (optional)
[PMXSpan](https://github.com/AGSQ11/PMXSpan), the Proxmox VE desktop manager, and SSHSpan can
hand each other hosts and public keys. Each works fully without the other: nothing at startup or
in a connection looks for PMXSpan, and its actions are shown disabled with "PMXSpan was not found
on this computer. Install it or set its path in Settings." when it cannot be found. The shared
contract is `INTEGRATION-SPEC.md` (v1).

- **What crosses, and what never does.** Host names and addresses, ports, user names, guest ids,
  node and cluster names, host public keys and public keys. Never a password, a private key, an
  API token or anything else from the vault. Nothing received connects or saves anything: it
  lands in a dialog you confirm. The one exception to "trusts" is a host key PMXSpan proposed: it is
  pinned without a dialog only when the host then presents exactly that key (see below).
- **From PMXSpan: one host** (`sshspan://connect`). Opens Quick connect prefilled. If a saved
  server already is that host (same PMXSpan cluster and guest, else the same host, port and user)
  the dialog says so and "Open saved server <name>" is its first button. Saved from there, the
  server remembers where it lives in PMXSpan.
- **From PMXSpan: many hosts** (`sshspan://import`). PMXSpan writes a bundle file to its private
  folder and SSHSpan reads it only when the path is absolute, the file is a regular file and not a
  symbolic link, at most 4 MiB, its SHA-256 matches the link, its format and version are known and
  it is less than an hour old; a refusal names the check. The file is deleted once read. The
  "Import from PMXSpan" dialog lists one row per host with a checkbox, user, host and port, the
  guest, an editable target category (PMXSpan's suggestion, created on import), the host-key
  status (`new`, `rotated: old -> new`, `unchanged`, `none`, or a conflict with the pinned key) and
  "Already in SSHSpan" (those rows start unticked); rows that cannot be imported say why. "Sign in
  with" picks a vault key or a password asked at connect for the imported servers. Import saves
  the ticked rows one at a time with the server dialog's save.
- **Host keys from PMXSpan are proposals, never pins.** At connect: an unpinned host whose key
  equals one PMXSpan reported is pinned without a dialog (marked `imported:pmxspan`, "Host key
  verified against PMXSpan"); an unpinned host presenting another key is refused with both
  fingerprints, and "Check this key" offers the usual first-use dialog as a second step; a pinned
  host whose key changed gets PMXSpan's rotation question when PMXSpan reports a rebuild and the
  new key is the one it read - the native dialog shows both fingerprints and the time; otherwise
  the changed-key warning applies as for any server, and when PMXSpan reported other keys for
  the host it lists them and says the presented key matches none of them.
- **To PMXSpan.** Servers that came from PMXSpan carry a small PMXSpan badge, the server dialog
  says "Managed in PMXSpan: <cluster> / <guest or node>", and their menu has "Manage in PMXSpan"
  (opens the guest or node page). A key's menu and detail pane have "Add to PMXSpan...", which
  offers the key's public `authorized_keys` line and name. The `pmxspan://` links are built in
  the backend; the page only names the server or the key.
- **Finding PMXSpan** (Settings > Integrations). A path chosen there (in a system file dialog;
  absolute, a regular file, `.exe` on Windows) always wins. Otherwise SSHSpan looks in the
  Windows Uninstall entries named PMXSpan, `%ProgramFiles%\PMXSpan\pmxspan.exe` and `PATH` on
  Windows; `PATH`, `/usr/bin`, `/usr/local/bin`, `~/.local/bin`, `/opt/PMXSpan/pmxspan`,
  `~/Applications/PMXSpan*.AppImage` and `/Applications/PMXSpan.app/Contents/MacOS/pmxspan`
  elsewhere. The first time it starts a PMXSpan it found by itself, a system dialog asks you to
  confirm the exact path (an answer in the first second does not count); the answer is
  remembered, and a changed path asks again. Without an executable, a registered `pmxspan://`
  handler is used. PMXSpan is started locally with the link as its only argument - nothing goes
  over the network.
- **Links into SSHSpan.** SSHSpan registers `sshspan://` on Linux and Windows at startup while
  "Register sshspan:// links on this computer" is on (default); links also work when PMXSpan
  starts `sshspan "sshspan://..."` directly, and a running SSHSpan takes them over from a second
  start. Every link is checked in the backend (version 1 only, 8192 bytes at most, every value's
  rules); a refused one is a toast saying why. While the vault is locked, the last link waits in
  memory for ten minutes and opens after the unlock.

### AI assistant (optional, off by default)
An OpenAI-compatible or Anthropic-compatible chat panel docked beside the terminal
(`Ctrl+Shift+A`), configured under Settings -> AI assistant with your own provider and API
key (works with OpenAI, OpenRouter, Groq, Anthropic, and local servers like Ollama or LM
Studio). It can read the live terminal and help with server administration; what it is
allowed to do is a per-tab choice, shown on a color-coded control at the top of the panel:
- **Read** - advise only: sees the terminal, answers, and proposes commands as cards (Insert
  needs Draft and Run needs Execute; at Read you copy a command yourself). It cannot touch the
  session.
- **Draft** - may also type into your prompt line, but never presses Enter.
- **Execute** - may run commands, each one behind an Approve/Deny card.
- **YOLO** - runs commands without asking, behind a deliberately scary opt-in dialog and a
  persistent red badge. Full autonomous control of the session - use with care.

The API key is sealed with your vault master password like every other secret and all provider
traffic goes through the Rust backend (nothing is fetched from the page). **Each turn sends your
chat, session details (server name, host, port, user, mode) and up to the last 200 lines / 8,192
characters of terminal text to the provider you configured** (see
[docs/PRIVACY.md](docs/PRIVACY.md)). Provider calls do not follow redirects and plain `http://` is
accepted only for local/private addresses. At Read and Draft, Rust refuses `assistant_exec`; at
Execute the Approve/Deny card is enforced by the renderer (the backend cannot tell an approved
command from an unapproved one); YOLO needs no card. AI-executed commands, AI typing and MCP calls
are written to the audit log. Typing into the terminal goes through the backend
(`assistant_type_text`): the tab's level must be at least Draft, and text with a line break, a
control character other than a tab, a character that can disguise what is shown (bidirectional
overrides, zero-width and other invisible characters) or more than 4,096 characters is refused, so
the model cannot press Enter. Approval cards show the arguments with invisible characters spelled
out (up to 1,500 characters as they are; a longer set is shortened, and "Show all arguments (N
characters)" opens the complete text). Closing a tab or locking denies a pending card and resets the
level to Read. Remote terminal text and MCP results are wrapped as untrusted data, which raises the
cost of prompt injection but is not a proof against it. Moving a stored API key to another provider
or address asks a native question first (Esc means no; the default button is "Don't allow" on
Windows, and the GTK dialog on Linux sets none; an "Allow" within a second of the dialog
opening, or after the vault locked, is not taken; only one such question is open at a time; after
a "Don't allow" or "Cancel", no further key move is asked about for 30 seconds, whatever address
it names, while an MCP credential or a Bitwarden upload is not held back by it); a "no" saves
nothing and says "Enter the API key for the new address.". The page's own request to
reuse the key is ignored, and a base URL with a control or invisible character is refused and the
saved one is stored in its parsed form.

**MCP servers** (Settings -> AI assistant) attach remote tools over Streamable HTTP (stdio and the
older HTTP+SSE transport are refused). Every tool starts disabled; enabling it names the
definition you reviewed (a SHA-256 hash), and a changed definition disables the tool again and
clears its auto-approve, so an MCP server cannot swap a tool after you approved it. The gate is
checked again right before every call, results are untrusted data, and each call is audited by
argument hash. Plain `http://` is accepted only for loopback (`127.0.0.0/8`, `::1`,
`localhost`), URLs with a `?query` or `#fragment` are refused, and a server restored from a
backup stays off until you confirm its URL and credential.
Binding a secret or an environment variable to an address it was not bound to before asks a
native question that names the host and the variable (Esc means no; the default button is "Don't
allow" on Windows, and the GTK dialog on Linux sets none; an "Allow" within a second is not
taken; one question at a time; after a "Don't allow" or "Cancel", no further MCP credential
question is asked for 30 seconds, whatever server it names); until it is allowed the server
stays off, and its row says "Not confirmed" and offers "Allow sending..." to be asked again. The
stored record is checked before every request to a server except the "method not found" answers
to a server's own requests and the DELETE that ends a session (see Known limitations): before an
initialize and again once it is answered, before every page of a tool listing and before a page
is asked again on a renewed session. So a server that was switched off, edited or removed while
a request was out gets nothing more, and a session set up for it is ended where it was set up,
never registered.

### SFTP - embedded file transfer
Runs over the same live SSH connection as the terminal - no second login, no extra port:
- **Background transfer queue** - uploads and downloads run on dedicated SFTP channels, so
  browsing stays responsive while files are transferred. Large files are read several blocks ahead,
  and small files share their channels, so a distant server slows them down much less. Directories
  expand recursively in both directions and with "Send to", and folders without files are created too;
  four transfers run in parallel by default (1-4 configurable).
- **One list of transfers** - one row per file, also when there are thousands, with its local and its
  remote path, size, speed, time left and percent. Running files are on top, then those you paused
  after they had begun, the waiting ones in the order in which they will run, and the other paused
  ones. Each row has buttons to pause, resume, cancel or retry. The line below has three tabs with
  their counts: queued files, failed transfers with the reason, and successful transfers. It also
  says how much is left and for how long, and how many files wait for your answer. One message tells
  you when all transfers are over, and how many files are still paused.
- **Several transfers at once** - select rows as in a file list, and pause, resume, retry or remove
  them from the menu. Cancel all empties the queue and asks first. Retry all tries the failed
  ones again, but not those you cancelled. A file cancelled with the X on its row stays under Failed
  transfers, where Retry starts it again; removed files leave the list.
- **Add to queue** - in the menu of a file or a folder, in the lists and in the trees, this puts it in
  the queue without starting it. Resume all starts all paused files, and so does Ctrl+P when no file
  runs or waits for its turn; else it pauses all, also the files of a folder that is still being read.
  Resume on the selected rows starts only these. What you send in any other way takes its turn without
  Resume, and does not start the files that you have added.
- **Straight to the files** - "Open files" in the menu of a server shows its files at once, and you
  can work with the local ones while it connects. If the server is open already, you go to that tab.
  The files of a saved server open in the local and the remote folder you last used there. If a
  folder is gone, that side opens in its start folder, and a message says so. When the connection
  ends, Files and Split stay: a line says "Disconnected" and why, and has a Reconnect button. The
  local side goes on working, and Reconnect opens both folders again.
- **Accounts that give files but no shell** - an account for SFTP only, such as one with
  `ForceCommand internal-sftp` or `/usr/sbin/nologin`, works with "Open files" and with Connect, which
  goes to the files by itself. What the server says of its missing shell is in Shell. It does
  not work when the program in the place of the shell ends with status 0, as `/bin/true` does.
- **Local and remote files side by side** - the local files are on the left and the remote files on
  the right from the start; the Local button closes the local side, and SSHSpan remembers it. Drag or
  double-click a local file to upload, double-click folders to navigate, drop files from your OS onto
  the remote side, and manage the local side directly (new folder, rename, move, delete, open in your
  file manager).
- **Drag to send, to move and to select** - drag a file by its name or icon, a selected one by any
  part of its row. Dragging across the rest of the rows selects them, with Ctrl in addition to those
  that are selected. Drop on a folder, on ".." or on a folder of a tree: local files upload to the
  server side, remote files download to the local side, and on their own side both move, after a
  question. Files from your OS go into the folder that is marked on the server side. A drop on the
  transfers, while they are shown, only adds to the queue. A line says what a drop does there. Lists
  and trees scroll at their edges, a folder of a tree opens when you rest on it, and Escape cancels.
  A move replaces nothing, and local files are not moved to another disk. The menus do all of this
  without dragging (Move to..., Download, Upload, Add to queue).
- **One line of buttons** - icons in groups, with labels where there is room. A pressed button means
  on: Log, Trees, Local, Queue, Filter, Leave out, Hidden, Compare, Sync, Search. Pause becomes
  Resume when transfers are only paused. Disconnect ends the session of the tab, its shell included,
  and asks first, unless the tab has no shell and nothing else stops. The question counts the
  transfers that pause and the open edits that end with it, also when you close the tab or restart
  its session. What is needed less often is under More:
  upload, new folder and file, the file times, the columns, what to hide or select while comparing,
  the bandwidth limit and the command palette.
- **Path boxes** - each side shows its folder in a box: type a path, or open the drop-down with the
  folders above and up to 20 recent folders of this tab. Of a long path the end is in view.
- **A folder tree above each list** - click a folder to open it: tree, path box and list always show
  the same place. The arrow of a folder expands it, and the list stays where it is. A double-click
  does both. At first the tree has only the way to the folder of the list. SSHSpan reads another
  folder when you open or expand it, not before, and one that was not read yet is pale. F5 reads
  again what you have open there. On Windows the local tree begins with the drives. The menu has
  download or upload, new folder, file permissions, rename, move and delete. You can drop files on a
  folder in the tree, from both lists and, on the server side, from your OS, and a folder that
  arrives with them shows there. Links are not in the trees. Without a connection the tree of the
  server is empty, and after Reconnect it begins with the way to the folder again. The Trees button
  shows or hides both, and their lower edge makes them higher or lower. They are off at first in
  Split and in windows up to 640 px high, and where the room is short the lists come first.
- **Status lines** - under each list: how many files, folders and links it shows or you selected,
  the size of the files, and how many entries the Hidden button, the names to leave out or the filter
  bar do not show; or, while comparing, what differs.
- **Room for the files** - with the queue empty each side shows 15 whole rows in the smallest window
  (880x560) and 17 at the default size (1100x720), with transfers listed 9 and 11. Without the
  folder trees it is 21 and 15 at the default size. In Split it is 7 and 11, with transfers 3 and 5.
  Of the transfers themselves you then see 5 whole rows, and in Split 2 or 3. The transfer panel is
  only one line until the first job, then takes at most 35% of the file area by default. Its top
  edge resizes it, by pointer or with the arrow keys, up to 70%, and the Queue button closes it; the
  file list always keeps its minimum height. The lower edge of the activity log resizes the log in
  the same way, line by line. Both splitters (between the two sides, and between files and terminal
  in Split) are separators the arrow keys move.
- **Your columns** - drag the border of a column title to change its width, or double-click it to fit
  the content. Right-click on the titles to show, hide and move columns: Size, Type, Modified, and on
  the remote side Permissions and Owner. Name is always there and wide enough to read; a list that is
  too narrow scrolls sideways. Until you tick or untick them, Permissions, Owner and Type show where
  there is room. The column that the list is sorted by shows even without room, until you sort by
  another one or untick it. "Default columns" in the same menu brings back the first state. Each
  side has its own columns.
- **The layout stays as you made it** - all these borders, the columns, what you switched on or off
  with Log, Trees, Local and Queue, and the column that each side is sorted by are the same after a
  restart. In a smaller window a size gives way, so that the lists stay of use, and it comes back
  when there is room again. Every tab has the same borders and columns; a new tab starts with the
  sort order that you chose last.
- **Both lists from the keyboard** - Enter or a double-click opens a folder, and sends everything
  selected to the other side, folders included. The ".." row on top goes to the parent folder and
  shows the folder you came from. Column titles sort a list, names with their numbers in order
  (image2 before image10). A link is marked, and a linked folder can be opened. Folders of 20,000
  files open at once. The menus and tooltips name the keys:

  | Key | In Files, and in Split outside the terminal |
  | --- | --- |
  | letters | go to the next name that begins with the text typed within a second |
  | arrows, Home, End, Page Up/Down | move; Shift selects a range, Ctrl moves only |
  | Ctrl+Space, Ctrl+A | select or clear a row, select all |
  | Enter, Alt+Right | open the folder or send the selection, open the folder only |
  | Alt+Down | send the selection |
  | Backspace, Alt+Left, Alt+Up | parent folder |
  | F2, Delete, Menu or Shift+F10 | rename in the row, delete (always asks), menu |
  | Ctrl+F | filter bar of the list; Escape closes it |
  | F3 | search this folder and its subfolders |
  | F5 | refresh |
  | F6, F7 | path boxes in turn, the other list |
  | F8 | column titles: Left and Right, Enter sorts, Shift+Left/Right changes the width, Shift+F10 menu |
  | Down or Alt+Down in a path box | folders above and recent folders |
  | Ctrl+O | compare: by size, by time, off |
  | Ctrl+Y | synchronized browsing on or off |
  | Ctrl+P | pause all transfers, or resume all when none runs or waits |

  The keys from the letters down to Menu, and F8, work in the list that has the focus. In the list
  of transfers the same keys move, select and open the menu. Delete there removes the selected rows
  from the list. In the queue it asks first when there is more than one or when the file has begun,
  and in every tab when the one file is out of view. It leaves a row alone that only has the frame,
  while in a file list it takes that one when nothing is selected. In a folder tree the letters, the
  arrows, Home, End and Page Up/Down move and open nothing. Right and Left expand and close a
  folder, Enter or Space opens it, F2 asks for the new name in a dialog, and Delete and the menu work
  as in a file list. On a Mac, Cmd works as Ctrl. In a text field these letters keep their usual
  meaning, and in the terminal the keys go to the shell.
- **Filter bar** - Ctrl+F opens a bar under the list. It shows only the names that contain the text,
  or with Invert only the others, and counts them ("3 of 40"). It stays with its text when you open
  another folder. What it hides is not selected, sent or deleted.
- **Names to leave out** - "Leave out", beside Filter, opens a list of names for all servers, one on
  each line, such as `node_modules` or `*.swp` (`*` is any text, `?` one character, upper and lower
  case are the same). It is off until you make a list, and suggestions such as `.git` and
  `.DS_Store` go in with a click. While it is on, the button is pressed: files and folders with these
  names show in neither list nor tree, and a folder that you upload, download, add to the queue or
  send to another server goes without them. A message and the activity log say how many were left
  out; a folder counts as one. What you pick yourself is always sent, and so is a file that you drop
  from your OS. Delete, move, permissions, the folder size and the search act on everything.
- **Rename in the row** - F2 or Rename in the menu makes the name an input, on both sides. Of a file
  the part before the last dot is selected. Enter or a click elsewhere saves, Escape does not.
  Sorting, scrolling and changing a width leave the input open. A name that is taken is marked, and a
  rename, a move and a new file are refused when the name is taken. On the server a path as the new
  name moves the file. A name that the list spells out is edited in a dialog.
- **Files that already exist** - nothing is replaced unless you chose so. Uploads, downloads and
  "Send to" start at once. When the turn of a file comes and its name is taken, that file waits in
  the queue and a dialog asks about it, and the other files go on. It works the same for the files
  inside a folder, and for a file that appears during the transfer. The dialog shows both files with
  path, size and date, and says whether the new one is larger, smaller, newer or older. You choose
  Overwrite, "Overwrite if newer", "Overwrite if size differs", "Overwrite if newer or size
  differs", Rename with the next free number or a name of your own, or Skip, which is selected at
  first. A tick box does the same for the other files that you added together with this one, if they
  exist too; with Rename they get a number, such as "name (1)". If the existing file has changed
  since the question, SSHSpan asks again before it replaces that file. For "Download as..." the save
  dialog has asked already. SSHSpan asks again only when that file has changed by then (its size or
  time), when a file or a link has appeared there, or when SSHSpan was restarted and a file is there.
- **Ask later** - with "Ask later" or Escape the files stay in the queue. The line under the
  transfers says how many wait and opens the questions again, and "Answer..." on a row opens that of
  its file. After a restart these files are paused, and ask again when you resume them. The dialog
  opens by itself only over Files or Split, and not while you type, edit a name in its row, drag or
  have a menu open. Elsewhere a message says how many files wait.
- **A fixed answer in Settings** - one for uploads and "Send to", and one for downloads. "Rename
  (auto)" keeps both files: a folder that is there already is merged, and the files in it that exist
  get a number. SSHSpan still asks when an answer does not say what to do: about a link, except with
  Skip or Rename, and with the "if" choices when a date or size is not known. The answer counts as it
  was when you added the files, also if they start days later. "Download as..." does not use it,
  because you name that file yourself.
- **What an overwrite keeps** - the old file's permissions, and its owner where the server allows
  it. A link stays a link: its target is replaced only when the dialog said that it is a link.
- **Send only what changed** - the three "if" choices compare each file when its turn comes, also
  inside a folder, so sending a site again with "Overwrite if newer" leaves the files that did not
  change. A file that is left alone is listed as done with the reason. Newer means later by at least
  one whole second. The "if" choices never replace a link.
- **Pause and resume** - a paused transfer continues from its partial file (`<name>.sshspan-part`),
  also after a restart and a reconnect, and so do Retry and the automatic retries. An upload sends
  the last 2 MB of that file again, because the server may not have stored all of them. A file gets
  its final name only when it is complete, a short copy is reported as an error, and with SHA-256
  checking on, a bad copy never costs the old file. SSHSpan does not continue a cut-off file that
  another program left under its final name.
- **A lost connection fails no transfer** - its files wait in their places, and go on by themselves
  from where they were when the server is connected again, in the same tab or in another one. A
  message says so when the list of transfers is not in view. What you had paused stays paused. After
  Disconnect, Restart or a closed tab nothing goes on by itself: the files are paused until you press
  Resume. `exit` in the shell stops no file that runs or waits for its turn: the connection stays open
  for the files until you disconnect. A connection that gives no sign of life for two minutes
  counts as lost; for an upload on Windows and macOS the system decides how long that takes.
- **Transfers go on behind a lock** - when the vault locks, the files that run or wait for their
  turn go on over the connection that is open, and it closes after the last one. The locked window
  says how many files are left and how many wait for your answer, and after the unlock a message
  says what became of them. Pause, or Disconnect in the last tab of the server, stops them then. A
  question needs no connection: you can answer it after the unlock, and the file goes on when the
  server is connected again. "Keep transferring files when the vault locks" in Settings switches
  this off.
- **Folders** - folder uploads create the remote directories first; folder downloads skip symlinks
  and cap depth and entry counts.
- **Compare & synchronized browsing** - with Compare on, equal names stand on one line on both
  sides, with a blank row where a side has none, and both lists scroll together. Only what differs
  has a mark: `+` only here, `>` newer, `<` older, `≠` different. The line under each list says what
  the signs mean and counts them. By size compares the sizes, by time also the times, where up to a
  minute counts as the same. Of folders and links only the name counts: open a folder to compare
  what is in it. Meanwhile the lists are in the order of the names, and the filter bar of one side
  filters both. In More, "Select what differs" selects what is newer, different or only there in the
  list used last, but not what is older, and "Hide identical files" leaves only what is not the
  same. This and the mode are kept after a restart. To compare by time after a transfer, switch
  "Keep file times" on: without it a file just sent counts as newer where it arrived. With
  synchronized browsing on, opening a folder or going up moves both sides, or neither when one side
  cannot. If the other side does not have the folder, SSHSpan asks whether to create it or to open
  it without Sync. When one side goes elsewhere, by a typed path, a recent folder or the folder
  tree, it is switched off, with a message. "Keep file times" in More keeps the modification time of
  uploads and downloads (not of "Send to").
- **File permissions** - chmod dialog with an owner/group/other read/write/execute grid,
  live octal sync, and for folders recursion (symlinks are skipped) with files/directories/all
  targeting. Enter applies, Escape cancels.
- **Recursive remote search** - F3 or Search looks for a text in the names of the present folder and
  of all folders in it, up to ten levels down (deeper ones are skipped without a message). The
  results come into a list like the file lists, with Name, Folder, Size and Modified: it sorts, and
  typing, the arrow keys and selecting work as there. Down goes from the box into it. Enter or a
  double-click opens the folder of the result and selects the file there. It is shown also when the
  Hidden button or a name to leave out hides it, until you open another folder, and the filter bar
  is closed. The menu has "Open its folder", Download, "Add to queue" and "Copy path", the last three
  for several results too. Escape goes back to the files, and F3 brings the results again. The line
  above them says how many there are, and why a search stopped (500 matches, 200,000 entries looked
  at or 2 minutes).
- **Per-server bookmarks** - the toolbar star saves the remote directory (and the local one while
  the local pane is open) and returns to it in one click. "Edit bookmarks..." at the end of its menu
  opens a dialog in which you rename them, change both folders, remove them (it asks) and change
  their order, with the buttons or with Alt+Up, Alt+Down and Delete. A name can be there only once.
  For a Quick connect that you did not save, the menu says that there are none and offers to save
  the server.
- **File-manager ergonomics** - multi-select (Ctrl-click, Shift-click, Ctrl+A), sortable columns, a
  Hidden button that shows or hides dotfiles in both lists of every tab (shown until you hide them),
  the same groups in the menus of both lists (open, download or upload, new folder, new folder and
  open it, rename, delete, copy path; on the server also new file, move to..., copy `sftp://` URL
  and chmod; what cannot be done is grey, and a new folder or file is selected), a question before a
  delete that counts the files and folders and says on which side they are, "Upload files..." in
  More, which opens a native multi-file picker and reports each file, double-click to open or
  enqueue. A file name with control, invisible or text-direction characters is shown spelled out and
  flagged, and so is a name that shows nothing (blank, mark or format characters only), a name made
  only of dots, spaces or look-alikes of dots, and the name `~`; single-character emoji, symbols and
  punctuation are not flagged (an emoji written with a variation selector or a zero-width joiner is
  spelled out and flagged). "Send to" says "Queued" when a file is only queued.
- **Refresh with F5** - lists the remote folder again, and the local one when its pane is open, and
  the folders that you have open in the trees. In a focused terminal F5 goes to the shell. A slow
  folder shows "Loading..." over the old rows, an empty one says so, and one that cannot be opened
  is named in a message and in the activity log.
- **Edit in your editor** - open a remote file in the system editor; saves upload to a fresh
  temporary remote name and rename into place, so a save that fails before the swap leaves the
  remote file untouched (if the swap itself fails, the message names the temporary file that holds
  the save), and a failure is reported once. Before each save SSHSpan compares the server's size and
  modification time with what was downloaded; if the file changed there, or was deleted, the save is
  held back as a conflict instead of overwriting it, and `sftp_edit_resolve` settles it (Overwrite
  or Reload). A conflict opens a prompt that says the file changed on the server since you opened
  it, was deleted there, or could not be checked, with Overwrite, Reload (not for a deleted file)
  and Cancel. It asks about one file at a time; Overwrite and Reload ignore clicks for the first
  moment after the prompt appears or changes, and Cancel (or Escape) leaves the file as it is, so
  its next save asks again. "Stop editing" first asks the backend whether the server has everything
  in the local copy. If a save is still waiting, failed, was held back as a conflict or was missed,
  if an upload of the file is still running after 10 seconds, or if the copy cannot be checked,
  nothing is closed or deleted and you are asked, with Cancel focused, whether to stop editing and
  lose those changes; only a yes deletes the copy. A check that takes more than a second says so,
  and an answer that arrives after the vault locked is dropped unasked. While "Stop editing" is
  deciding about a file, Edit on that same file is refused, so the stop cannot delete the copy your
  editor has just been handed: the page says
  `<name> is being closed - try again when it has stopped.`
  and sends nothing, and the backend refuses it too. Once "Stop editing" has asked, the file opens
  again. When the connection ends, the edit ends too: a message and the activity log say that what
  you save now does not go to the server.
- **Remote disk usage** - the free space via `statvfs@openssh.com`, under the remote list. It is what
  your account can use, as `df` shows it; the tooltip has the total. Hidden automatically when the
  server lacks support.
- **A long delete on the server can be stopped** - after a second the line under the list says how
  many entries are deleted, and has a Stop, to which Tab goes from the list. It ends after the files
  that are on their way (32 at most), and a message says how many are gone and what is still there.
- **Keep-alive** - a 30-second round-trip keeps idle sessions alive through NATs and
  firewalls; stopped on close, disconnect, or vault lock.
- **Per-tab activity log** - what happens on the connection, with the time, in a few lines above the
  lists: connecting, and why a connection ended; each remote folder you open; the start and the end
  of each transfer, with its size and how long it took; how many transfers you took off the queue; and
  what you change on the server. A success is green and a failure is red, with the path and the
  reason. The newest line stays in view unless you scroll up or select text. Right-click to copy or
  to clear it. A tab keeps its last 200 lines, failures the longest. They are not saved, and no
  password or key is in them. The Log button opens and closes the log; in Split it is closed at
  first. Drag its lower edge to see more lines. With three lines or more it shows a failure whole.
- **Local path protection** - transfer and local-pane paths come from the renderer. Every path built
  from a remote name is confined to the folder you chose (`..`, absolute, drive- or UNC-prefixed,
  NUL and reserved Windows names are refused). Nothing may read or write SSHSpan's data directory
  (the vault) or a system directory, and uploads also refuse SSHSpan's configuration folder and
  everything under `~/.ssh` except public keys. Downloads, new folders, renames and deletes
  additionally refuse SSHSpan's configuration folder, `~/.ssh`, startup folders and entries (the
  Windows Startup folders, autostart, systemd user units, launch agents), shell startup files,
  folders on your `PATH` under your home and settings that run commands (git, PAM, editor,
  PowerShell, Office startup folders, WindowsApps, Windows Terminal). SSHSpan's own program files
  (the folder it is installed in - for a portable copy run directly from a drive root, your home
  folder, Downloads, the Desktop or Documents only the executable and, on Windows, the DLLs beside
  it - and the running AppImage) and its local data, cache and webview-profile folders are protected
  from writes and deletes as well; reading from them stays allowed. Save dialogs open in your
  Downloads folder (your home folder if there is none), and every dialog's suggested name is
  reduced to a file name (a key named like a path, `/home/me/.ssh/config`, suggests only its last
  part, `config`, with the export format's extension). A path picked in a save dialog -
  "Download as...", a public-key export, the audit log's CSV - is checked against the same
  deny-list as a typed path, and `~/.config/user-dirs.dirs` and `user-dirs.locale` are on it for
  typed and picked paths alike. The private-key exports and "Create backup..." are checked against
  it too, with one exception: `~/.ssh` stays allowed for them, so a key can be exported to
  `~/.ssh/id_...`. Deleting or moving a folder that holds a protected location is refused. No SFTP
  local path is bound to a native dialog: a single-file "Download as..." uses up the save dialog's
  one-use grant when there is one but needs none, and queue destinations, queue upload sources and
  local-pane mkdir/rename/delete are deny-list checked the same way
  ([docs/SECURITY.md](docs/SECURITY.md)).

### Sync & deploy
- **Bitwarden / Vaultwarden sync (optional)** - mirror keys and saved servers to items in your own
  vault, two-way, deletions never propagated; works with getbitwarden.com and self-hosted
  Vaultwarden. HTTPS only: plain `http://`, localhost and private/LAN addresses are refused
  (self-hosted vaults must be reachable by a public hostname). Test connection and save reuse the
  stored master password only for the server and account it was saved for. A sync uploads your
  private keys and saved server passwords only to a server and account you allowed: saving a
  server URL or account email other than the allowed one (the first save included) stores the
  settings and asks a native question ("SSHSpan - Sync with Bitwarden?", naming the account first,
  then the server and its address, and saying when the account is not the one allowed before; on
  Windows the default button is "Don't allow", the GTK dialog on Linux sets none; an "Allow"
  within a second of the dialog opening is not taken). Until it is allowed, a sync is refused
  before any network call, Settings > Bitwarden says "Not confirmed" and offers "Allow syncing..."
  to be asked again, and Test connection still works because it uploads nothing. Settings saved
  before this change keep syncing: a one-time migration counts their destination as allowed. The
  account must be one email address, and after "Don't allow" or "Cancel" no further question about
  uploading is asked for 30 seconds, whatever server or account it names (the refusal names the
  server that was declined). A sync keeps your data:
  edits made while it runs survive, moved items stay matched, organisation items are reported
  instead of duplicated, undecryptable fields are errors, and the result shows key and server
  counts, deletions and the errors (the first 50, then "... and N more.") - a run that stopped
  part-way never says "Sync complete.". Remote changes that would overwrite a local server or key,
  or add a new one, are applied only after you confirm. The confirmation lists them by name under
  the question: for a server the address it has here and the address it would get, for a key the
  fingerprint it has here and the one it would get, and a new server or key with its address or
  fingerprint; each overwrite of a server also names the settings it would change (name, host, port,
  user name, saved password, sign-in method, linked key, host category). Names and values from
  Bitwarden are cleaned of control, invisible and text-direction characters and cut at 80
  characters, and a name that shows nothing reads "(blank name)", spelled out; the item titles and
  ids that a sync's error texts quote are cleaned and cut the same way, and each error is shown
  spelled out and in a text isolate of its own. The confirmation
  applies exactly the list it showed: Apply sends the approval token of that list, the backend
  applies nothing if its own fetch finds another list and sends the new list with a new token back,
  and SSHSpan asks again (the question is shown three times at most; then nothing is applied and it
  says to sync again). More than 500 server changes, or more than 500 key changes, cannot be
  approved at all: nothing from Bitwarden is applied, no question is asked, and the status line and
  a toast say why. An item's fingerprint and public key are derived from its private key; an item
  that claims otherwise is refused by name.
- **Deploy to SSH** - select keys in the Keys view and a selection bar offers Deploy. The backend
  writes each private key to `~/.ssh/sshspan_<sanitized-name>` (restricted from the moment of
  creation: mode 0600 on Unix; on Windows every inherited permission is removed and the current
  user gets full control, see [SECURITY.md](docs/SECURITY.md#secret-file-writes)) and its public
  key beside it as `.pub`, and the `Host` stanzas to **SSHSpan's managed SSH config** - it never
  edits your `~/.ssh/config`. To use the aliases, add the generated
  `Include "<managed config path>"` line (quoted; `%` doubled; forward slashes on Windows) at the
  **top** of your own `~/.ssh/config` and check an affected path with `ssh -G <alias>`: OpenSSH
  treats `*`, `?` and `[` in an `Include` path as a glob pattern, SSHSpan does not escape them, and
  Win32-OpenSSH 9.5p1 was reported to mishandle the doubled `%%`. The backend refuses collisions
  with another key's file or alias. The deploy sheet shows the backend's own plan
  (`key_deploy_preview`): the exact config text, the files per key and every refusal, and a deploy's
  warnings are shown when it finishes. "Remove deployed copy" in the key pane removes only
  `sshspan_*` files in `~/.ssh` and their stanzas. The sheet also lists, before you deploy, the
  plan's warnings ("Check before you deploy:") and every `Host` line of your own ssh config that
  names these hosts, as `file:line - text`, marking the lines `ssh` cannot read and the lines an
  older SSHSpan wrote; the Deploy question repeats the warnings (six at most). Quoted text is
  spelled out and bounded: invisible and text-direction characters show as `<U+202E>`, and a line or
  warning is cut at 300 or 800 characters.
- **Backup and restore** - Rust writes and reads one sealed backup file behind native dialogs;
  the backup never passes through the webview. It holds keys (still encrypted), categories,
  saved servers (passwords still sealed), known-host pins, settings, MCP servers and SFTP
  bookmarks. It does **not** hold Bitwarden sync settings, AI-assistant settings/API key, the
  audit log or the transfer queue, so a restore can neither bring a Bitwarden destination nor
  confirm one. Restored MCP servers stay off until you confirm them.
  Restoring needs the master password current at backup time.

### Trust & ops
- **Audit log** - local record of key lifecycle, vault lock/unlock, password changes, connects and
  host-key trust, server changes, backups and restores, deploy/undeploy, and assistant/MCP actions
  and Bitwarden sync runs, errors and renames (`sync.run`, `sync.error`, `sync.key_renamed`) and
  the answers to its destination question (`sync.destination_allowed`,
  `sync.destination_declined`, holding only the host), exportable as CSV (spreadsheet formulas
  neutralised) and clearable from Settings. General
  preferences changed through `settings_set` are not recorded. If a change commits but its audit row
  cannot be written, the app reports it as a success with a warning where the command can carry one
  (key, category, Bitwarden-settings, assistant and MCP changes); elsewhere the failure is only
  logged. Retains the newest 10,000 entries. Lives under Settings, with an event filter, a text
  filter and "Load older entries".
- **Signed auto-updates** - installers are downloaded only from this repository over HTTPS,
  verified against a SHA-256 digest *and* a minisign signature whose public key is embedded
  in the app; a missing or invalid signature refuses the update. The signature detects tampering
  with published assets; it does not defend against a compromised repository or release
  workflow. Your approval is a renderer dialog; the backend does not re-verify it.
- **Small & fast** - ~9 MB Windows installer, ~16 MB Linux packages; no Chromium, no Node
  runtime. DevTools are compiled out of release builds.

### Where SSHSpan keeps data
The exact vault path is shown in Settings -> General. `ProjectDirs::from("org", "sshspan",
"SSHSpan")` gives:

| Platform | Vault database | Managed SSH config |
| --- | --- | --- |
| Windows | `%APPDATA%\sshspan\SSHSpan\data\sshspan.db` | `%APPDATA%\sshspan\SSHSpan\config\ssh\config` |
| Linux (XDG overrides honoured) | `~/.local/share/sshspan/sshspan.db` | `~/.config/sshspan/ssh/config` |

Settings live in the database (no separate settings file). Deployed keys are in `~/.ssh/`.
Back up and protect the data directory, not a `~/.sshspan` folder.

## Installation

### From a release (recommended)
Grab the latest installer from [Releases](https://github.com/AGSQ11/SSHSpan/releases). The source
manifests currently say **1.12.0**; asset names follow these patterns (substitute the release
you are downloading):

| Platform | Files |
| --- | --- |
| Windows | `SSHSpan_<version>_x64-setup.exe` (NSIS; per-user or all-users install) · `SSHSpan_<version>_x64_en-US.msi` (system-wide) |
| Linux | `SSHSpan_<version>_amd64.deb` · `SSHSpan-<version>-1.x86_64.rpm` · `SSHSpan_<version>_amd64.AppImage` |

### Build from source
Prerequisites: [Rust](https://rustup.rs) (CI pins 1.98.0), Node.js >= 18 (for the Tauri CLI; CI
uses 20, release builds use 24), and on Linux the Tauri system dependencies
(`libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libayatana-appindicator3-dev`, ...).

```bash
npm install
npm run tauri dev      # run in development
npm run tauri build    # produce installers in src-tauri/target/release/bundle/
```

Windows builds: `npm run dist:win` · Linux builds: `npm run dist:linux`.
Rust tests: `cargo test --manifest-path src-tauri/Cargo.toml`. Static renderer checks (no
browser): `node scripts/check-renderer-globals.js`, `node scripts/check-ipc-args.js`,
`node scripts/check-vendor.js`, `node scripts/check-mcp-contract.js` and
`node scripts/check-renderer-hygiene.js`. Renderer suites (headless
Chromium against stubbed IPC, Playwright 1.56.1): `npm run test:ui`, `test:safety`, `test:sftp`,
`test:polish`, `test:assistant`, `test:keys` and `test:servers`. [CONTRIBUTING.md](CONTRIBUTING.md)
explains each one, including the note on running Cargo in WSL2 when antivirus blocks build
scripts. Test coverage at `6c19b1b`: renderer 92.9% of lines; Rust production code 72.0%, below
the 80% target, mainly because code that needs a running Tauri app runs in no test (the commands
and the helpers that take an `AppHandle`, `State` or `Window`: 61% of the uncovered lines; see
[the audit report](docs/audit/2026-10-09/REPORT.md#89-coverage)).

## Architecture (in one paragraph)

A **Tauri v2** app: a Rust binary (`src-tauri/`) owns the SQLite vault (sqlx), all
cryptography (`ssh-key`, `argon2`, `aes-gcm`, `minisign-verify`, the `russh` SSH + SFTP
engines), the Bitwarden client, the AI/MCP clients and the updater; the webview UI
(`src/renderer/`) is plain HTML/CSS/JS that talks to Rust through typed IPC commands. Decrypted
private key material stays inside Rust - exports and vault backups are written to disk by the
backend - with one deliberate exception: when you import a key, the pasted or picked private-key
text passes through the webview once on its way to Rust. The Node.js -> Rust migration story and
older engineering notes live in [`docs/REWRITE-ROADMAP.md`](docs/REWRITE-ROADMAP.md); the
process/module layout, IPC table and schema are in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Security

Private keys are encrypted at rest (AES-256-GCM with a per-record Argon2id-derived key) and
decrypted only in-process in Rust. The master password is never persisted - only an Argon2id
verification hash. Host keys are pinned on first use after an explicit native trust prompt, and
a changed host key replaces the pin only after a native warning that shows both keys.
See [docs/SECURITY.md](docs/SECURITY.md) and [docs/PRIVACY.md](docs/PRIVACY.md), and the
[2026-10-09 audit report](docs/audit/2026-10-09/REPORT.md) for what has and has not been fixed.

## License

MIT - see [LICENSE](LICENSE).

## Disclaimer

SSHSpan is a personal project. It was built for my own use, and published under MIT
in case it is useful to someone else.

**It has not had a third-party security audit.** It handles private keys,
passphrases and server credentials, so understand what that means before you
point it at anything you care about. The 2026-10-09 review linked above was an internal,
tool-assisted source audit: its severities are baseline estimates and many findings describe
the same root cause from different angles. No claim of completeness or flawlessness is made.

If you intend to rely on it, read the source first or build from it. If you
find something wrong, open an issue - that is more useful to everyone than a
disclaimer is.

## Project statistics

<p align="center">
  <a href="https://github.com/AGSQ11/SSHSpan/releases">
    <img src="https://img.shields.io/github/downloads/AGSQ11/SSHSpan/total?style=flat-square&label=Release%20downloads" alt="Total release downloads">
  </a>
  <a href="https://github.com/AGSQ11/SSHSpan/releases/latest">
    <img src="https://img.shields.io/github/downloads/AGSQ11/SSHSpan/latest/total?style=flat-square&label=Latest%20release" alt="Latest release downloads">
  </a>
  <a href="https://github.com/AGSQ11/SSHSpan/stargazers">
    <img src="https://img.shields.io/github/stars/AGSQ11/SSHSpan?style=flat-square&label=Stars" alt="GitHub stars">
  </a>
  <a href="https://github.com/AGSQ11/SSHSpan/forks">
    <img src="https://img.shields.io/github/forks/AGSQ11/SSHSpan?style=flat-square&label=Forks" alt="GitHub forks">
  </a>
  <img src="https://hits.sh/github.com/AGSQ11/SSHSpan.svg?style=flat-square&label=README%20views" alt="README views">
</p>
