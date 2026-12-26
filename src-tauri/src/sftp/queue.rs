//! Background transfer queue for SFTP uploads/downloads.
//!
//! FileZilla's model: one session browses, others transfer. Each queued job
//! asks the SSH session actor for a fresh SFTP channel (via the existing
//! `sftp_tx` oneshot), so browsing stays responsive during transfers.
//! Progress is streamed to the renderer as `sftp-queue` Tauri events.

use std::collections::HashSet;
use std::io::SeekFrom;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

use russh_sftp::protocol::OpenFlags;
use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager};
use tokio::io::{AsyncSeekExt, AsyncWriteExt};

use crate::ssh_client::SessionRegistry;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum JobKind {
    Upload,
    Download,
    /// Server-to-server copy ("Send to"): fresh-channel download from the
    /// source session into a local temp staging file, then fresh-channel
    /// upload to the target session. Never touches the interactive
    /// SftpRegistry sessions.
    ServerCopy,
}

impl JobKind {
    /// Stable string form for the `transfer_queue.kind` column - matches the
    /// enum's own `#[serde(rename_all = "camelCase")]` wire spelling so the
    /// DB row and `emit_queue`'s JSON never disagree.
    fn as_db_str(self) -> &'static str {
        match self {
            JobKind::Upload => "upload",
            JobKind::Download => "download",
            JobKind::ServerCopy => "serverCopy",
        }
    }

    fn from_db_str(s: &str) -> Option<Self> {
        match s {
            "upload" => Some(JobKind::Upload),
            "download" => Some(JobKind::Download),
            "serverCopy" => Some(JobKind::ServerCopy),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum JobState {
    Queued,
    Active,
    /// Suspended by the user (or restored from a previous run - see
    /// `restore_pending`) with its position intact: an Active job's `.part`
    /// is left exactly where it was, a Queued job (including one sitting out
    /// an auto-retry backoff) is simply parked. Never started by `dispatch`;
    /// only [`resume_jobs`] moves a job out of this state.
    Paused,
    Done,
    Failed,
    Cancelled,
}

impl JobState {
    /// Stable string form for the `transfer_queue.state` column - matches
    /// the enum's own camelCase wire spelling.
    fn as_db_str(self) -> &'static str {
        match self {
            JobState::Queued => "queued",
            JobState::Active => "active",
            JobState::Paused => "paused",
            JobState::Done => "done",
            JobState::Failed => "failed",
            JobState::Cancelled => "cancelled",
        }
    }
}

/// One of the two lists of ended jobs that the page has. "Clear finished" empties one
/// of them; these two words are all that it can ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum EndedList {
    /// With the cancelled jobs, and those held back because their destination exists.
    Failed,
    Done,
}

impl EndedList {
    fn holds(self, state: JobState) -> bool {
        match self {
            EndedList::Failed => matches!(state, JobState::Failed | JobState::Cancelled),
            EndedList::Done => state == JobState::Done,
        }
    }

    /// The same jobs in the table, by `transfer_queue.state`.
    fn saved_states(self) -> &'static [&'static str] {
        match self {
            EndedList::Failed => &["failed", HELD_STATE, "cancelled"],
            EndedList::Done => &["done"],
        }
    }
}

/// What a transfer does with a leftover `.part` of an interrupted earlier
/// attempt - never with an existing DESTINATION, which is [`OnExists`]:
/// - `Overwrite` - start from byte 0;
/// - `Resume` - continue it when it is a real prefix of the source. Set when a job
///   that opened one starts again: after a pause or a lost connection, for an
///   automatic retry and for Retry ([`TransferJob::continue_part`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ResumeMode {
    Overwrite,
    Resume,
}

impl ResumeMode {
    /// The `transfer_queue.resume` column. Anything but "resume" (older rows
    /// also hold "ask") starts over, which loses nothing but time.
    fn from_db_str(s: &str) -> Self {
        match s {
            "resume" => ResumeMode::Resume,
            _ => ResumeMode::Overwrite,
        }
    }

    fn as_db_str(self) -> &'static str {
        match self {
            ResumeMode::Overwrite => "overwrite",
            ResumeMode::Resume => "resume",
        }
    }
}

/// What a transfer does when its destination already exists. The default
/// replaces NOTHING: only a choice of the user's makes a transfer replace a
/// file, so a forgotten check, an old saved row or a new caller can fail but
/// never destroy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum OnExists {
    /// Nobody chose yet.
    #[default]
    Ask,
    /// Replace a regular file. A link is not covered: it can lead to any file
    /// of the user's, and in a folder others can write to anyone can plant one.
    Overwrite,
    /// The user was asked about this very file and told that it is a link:
    /// replace the file it leads to.
    OverwriteLink,
    /// The three rules: replace a regular file only when the source is newer,
    /// has another size, or one of the two (see [`OnExists::judge`]). Like
    /// `Overwrite`, they do not cover a link.
    Newer,
    SizeDiffers,
    NewerOrSize,
    Skip,
}

impl OnExists {
    /// `None` for a word this version does not know: the caller refuses it.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ask" => Some(OnExists::Ask),
            "overwrite" => Some(OnExists::Overwrite),
            "overwriteLink" => Some(OnExists::OverwriteLink),
            "newer" => Some(OnExists::Newer),
            "sizeDiffers" => Some(OnExists::SizeDiffers),
            "newerOrSize" => Some(OnExists::NewerOrSize),
            "skip" => Some(OnExists::Skip),
            _ => None,
        }
    }

    fn as_db_str(self) -> &'static str {
        match self {
            OnExists::Ask => "ask",
            OnExists::Overwrite => "overwrite",
            OnExists::OverwriteLink => "overwriteLink",
            OnExists::Newer => "newer",
            OnExists::SizeDiffers => "sizeDiffers",
            OnExists::NewerOrSize => "newerOrSize",
            OnExists::Skip => "skip",
        }
    }

    /// The choice for the files inside a folder it was made for: nobody was
    /// asked about a link among them.
    pub fn for_contents(self) -> Self {
        match self {
            OnExists::OverwriteLink => OnExists::Overwrite,
            other => other,
        }
    }

    /// What is left of a choice that turned out not to cover the file: the user
    /// is asked again. A Skip stays, because it replaces nothing.
    fn once_used(self) -> Self {
        match self {
            OnExists::Skip => OnExists::Skip,
            _ => OnExists::Ask,
        }
    }

    /// The words for a choice that depends on the two files; `None` for the
    /// choices that do not. The dialog and the settings use the same words.
    fn rule(self) -> Option<&'static str> {
        match self {
            OnExists::Newer => Some("overwrite if newer"),
            OnExists::SizeDiffers => Some("overwrite if size differs"),
            OnExists::NewerOrSize => Some("overwrite if newer or size differs"),
            _ => None,
        }
    }

    /// Whether the choice replaces the regular file `there` with `source`.
    /// `None`: that is for the user to say, because nobody chose or because a
    /// rule needs a time or a size that is not known. "Newer" is later by a
    /// whole second, all that SFTP v3 times can tell.
    fn judge(self, source: SizeTime, there: SizeTime) -> Option<bool> {
        let newer = source.secs.zip(there.secs).map(|(s, t)| s > t);
        let differs = source.size.zip(there.size).map(|(s, t)| s != t);
        match self {
            OnExists::Ask => None,
            OnExists::Overwrite | OnExists::OverwriteLink => Some(true),
            OnExists::Skip => Some(false),
            OnExists::Newer => newer,
            OnExists::SizeDiffers => differs,
            // One "yes" is enough, a "no" needs both.
            OnExists::NewerOrSize => match (newer, differs) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (Some(false), Some(false)) => Some(false),
                _ => None,
            },
        }
    }

    /// The note of a file that was left alone. The reason comes first, because the
    /// queue shows a long note cut short.
    fn skip_note(self) -> &'static str {
        match self {
            OnExists::Newer => "Skipped - not newer than the existing file (overwrite if newer).",
            OnExists::SizeDiffers => "Skipped - same size (overwrite if size differs).",
            OnExists::NewerOrSize => {
                "Skipped - not newer and the same size (overwrite if newer or size differs)."
            }
            _ => SKIPPED,
        }
    }
}

/// What a rule compares: the size and the modification time (whole seconds since
/// 1970, UTC) of a file. `None`: not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct SizeTime {
    size: Option<u64>,
    secs: Option<i64>,
}

impl SizeTime {
    /// A time of 0 is what a server sends that does not know it (see
    /// [`preservable_mtime`]). SFTP v3 times have no sign, so one before 1970
    /// arrives as one after January 2038: both count as unknown.
    fn of_remote(md: &russh_sftp::protocol::FileAttributes) -> Self {
        Self {
            size: md.size,
            secs: preservable_mtime(md.mtime)
                .and_then(|secs| i32::try_from(secs).ok())
                .map(i64::from),
        }
    }

    fn of_local(md: &std::fs::Metadata) -> Self {
        let secs = |time: std::time::SystemTime| {
            match time.duration_since(std::time::UNIX_EPOCH) {
                Ok(after) => after.as_secs() as i64,
                // Before 1970, rounded down like the others.
                Err(e) => {
                    let before = e.duration();
                    -(before.as_secs() as i64) - i64::from(before.subsec_nanos() > 0)
                }
            }
        };
        Self {
            size: Some(md.len()),
            secs: md.modified().ok().map(secs),
        }
    }
}

/// What tells two versions of a source apart: its size, and its time as exactly as it is
/// known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Version {
    size: Option<u64>,
    time: Option<std::time::SystemTime>,
}

impl Version {
    fn of_remote(md: &russh_sftp::protocol::FileAttributes) -> Self {
        let since_1970 = |secs: u32| std::time::Duration::from_secs(secs.into());
        Self {
            size: md.size,
            time: md
                .mtime
                .map(|secs| std::time::UNIX_EPOCH + since_1970(secs)),
        }
    }

    fn of_local(md: &std::fs::Metadata) -> Self {
        Self {
            size: Some(md.len()),
            time: md.modified().ok(),
        }
    }
}

/// Staging suffix for in-flight transfers. Transfers write `<dest>` plus this
/// suffix and rename to `<dest>` only after a full flush, so a crash/cancel
/// leaves a resumable partial instead of a corrupt "complete" file. It names
/// the app because the staging file is deleted and overwritten without a
/// question: with a plain `.part`, a transfer of `x` deleted the user's own
/// `x.part`. The comments here call the staging file "the `.part`".
pub const PART_SUFFIX: &str = ".sshspan-part";

/// Sentinel error strings `run_job` matches on to tell "the worker stopped
/// itself because a flag was raised" apart from a genuine transfer failure.
/// Every fallible copy step in this file returns a `String`, so a sentinel
/// value (rather than a richer error type) is what keeps that distinction
/// without a wider refactor of every `?`-using call site - see
/// `classify_error`'s doc comment for the same tradeoff applied to
/// retry/terminal classification.
const CANCELLED_SENTINEL: &str = "cancelled";
/// Distinct from `CANCELLED_SENTINEL`: a paused job's `.part` must survive
/// and its position must be preserved (see `JobState::Paused`), so `run_job`
/// must never treat the two the same way.
const PAUSED_SENTINEL: &str = "paused";

/// Start of the error `copy_chunks` returns when its source ENDED BEFORE the
/// expected size (A7-18). Like the sentinels above it is matched on by text -
/// through [`is_incomplete_transfer`], so the producer and the consumers share
/// one definition.
const INCOMPLETE_TRANSFER: &str = "incomplete transfer";

fn incomplete_transfer_error(done: u64, expected: u64) -> String {
    format!("{INCOMPLETE_TRANSFER}: got {done} of {expected} bytes")
}

fn is_incomplete_transfer(err: &str) -> bool {
    err.starts_with(INCOMPLETE_TRANSFER)
}

/// Start of the error of a transfer whose destination exists while the user did
/// not choose to replace it. Matched on by text like the sentinels above. It
/// comes first because the queue shows a long error cut short.
const NOT_REPLACED: &str = "Not replaced: ";

fn target_exists_error(path: &str) -> String {
    format!("{NOT_REPLACED}{path} already exists.")
}

/// [`target_exists_error`] for a link, which says where it leads.
fn link_exists_error(path: &str, leads_to: Option<&str>) -> String {
    match leads_to {
        Some(real) => format!("{NOT_REPLACED}{path} already exists and is a link to {real}."),
        None => format!("{NOT_REPLACED}{path} already exists and is a link."),
    }
}

/// [`target_exists_error`] for `there`, which `choice` could not judge.
fn undecided_error(path: &str, choice: OnExists, source: SizeTime, there: SizeTime) -> String {
    let Some(rule) = choice.rule() else {
        return target_exists_error(path);
    };
    let missing = |file: &str, at: SizeTime| {
        let time = at.secs.is_none() && choice != OnExists::SizeDiffers;
        let size = at.size.is_none() && choice != OnExists::Newer;
        let what = match (time, size) {
            (true, true) => "time and size",
            (true, false) => "time",
            (false, true) => "size",
            (false, false) => return None,
        };
        Some(format!("the {what} of the {file} file"))
    };
    let missing: Vec<String> = [missing("source", source), missing("existing", there)]
        .into_iter()
        .flatten()
        .collect();
    format!(
        "{NOT_REPLACED}{path} already exists, and SSHSpan does not know {} ({rule}).",
        missing.join(" and ")
    )
}

/// A rule judged the file that was there, and it is not that file any more.
fn target_changed_error(path: &str, rule: &str) -> String {
    format!("{NOT_REPLACED}{path} changed during the transfer ({rule}).")
}

/// The file that has the name a transfer writes to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Existing {
    at: SizeTime,
    /// Where a link leads, empty when that is not known. `None`: it is no link.
    link_to: Option<String>,
}

/// A name that is taken, and what the choice of the job says of the file there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Taken {
    path: String,
    source: SizeTime,
    there: Existing,
    choice: OnExists,
    /// It is not the file any more that the choice was about.
    changed: bool,
}

/// Why an attempt ends without its file.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    /// It is for the user to say what becomes of the file there.
    Taken(Box<Taken>),
    Error(String),
}

impl From<String> for Stop {
    fn from(error: String) -> Self {
        Stop::Error(error)
    }
}

impl std::fmt::Display for Stop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let taken = match self {
            Stop::Error(error) => return f.write_str(error),
            Stop::Taken(taken) => taken,
        };
        let Taken { path, there, .. } = &**taken;
        f.write_str(&match (&there.link_to, taken.choice.rule()) {
            (Some(to), _) => link_exists_error(path, Some(to.as_str()).filter(|to| !to.is_empty())),
            (None, Some(rule)) if taken.changed => target_changed_error(path, rule),
            _ => undecided_error(path, taken.choice, taken.source, there.at),
        })
    }
}

/// The `transfer_queue.state` of a job held back because its destination exists
/// (`TransferJob::exists`). Unlike `failed` rows these are restored at the next
/// start: the user has yet to answer.
const HELD_STATE: &str = "held";

/// The note of a transfer that was left out because its destination exists. The
/// notes of the rules start alike (see [`OnExists::skip_note`]), and the page counts
/// skipped files by that start (`sftpQueueRunSaw`).
const SKIPPED: &str = "Skipped - it already exists.";

fn is_skip_note(note: &str) -> bool {
    note.starts_with("Skipped - ")
}

/// Whether a failed first leg of a server-to-server copy should be retried on
/// the interactive browse channel. That retry exists for servers that
/// read-block FRESH channels, so it fits a failing read - and nothing else: a
/// user's pause/cancel must be honoured, and a source that simply ENDED EARLY
/// (a file truncated or rotated mid-copy) would only be re-read from the start
/// over the other channel to end early again.
fn leg1_retries_on_interactive_channel(err: &str) -> bool {
    err != CANCELLED_SENTINEL && err != PAUSED_SENTINEL && !is_incomplete_transfer(err)
}

/// Derive the `.part` staging path for a destination. The staging file stays
/// in the destination's own directory so the final rename is a same-directory
/// (atomic on POSIX, MoveFileEx-like on Windows) operation, never a
/// cross-volume move.
pub fn part_path(dest: &str) -> String {
    format!("{dest}{PART_SUFFIX}")
}

/// The directories above `remote_path`, outermost first - exactly the levels
/// [`ensure_remote_dir`] has to make sure exist before a file can be opened
/// there. `/srv/up/a/file.txt` → `/srv`, `/srv/up`, `/srv/up/a`; a path with
/// no directory part yields nothing. Relative paths stay relative (they
/// resolve against the SFTP session's start directory), so `a/b/f` yields `a`,
/// `a/b` rather than `/a`, `/a/b`.
fn remote_parent_chain(remote_path: &str) -> Vec<String> {
    let Some((parent, _file)) = remote_path.rsplit_once('/') else {
        return Vec::new();
    };
    let mut chain = Vec::new();
    let mut cur = if remote_path.starts_with('/') {
        String::from("/")
    } else {
        String::new()
    };
    for seg in parent.split('/').filter(|s| !s.is_empty()) {
        if !(cur.is_empty() || cur.ends_with('/')) {
            cur.push('/');
        }
        cur.push_str(seg);
        chain.push(cur.clone());
    }
    chain
}

/// Best-effort ensure the parent directory of `remote_path` exists on the
/// target SFTP server, creating each missing level. Errors are logged and
/// swallowed - the subsequent open will surface a real failure if the dir is
/// genuinely not creatable. Used so a folder Send-to AND a folder upload can
/// place nested files under directories that don't exist yet on the target:
/// an SFTP server does not create missing parents on open, and the upload
/// expansion enqueues one job per FILE (A7-09 - without this every file of an
/// uploaded folder failed with "No such file").
async fn ensure_remote_dir(sftp: &russh_sftp::client::SftpSession, remote_path: &str) {
    // Walk down from the outermost level, creating each missing component.
    for cur in remote_parent_chain(remote_path) {
        match sftp.metadata(&cur).await {
            Ok(md) if md.is_dir() => continue,
            // No file-type bits: this server does not say what the entry is,
            // so it is walked through - every existing folder of such a
            // server used to look like "not a directory" and stop the walk at
            // the first level. If it is not a folder, the next mkdir or the
            // final open reports that.
            Ok(md) if md.permissions.is_none_or(|mode| mode & 0o170000 == 0) => continue,
            Ok(_) => {
                log::warn!("[sshspan-sftp] ensure_remote_dir: {cur} exists but is not a directory");
                return;
            }
            Err(_) => {
                if let Err(e) = sftp.create_dir(&cur).await {
                    // A concurrent job may have created it first; only log.
                    log::debug!("[sshspan-sftp] ensure_remote_dir mkdir {cur}: {e}");
                }
            }
        }
    }
}

/// Alignment check shared by both directions: a `.part` is resumable only
/// when it is not longer than a known total. One that has the whole length lacks
/// only its last step, the rename: the connection was lost just before it. A longer
/// one is stale garbage from a different source; an unknown total (the u64::MAX
/// sentinel) cannot be verified at all.
/// Returns `Err(reason)` when the caller must fall back to Overwrite (the
/// reason is logged), `Ok(offset)` with 0 = start fresh.
fn part_alignment(part_len: u64, total: u64) -> Result<u64, String> {
    if part_len == 0 {
        return Ok(0);
    }
    if total == u64::MAX {
        return Err("source size unknown; cannot verify .part alignment - starting over".into());
    }
    if part_len > total {
        return Err(format!(
            ".part ({part_len} B) is larger than the source ({total} B) - starting over"
        ));
    }
    Ok(part_len)
}

/// Resume offset for a REMOTE `.part` (upload direction, incl. the
/// server-copy target leg). A missing `.part` yields Ok(0). Only a REGULAR
/// file is continued: it is examined with LSTAT, never STAT - STAT follows a
/// link planted at `<remote>.sshspan-part`, and the upload was then appended to the
/// link's target.
///
/// It goes on [`UNCONFIRMED`] bytes before the end of the `.part`. When the server does
/// not answer, nothing is known: that is an error, and the `.part` stays.
async fn remote_part_offset(
    sftp: &russh_sftp::client::SftpSession,
    rpart: &str,
    total: u64,
) -> Result<u64, String> {
    use crate::commands::sftp::{if_regular_file, sftp_error_detail};
    use russh_sftp::client::error::Error;
    let md = match sftp.symlink_metadata(rpart).await {
        Ok(md) => md,
        Err(Error::Status(_)) => return Ok(0),
        Err(e) => return Err(sftp_error_detail(e)),
    };
    let found = if_regular_file(sftp, rpart, md, None).await.and_then(|md| {
        let len = md.size.ok_or("its size is not known")?;
        part_alignment(len, total)
    });
    let len = found.unwrap_or_else(|why| {
        log::info!("[sshspan-sftp] {rpart} is not continued: {why}");
        0
    });
    Ok(len.saturating_sub(UNCONFIRMED))
}

/// Rename a COMPLETE remote file `from` onto `to`, replacing whatever is at
/// `to`. Where the server offers posix-rename that is one request, and `to` is
/// there all the time ([`super::posix_rename`]; OpenSSH for Windows does it so
/// from version 8.6). Elsewhere, and when that is refused for any reason (a
/// server can offer it and only carry out a RENAME):
/// SFTP v3 says RENAME must fail when the target exists and OpenSSH's
/// sftp-server follows that, so on a failed rename the target is removed and
/// the rename retried. The removal only happens while `from` is still there:
/// if it vanished (or the failure was a dropped connection) deleting the old
/// target would lose data for nothing. Shared by the upload leg, the
/// server-to-server leg and the edit-and-sync upload so none of them can
/// forget the retry - or, as two of them did, return early from it and skip
/// the verification and timestamp steps that follow.
///
/// `from` must be a REGULAR file, checked with LSTAT before anything is
/// renamed or removed: a temporary file swapped for a symbolic link (in a
/// folder others can write to) used to pass - STAT follows the link - and the
/// retry then deleted the real `to` and put the link in its place. A
/// residual window remains between that check and the RENAME (SFTP v3 has no
/// check-and-rename); the names are unpredictable or created exclusively, so
/// something has to be swapped in during it.
///
/// The error is that of the step that failed, rendered for the user. A server
/// that refuses the rename itself (no permission, not supported) would refuse
/// the second one too, so `to` is not deleted then. When this returns, no request of it
/// is still to be carried out, unless the error is [`NO_ANSWER`] or the connection is lost
/// (see [`over`]).
///
/// `written`: the bytes just written to `from`, when known - on a server
/// that leaves the type bits out it is how `from` is recognised as the file
/// that was written (see [`crate::commands::sftp::regular_file_attrs`]).
pub(crate) async fn rename_over(
    sftp: &russh_sftp::client::SftpSession,
    from: &str,
    to: &str,
    written: Option<u64>,
) -> Result<(), String> {
    use crate::commands::sftp::{regular_file_attrs, sftp_error_detail, sftp_status};
    use russh_sftp::client::error::Error;
    use russh_sftp::protocol::StatusCode;
    let refused = [StatusCode::PermissionDenied, StatusCode::OpUnsupported];
    regular_file_attrs(sftp, from, written)
        .await
        .map_err(|why| format!("{why}, so {to} was left as it was"))?;
    let mut offered = true;
    let replace = async {
        offered = super::posix_rename::replace(sftp, from, to).await?;
        Ok(())
    };
    match over(sftp, from, Some(to), replace).await {
        Ok(()) if offered => return Ok(()),
        // Not offered or refused, so nothing has happened. The other way can work.
        Ok(()) | Err(Error::Status(_) | Error::Timeout) => {}
        Err(e) => return Err(sftp_error_detail(e)),
    }
    match over(sftp, from, Some(to), sftp.rename(from, to)).await {
        Ok(()) => return Ok(()),
        Err(e) if sftp_status(&e, &refused) => return Err(sftp_error_detail(e)),
        // Refused because `to` is there, maybe late.
        Err(Error::Status(_) | Error::Timeout) => {}
        Err(e) => return Err(sftp_error_detail(e)),
    }
    regular_file_attrs(sftp, from, written).await?;
    over(sftp, to, None, sftp.remove_file(to))
        .await
        .map_err(sftp_error_detail)?;
    over(sftp, from, Some(to), sftp.rename(from, to))
        .await
        .map_err(sftp_error_detail)
}

/// The error for a server that is silent although its connection lives. It is not tried
/// again by itself ([`classify_error`]), because of what [`over`] says.
const NO_ANSWER: &str = "no answer from the server";

/// The outcome of a request that takes the file at `path` away, by REMOVE, or by RENAME or
/// posix-rename to `to`, when it is over. Its answer can be late, and until it comes nobody
/// knows what happens to the file: a REMOVE that the server carries out late takes the file
/// that the next attempt has put there. So the server is asked for `path` until it answers.
/// It handles the requests for a file in their order, so by then the first one is over.
///
/// Without any answer this ends with the channel, or after three minutes. A connection that
/// is silent is given up before that ([`crate::ssh_client`]).
///
/// When the connection is lost, a server process that hangs can still have the request, and
/// carry it out after the file was sent again over a new connection. That cannot be asked
/// or prevented. A REMOVE then leaves no file. A posix-rename, or a RENAME to a free name,
/// gives the name to the `.part` that is being written, so the file is not whole until all of
/// it is written ([`arrived_late`]), and stays so when that attempt ends before
/// ([`left_alone_remote`]). An edit has another temporary name for each save: there a
/// posix-rename puts the older save over the newer.
async fn over(
    sftp: &russh_sftp::client::SftpSession,
    path: &str,
    to: Option<&str>,
    request: impl std::future::Future<Output = Result<(), russh_sftp::client::error::Error>>,
) -> Result<(), russh_sftp::client::error::Error> {
    use russh_sftp::client::error::Error;
    use russh_sftp::protocol::StatusCode;
    let late = match request.await {
        Err(e @ Error::Timeout) => e,
        done => return done,
    };
    for _ in 0..18 {
        match sftp.symlink_metadata(path).await {
            Err(Error::Timeout) => {}
            Err(e) if crate::commands::sftp::sftp_status(&e, &[StatusCode::NoSuchFile]) => {
                return match to {
                    Some(to) => sftp.symlink_metadata(to).await.map(drop),
                    None => Ok(()),
                }
            }
            Ok(_) | Err(Error::Status(_)) => return Err(late),
            Err(e) => return Err(e),
        }
    }
    Err(Error::UnexpectedBehavior(NO_ANSWER.into()))
}

/// Where a transfer writes, and what is there.
#[derive(Debug)]
pub(crate) struct Target<M> {
    /// The path itself or, for a link that is followed, the file it leads to.
    path: String,
    /// The file the user chose to replace. `None`: the name was free, and then
    /// nothing is replaced, whatever turns up there meanwhile.
    pub(crate) old: Option<M>,
    /// The size and the time of `old`.
    at: SizeTime,
    source: SizeTime,
    /// A rule judged `old` only, so it does not cover one that changed since.
    choice: OnExists,
}

type RemoteTarget = Target<russh_sftp::protocol::FileAttributes>;
/// On this computer.
pub(crate) type LocalTarget = Target<std::fs::Metadata>;

impl<M> Target<M> {
    /// A name that is free.
    fn free(path: &str, source: SizeTime, choice: OnExists) -> Self {
        Target {
            path: path.to_string(),
            old: None,
            at: SizeTime::default(),
            source,
            choice,
        }
    }

    /// Apply the user's choice to the file `old` at `path`, which is `there`.
    /// `Ok(None)`: skip this file.
    fn choose(
        path: &str,
        choice: OnExists,
        source: SizeTime,
        there: Existing,
        old: M,
    ) -> Result<Option<Self>, Stop> {
        let target = Self::free(path, source, choice);
        let judged = match there.link_to {
            Some(_) => None,
            None => choice.judge(source, there.at),
        };
        match judged {
            Some(true) => Ok(Some(Target {
                old: Some(old),
                at: there.at,
                ..target
            })),
            Some(false) => Ok(None),
            None => Err(target.taken(there, choice, false)),
        }
    }

    fn taken(&self, there: Existing, choice: OnExists, changed: bool) -> Stop {
        Stop::Taken(Box::new(Taken {
            path: self.path.clone(),
            source: self.source,
            there,
            choice,
            changed,
        }))
    }

    /// A file that was not there when the choice was made.
    fn turned_up(&self, there: Existing) -> Stop {
        self.taken(there, OnExists::Ask, false)
    }

    /// At the last step: whether the choice covers `there`, what is at the name now.
    fn still_covers(&self, there: Existing) -> Result<(), Stop> {
        if self.old.is_none() || there.link_to.is_some() {
            return Err(self.turned_up(there));
        }
        match self.choice.rule() {
            Some(_) if there.at != self.at => Err(self.taken(there, self.choice, true)),
            _ => Ok(()),
        }
    }
}

/// Look at the destination before the first byte moves (LSTAT) and apply the
/// user's choice. `Ok(None)`: skip this file. A link the user was asked about
/// is followed, as an editor save does: its target is updated and the link
/// stays. A destination that cannot be checked is an error, not "free": only
/// the server's "no such file" means free. `source`: the file to send, which only
/// a rule looks at.
async fn remote_target(
    sftp: &russh_sftp::client::SftpSession,
    remote: &str,
    on_exists: OnExists,
    source: SizeTime,
) -> Result<Option<RemoteTarget>, Stop> {
    use crate::commands::sftp::{regular_file_attrs, remote_entry, sftp_error_detail, EntryKind};
    let Some((kind, md)) = remote_entry(sftp, remote).await? else {
        return Ok(Some(Target::free(remote, source, on_exists)));
    };
    if on_exists == OnExists::Skip {
        return Ok(None);
    }
    if kind == EntryKind::Symlink && on_exists == OnExists::OverwriteLink {
        let path = sftp.canonicalize(remote).await.map_err(|e| {
            let why = sftp_error_detail(e);
            format!("{remote} is a link that leads nowhere ({why})")
        })?;
        let md = regular_file_attrs(sftp, &path, None)
            .await
            .map_err(|why| format!("{remote} is a link, and {why}"))?;
        return Ok(Some(Target {
            old: Some(md),
            ..Target::free(&path, source, on_exists)
        }));
    }
    let there = remote_existing(sftp, remote, kind, &md).await?;
    Target::choose(remote, on_exists, source, there, md)
}

/// What is at `path`, for the user's choice. `Err`: a folder or a special file, which no
/// choice replaces.
async fn remote_existing(
    sftp: &russh_sftp::client::SftpSession,
    path: &str,
    kind: crate::commands::sftp::EntryKind,
    md: &russh_sftp::protocol::FileAttributes,
) -> Result<Existing, String> {
    use crate::commands::sftp::EntryKind;
    let link_to = match kind {
        // `Unknown`: not a link, but the server does not say what it is. REMOVE
        // cannot remove a folder.
        EntryKind::File | EntryKind::Unknown => None,
        // REALPATH fails on some dangling links; READLINK does not.
        EntryKind::Symlink => Some(match sftp.canonicalize(path).await {
            Ok(real) => real,
            Err(_) => sftp.read_link(path).await.unwrap_or_default(),
        }),
        EntryKind::Dir => {
            return Err(format!(
                "{path} is a folder on the server, so a file cannot replace it."
            ))
        }
        EntryKind::Other => {
            return Err(format!(
                "{path} is not a regular file on the server, so it was not replaced."
            ))
        }
    };
    Ok(Existing {
        at: SizeTime::of_remote(md),
        link_to,
    })
}

/// Put a complete `.part` at its final name: over the file the user chose to
/// replace, or at a free name, and then never over anything. The destination is
/// looked at again, because it can have changed during the transfer: a file
/// that turned up, a link that took the old file's place and, under a rule, a
/// file with another size or time all stay. SFTP v3's RENAME refuses an existing
/// name (OpenSSH links and unlinks, so nothing can slip in between); the LSTAT is
/// for servers whose RENAME replaces.
///
/// The `.part` must hold the `written` bytes. Another transfer can have started
/// it over: `next_jobs` cannot see that two saved servers are one machine.
async fn put_remote_in_place(
    sftp: &russh_sftp::client::SftpSession,
    part: &str,
    target: &RemoteTarget,
    written: Option<u64>,
) -> Result<(), Stop> {
    use crate::commands::sftp::{regular_file_attrs, remote_entry, sftp_error_detail};
    let to = &target.path;
    let (whole, now) = tokio::join!(
        regular_file_attrs(sftp, part, written),
        remote_entry(sftp, to)
    );
    let whole = whole.map_err(|why| format!("{why}, so {to} was left as it was"))?;
    if let (Some(size), Some(written)) = (whole.size, written) {
        if size != written {
            return Err(Stop::Error(format!(
                "{part} holds {size} of {written} bytes, so {to} was left as it was"
            )));
        }
    }
    if let Some((kind, md)) = now? {
        target.still_covers(remote_existing(sftp, to, kind, &md).await?)?;
        return rename_over(sftp, part, to, written).await.map_err(|d| {
            format!("final rename failed: {d} (the new content is at {part})").into()
        });
    }
    let Err(e) = over(sftp, part, Some(to), sftp.rename(part, to)).await else {
        return Ok(());
    };
    match remote_entry(sftp, to).await {
        Ok(Some((kind, md))) => Err(target.turned_up(remote_existing(sftp, to, kind, &md).await?)),
        _ => Err(format!("final rename failed: {}", sftp_error_detail(e)).into()),
    }
}

/// Give the `.part` behind `file` the owner and the permissions of the file it
/// replaces: a rename swaps the file, so a script stopped being executable and
/// root's upload took a site's file away from the web server. Set through the
/// open handle, never by path: SETSTAT follows a link, and one swapped in for
/// the `.part` would hand the file it leads to over to the old file's owner.
///
/// `extra`: permissions the upload itself still needs (0 when it is complete).
/// Setuid, setgid and sticky never come back on new content. `Some(note)`: the
/// server refused something, which does not fail the transfer.
async fn keep_attributes(
    file: &russh_sftp::client::fs::File,
    old: &russh_sftp::protocol::FileAttributes,
    extra: u32,
) -> Option<String> {
    use russh_sftp::protocol::FileAttributes;
    let now = file.metadata().await.unwrap_or_default();
    let mut lost = Vec::new();
    let old_mode = old.permissions.map(|mode| mode & 0o777);
    let mut mode = old_mode;
    if let (Some(uid), Some(gid)) = (old.uid, old.gid) {
        let give = |uid| {
            file.set_metadata(FileAttributes {
                uid: Some(uid),
                gid: Some(gid),
                ..Default::default()
            })
        };
        if (now.uid, now.gid) != (Some(uid), Some(gid)) && give(uid).await.is_err() {
            lost.push(format!("owner ({uid}:{gid})"));
            // Only root may give a file away, but a member may still set the
            // group. If that fails too, the group the file has now gets no more
            // than everyone had: a private group's file must not open to it.
            let group_kept = now.gid == Some(gid)
                || match now.uid {
                    Some(me) if me != uid => give(me).await.is_ok(),
                    _ => false,
                };
            if !group_kept {
                mode = mode.map(|m| m & (0o707 | (m & 0o007) << 3));
            }
        }
    }
    if let (Some(mode), Some(old_mode)) = (mode, old_mode) {
        let mut has = now.permissions.map(|m| m & 0o777);
        let want = mode | extra;
        if has != Some(want) {
            let attrs = FileAttributes {
                permissions: Some(want),
                ..Default::default()
            };
            if file.set_metadata(attrs).await.is_ok() {
                has = Some(want);
            }
        }
        if has != Some(old_mode | extra) {
            lost.push(format!("permissions ({old_mode:o})"));
        }
    }
    (!lost.is_empty()).then(|| {
        format!(
            "Replaced, but the server did not keep the old file's {}.",
            lost.join(" and ")
        )
    })
}

/// [`keep_attributes`] for a download: the permissions of the regular file it
/// replaces.
#[cfg(unix)]
pub(crate) async fn keep_local_mode(
    file: &tokio::fs::File,
    old: Option<&std::fs::Metadata>,
    extra: u32,
) {
    use std::os::unix::fs::PermissionsExt;
    let Some(old) = old.filter(|md| md.is_file()) else {
        return;
    };
    let mode = old.permissions().mode() & 0o777 | extra;
    if let Err(e) = file.set_permissions(PermissionsExt::from_mode(mode)).await {
        log::warn!("[sshspan-sftp] could not keep mode {mode:o} on a download: {e}");
    }
}

#[cfg(not(unix))]
pub(crate) async fn keep_local_mode(_: &tokio::fs::File, _: Option<&std::fs::Metadata>, _: u32) {}

/// [`remote_target`] for a download. Asks the file system by path, so a name
/// that differs only in case is found where the disk ignores case.
pub(crate) fn local_target(
    path: &str,
    on_exists: OnExists,
    source: SizeTime,
) -> Result<Option<LocalTarget>, Stop> {
    let to = std::path::Path::new(path);
    let Some(md) = local_entry(to)? else {
        return Ok(Some(Target::free(path, source, on_exists)));
    };
    if on_exists == OnExists::Skip {
        return Ok(None);
    }
    if md.is_symlink() && on_exists == OnExists::OverwriteLink {
        let (path, old) = follow_local_link(to)?;
        return Ok(Some(Target {
            old: Some(old),
            ..Target::free(&path, source, on_exists)
        }));
    }
    let there = local_existing(to, &md)?;
    Target::choose(path, on_exists, source, there, md)
}

/// The file a link leads to, for a download whose user was asked about that
/// link. The caller checked it against the write deny-list. As when the
/// download was queued, it must be inside the folder the user chose, which is
/// the link's own.
fn follow_local_link(link: &std::path::Path) -> Result<(String, std::fs::Metadata), String> {
    let shown = link.display();
    let real = dunce::canonicalize(link)
        .map_err(|e| format!("{shown} is a link that leads nowhere ({e})"))?;
    let leads_to = real.display().to_string();
    let inside = link
        .parent()
        .and_then(|dir| dunce::canonicalize(dir).ok())
        .is_some_and(|dir| crate::commands::path_starts_with(&real, &dir));
    if !inside {
        return Err(format!(
            "{shown} is a link that leads out of its folder, to {leads_to}, so it was not followed."
        ));
    }
    let md = local_entry(&real)?.filter(|md| md.is_file());
    let (Some(old), Some(path)) = (md, real.to_str()) else {
        return Err(format!(
            "{shown} is a link, and {leads_to} is not a regular file."
        ));
    };
    Ok((path.to_string(), old))
}

/// What is at `path` itself, never a link's target; `None` when it is free.
fn local_entry(path: &std::path::Path) -> Result<Option<std::fs::Metadata>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(md) => Ok(Some(md)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{} could not be checked ({e})", path.display())),
    }
}

/// [`remote_existing`] for a download.
fn local_existing(path: &std::path::Path, md: &std::fs::Metadata) -> Result<Existing, String> {
    let shown = path.display();
    if md.is_dir() {
        return Err(format!(
            "{shown} is a folder on this computer, so a file cannot replace it."
        ));
    }
    if !md.is_file() && !md.is_symlink() {
        return Err(format!(
            "{shown} is not a regular file, so it was not replaced."
        ));
    }
    let leads_to = || {
        let to = dunce::canonicalize(path).or_else(|_| std::fs::read_link(path));
        to.map_or_else(|_| String::new(), |to| to.display().to_string())
    };
    Ok(Existing {
        at: SizeTime::of_local(md),
        link_to: md.is_symlink().then(leads_to),
    })
}

/// [`put_remote_in_place`] for a download. A free name is claimed first with an
/// exclusive create, which is atomic on every file system (FAT included), so a
/// file that turns up at the last moment is not replaced.
///
/// The `.part` must hold the `written` bytes here too: on a disk that hung, the last
/// remove of an attempt that was given up can come late and take the one of this attempt.
pub(crate) fn put_local_in_place(
    part: &std::path::Path,
    written: u64,
    target: &LocalTarget,
) -> Result<(), Stop> {
    let to = std::path::Path::new(&target.path);
    let left = |why| {
        Stop::Error(format!(
            "{} {why}, so {} was left as it was",
            part.display(),
            target.path
        ))
    };
    match std::fs::symlink_metadata(part) {
        Ok(md) if md.is_file() && md.len() == written => {}
        Ok(md) => return Err(left(format!("holds {} of {written} bytes", md.len()))),
        Err(e) => return Err(left(format!("could not be checked ({e})"))),
    }
    let now = local_entry(to)?;
    if let Some(md) = &now {
        target.still_covers(local_existing(to, md)?)?;
    }
    if now.is_none() {
        let claim = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(to);
        if let Err(e) = claim {
            return Err(match local_entry(to) {
                Ok(Some(md)) => target.turned_up(local_existing(to, &md)?),
                _ => format!("final name could not be created: {e}").into(),
            });
        }
    }
    std::fs::rename(part, to).map_err(|e| {
        if now.is_none() {
            let _ = std::fs::remove_file(to);
        }
        format!("final rename failed: {e}").into()
    })
}

/// Everything an upload needs settled before its first byte, returning the
/// `.part` path to write and the offset to continue from (0 = start fresh):
/// the destination directory must exist, and the resume offset is decided
/// against whatever `.part` an earlier attempt left - only a regular file is
/// continued (see [`remote_part_offset`]). Starting from 0 removes a stale
/// `.part` when it is a regular file, a symbolic link (REMOVE never follows a
/// link, so a planted link goes and its target is never touched) or of a type
/// the server does not tell (REMOVE cannot remove a folder either: such a
/// `.part` used to block every later upload); a folder or a special file is
/// left, and the exclusive create in [`open_upload_part`] then says that
/// something is in the way.
///
/// The expansion of a folder upload enqueues one job per FILE and never
/// touches the server, and an SFTP server does not create missing parents on
/// open - so without making the directory here every file of an uploaded
/// folder failed with "No such file" (A7-09).
async fn prepare_upload(
    sftp: &russh_sftp::client::SftpSession,
    remote: &str,
    local_size: u64,
    resume: Option<ResumeMode>,
) -> Result<(String, u64), String> {
    let rpart = part_path(remote);
    ensure_remote_dir(sftp, remote).await;
    let offset = match resume {
        Some(ResumeMode::Resume) => remote_part_offset(sftp, &rpart, local_size).await?,
        _ => 0,
    };
    if offset == 0 {
        remove_remote_part(sftp, &rpart).await;
    }
    Ok((rpart, offset))
}

/// Remove a stale `.part`; which kinds, and why, is said at [`prepare_upload`].
async fn remove_remote_part(sftp: &russh_sftp::client::SftpSession, rpart: &str) {
    use crate::commands::sftp::{lstat_kind, EntryKind};
    if let Some(EntryKind::File | EntryKind::Symlink | EntryKind::Unknown) =
        lstat_kind(sftp, rpart).await
    {
        if let Err(e) = sftp.remove_file(rpart).await {
            log::debug!("[sshspan-sftp] upload pre-clean of {rpart}: {e}");
        }
    }
}

/// The note of an upload that was left out. A rule judges at every attempt, so an
/// earlier one can have left a `.part`: it is of no use any more. If the job never
/// opened one (`resume` is `None`), a `.part` there is another transfer's and stays.
///
/// If it did open one and that is gone, the file at the name can be that `.part`,
/// unfinished: a late rename put it there ([`over`]). Then the job is held back.
async fn left_alone_remote(
    sftp: &russh_sftp::client::SftpSession,
    remote: &str,
    on_exists: OnExists,
    resume: Option<ResumeMode>,
) -> Result<String, Stop> {
    if resume.is_some() {
        let part = part_path(remote);
        let there = crate::commands::sftp::remote_entry(sftp, &part).await?;
        if there.is_none() {
            let target = RemoteTarget::free(remote, SizeTime::default(), on_exists);
            return Err(target.taken(Existing::default(), on_exists, true));
        }
        if on_exists.rule().is_some() {
            remove_remote_part(sftp, &part).await;
        }
    }
    Ok(on_exists.skip_note().into())
}

/// [`left_alone_remote`] for a download.
async fn left_alone_local(local: &str, on_exists: OnExists, resume: Option<ResumeMode>) -> String {
    if on_exists.rule().is_some() && resume.is_some() {
        let _ = tokio::fs::remove_file(part_path(local)).await;
    }
    on_exists.skip_note().into()
}

/// Whether an upload, or a server copy, is complete although nobody heard so: the
/// connection was lost between the final rename and its answer. The file there would now
/// count as one that must not be replaced. Only asked when the attempt before had written
/// its whole `.part` ([`TransferJob::placed`]), because another transfer can have sent a
/// file there, and in [`arrived_late`]. Then it is ours when our `.part` is gone and the
/// file is regular and has the size and the last 64 KiB of the `source`.
async fn arrived<L>(
    sftp: &russh_sftp::client::SftpSession,
    remote: &str,
    source: &mut L,
    size: u64,
) -> bool
where
    L: tokio::io::AsyncRead + tokio::io::AsyncSeek + Unpin,
{
    use crate::commands::sftp::{regular_file_attrs, remote_entry};
    let (part, there) = tokio::join!(
        async { remote_entry(sftp, &part_path(remote)).await },
        regular_file_attrs(sftp, remote, None)
    );
    if !matches!((part, there), (Ok(None), Ok(md)) if md.size == Some(size)) {
        return false;
    }
    match sftp.open(remote).await {
        Ok(mut file) => matches!(continues_source(&mut file, source, size).await, Ok(true)),
        Err(_) => false,
    }
}

/// For [`arrived`] when transfers are verified, and for [`arrived_late`]: whether the whole
/// file is the source, which has this hash.
async fn same_content(
    sftp: &russh_sftp::client::SftpSession,
    remote: &str,
    source_hash: impl std::future::Future<Output = Result<String, String>>,
    cancel: &AtomicBool,
) -> bool {
    let ours = source_hash.await;
    let there = crate::commands::sftp::remote_sha256(sftp, remote, Some(cancel)).await;
    same_checksum(ours, there.map_err(|e| e.0)) == Ok(true)
}

/// Whether an upload, or a server copy, is complete although its last step has failed: a
/// late rename of the attempt before ([`over`]) can have put the `.part` in its place while
/// this one wrote it. The file there must have [`arrived`] and be the whole source, also
/// when transfers are not verified: it can be the old file, or that of another transfer,
/// which has taken the `.part` away.
async fn arrived_late<L>(
    sftp: &russh_sftp::client::SftpSession,
    to: &str,
    source: &mut L,
    size: u64,
    source_hash: impl std::future::Future<Output = Result<String, String>>,
    cancel: &AtomicBool,
) -> bool
where
    L: tokio::io::AsyncRead + tokio::io::AsyncSeek + Unpin,
{
    let ours =
        arrived(sftp, to, source, size).await && same_content(sftp, to, source_hash, cancel).await;
    if ours {
        log::warn!("[sshspan-sftp] {to} is complete although its last step failed");
    }
    ours
}

/// The error for a `.part` that cannot be safely created or continued.
fn part_in_the_way(rpart: &str) -> String {
    format!(
        "A temporary file is in the way: {rpart} exists on the server and is not a partial \
         upload SSHSpan can continue or replace. Move or delete it, then retry."
    )
}

/// The most that one read of a transfer takes, and so one write.
const CHUNK: usize = 256 * 1024;

/// How far before the end of its `.part` an upload goes on. Up to eight writes are on
/// their way at once (`max_concurrent_writes` of russh-sftp). When an attempt ends, the
/// server can have refused one of them and taken those after it, and maybe nobody has
/// heard that. Then the `.part` has a hole that neither its length nor its end shows. All
/// before these writes was confirmed.
const UNCONFIRMED: u64 = 8 * CHUNK as u64;

/// Bytes before the resume point that are read back from a `.part` and
/// compared with the source before it is continued.
const RESUME_CHECK_BYTES: u64 = 64 * 1024;

/// Open the `.part` an upload writes, and leave the source `local` at the
/// offset the upload goes on from - returned with the file: `offset`, or 0
/// when that `.part` could not be continued and was replaced.
///
/// A fresh one (`offset` 0) is created EXCLUSIVELY (CREATE|EXCL): an existing
/// name - a link or file someone planted after the pre-clean, or anything the
/// pre-clean would not remove - fails the open instead of being truncated or
/// written through. The pre-clean is done once more then: the attempt before this
/// one can have asked for its `.part` just before its connection was lost. A
/// continued one is opened READ|WRITE, and before anything is written its FSTAT
/// size (of the file actually opened) must be `offset` or at most [`UNCONFIRMED`]
/// bytes more AND the last `min(offset, 64 KiB)` bytes before `offset`, read back
/// through that very handle, must be the source's bytes at the same offsets. The size
/// alone used to decide, and whoever planted the `.part` controls it: a `.part` the size
/// of a victim file, swapped for a link to the victim between the LSTAT and the OPEN,
/// had the upload appended to the victim (and a `.part` of other content was continued
/// into a corrupt file). One that fails either check is not this upload's: it is removed
/// (REMOVE never follows a link) and the upload starts over, exclusively. So does
/// one that the server refuses to open: it can have the permissions of a read-only
/// file that it was about to replace. When the server does not answer, nothing is
/// known: that is an error, and the `.part` stays.
///
/// Never with APPEND: data that was on its way when a connection was lost can reach
/// the server after the next attempt has begun. Each write names its place, and there
/// it has the same bytes. Appended, it would be in the file twice.
///
/// `old`: the file being replaced. A fresh `.part` gets its permissions and
/// owner before any data, so the new content of a private file is never
/// readable by others, not even during the upload. The owner keeps read and
/// write until the end (0444 is 0644 meanwhile), or a paused upload could not
/// be continued.
async fn open_upload_part<L>(
    sftp: &russh_sftp::client::SftpSession,
    rpart: &str,
    offset: u64,
    local: &mut L,
    old: Option<&russh_sftp::protocol::FileAttributes>,
) -> Result<(russh_sftp::client::fs::File, u64), String>
where
    L: tokio::io::AsyncRead + tokio::io::AsyncSeek + Unpin,
{
    use crate::commands::sftp::sftp_error_detail;
    use russh_sftp::client::error::Error;
    if offset > 0 {
        let flags = OpenFlags::READ | OpenFlags::WRITE;
        let why = match sftp.open_with_flags(rpart, flags).await {
            Ok(mut file) => {
                let fits = offset..=offset + UNCONFIRMED;
                let ours = match file.metadata().await {
                    Ok(md) if md.size.is_some_and(|size| fits.contains(&size)) => {
                        continues_source(&mut file, local, offset).await
                    }
                    Ok(_) => Ok(false),
                    Err(e) => Err(std::io::Error::other(e.to_string())),
                };
                match ours {
                    Ok(true) => return Ok((file, offset)),
                    Err(e) if unanswered(&file, &e).await => return Err(e.to_string()),
                    _ => {}
                }
                let _ = file.close().await;
                "is not this file's partial upload".into()
            }
            Err(e @ Error::Status(_)) => format!("cannot be opened ({})", sftp_error_detail(e)),
            Err(e) => return Err(sftp_error_detail(e)),
        };
        log::warn!("[sshspan-sftp] {rpart} {why} - starting over");
        if let Err(e) = sftp.remove_file(rpart).await {
            log::debug!("[sshspan-sftp] could not remove {rpart}: {e}");
        }
    }
    local
        .seek(SeekFrom::Start(0))
        .await
        .map_err(|e| format!("local seek failed: {e}"))?;
    let attrs = russh_sftp::protocol::FileAttributes {
        permissions: old
            .and_then(|old| old.permissions)
            .map(|mode| mode & 0o777 | 0o600),
        ..Default::default()
    };
    let flags = OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE;
    let mut cleaned = false;
    loop {
        let opened = sftp.open_with_flags_and_attributes(rpart, flags, attrs.clone());
        match opened.await {
            Ok(file) => {
                if let Some(old) = old {
                    keep_attributes(&file, old, 0o600).await;
                }
                return Ok((file, 0));
            }
            Err(_) if sftp.symlink_metadata(rpart).await.is_ok() => {
                if cleaned {
                    return Err(part_in_the_way(rpart));
                }
                remove_remote_part(sftp, rpart).await;
                cleaned = true;
            }
            Err(e) => return Err(sftp_error_detail(e)),
        }
    }
}

/// Whether the `min(offset, RESUME_CHECK_BYTES)` bytes before `offset` are
/// the same in the opened remote and local files, one of which is a `.part` and
/// the other its source. Leaves both at `offset` when they are. `Err`: the remote
/// ones could not be read.
async fn continues_source<L>(
    remote: &mut russh_sftp::client::fs::File,
    local: &mut L,
    offset: u64,
) -> std::io::Result<bool>
where
    L: tokio::io::AsyncRead + tokio::io::AsyncSeek + Unpin,
{
    use tokio::io::AsyncReadExt;
    let len = offset.min(RESUME_CHECK_BYTES);
    let start = offset - len;
    let mut theirs = vec![0u8; len as usize];
    let mut ours = vec![0u8; len as usize];
    remote.seek(SeekFrom::Start(start)).await?;
    remote.read_exact(&mut theirs).await?;
    let local_read = async {
        local.seek(SeekFrom::Start(start)).await?;
        local.read_exact(&mut ours).await.map(drop)
    }
    .await;
    Ok(local_read.is_ok() && theirs == ours)
}

/// Whether `e`, from a read of `remote`, means that the server does not answer, or not
/// in time. After a timeout it can answer again, but the block was only late. (The
/// error is a text by now.)
async fn unanswered(remote: &russh_sftp::client::fs::File, e: &std::io::Error) -> bool {
    use russh_sftp::client::error::Error;
    let answers = |md| matches!(md, Ok(_) | Err(Error::Status(_)));
    e.to_string() == Error::Timeout.to_string() || !answers(remote.metadata().await)
}

/// [`open_upload_part`] for a download: the `.part` it writes, and the offset it
/// goes on from, where `remote`, the opened source of `size` bytes, is left too.
///
/// Only `Resume` continues a `.part`, and only one that is not longer than the source
/// and whose last `min(length, 64 KiB)` bytes are the source's at the same offsets.
/// The length alone used to decide: when the file on the server was replaced during
/// a pause, the start of the old version was joined to the end of the new one.
/// Nothing before that block is read again.
///
/// The `.part` is judged through the handle that is written to, which never comes
/// from a link: one planted at `dest/name.sshspan-part` would report its target's
/// length, and the download would be appended to that file.
///
/// Anything else starts over. A server that does not answer, or not in time, is an
/// error like any other, and the `.part` stays for the next attempt.
async fn open_download_part(
    remote: &mut russh_sftp::client::fs::File,
    lpart: &str,
    size: u64,
    resume: Option<ResumeMode>,
) -> Result<(tokio::fs::File, u64), String> {
    let path = std::path::Path::new(lpart);
    if resume == Some(ResumeMode::Resume) {
        let why = match crate::sftp::open_transfer_file_append(path).await {
            Ok((mut file, md)) => match part_alignment(md.len(), size) {
                Ok(0) => "nothing to continue - starting over".into(),
                Ok(offset) => match continues_source(remote, &mut file, offset).await {
                    Ok(true) => return Ok((file, offset)),
                    Ok(false) => "not the start of the source - starting over".into(),
                    Err(e) if unanswered(remote, &e).await => {
                        return Err(crate::commands::sftp::describe_download_read_error(e).0)
                    }
                    Err(e) => format!("the source could not be compared ({e}) - starting over"),
                },
                Err(why) => why,
            },
            Err(e) => format!("not continued ({e}) - starting over"),
        };
        log::info!("[sshspan-sftp] {lpart}: {why}");
    }
    remote
        .seek(SeekFrom::Start(0))
        .await
        .map_err(|e| format!("remote seek failed: {e}"))?;
    let file = crate::sftp::create_transfer_file(path)
        .await
        .map_err(|e| format!("local create failed: {e}"))?;
    Ok((file, 0))
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferJob {
    pub id: u64,
    pub kind: JobKind,
    pub session_id: String,
    pub server_name: String,
    /// Saved-server id the job's `session_id` was opened for, stamped by
    /// `enqueue` from the session registry. Session ids are per-run, so this is
    /// what lets a Paused/restored job be matched to a RECONNECTED session of
    /// the same server (see `rebind_job`). `None` for jobs persisted before the
    /// field existed - those can only be cancelled or re-queued by hand.
    pub server_id: Option<String>,
    pub local_path: String,
    pub remote_path: String,
    pub size: u64,
    pub bytes_done: u64,
    pub state: JobState,
    pub error: Option<String>,
    /// Cancel flag shared with the active worker.
    #[serde(skip)]
    pub cancel: Option<Arc<AtomicBool>>,
    /// Pause flag shared with the active worker - deliberately separate from
    /// `cancel`: a cancelled job's `.part` is abandoned (cleanup is the
    /// user's/`clear_finished`'s concern), while a paused job's `.part` is
    /// the whole point of pausing, so the two must never share one flag.
    /// `None` while Queued/Done/Failed/Cancelled; set by `dispatch` the
    /// moment a job goes Active, mirroring `cancel`.
    #[serde(skip)]
    pub pause: Option<Arc<AtomicBool>>,
    /// The user took it off the list while it ran: it goes when its worker has stopped.
    #[serde(skip)]
    remove: bool,
    /// A lost connection stopped the job and not the user: it goes on by itself as soon
    /// as its server is connected ([`go_on`]). Every later pause, by the user, by a lock
    /// that stops the files or by the end of a session, takes that away. Not saved: after a
    /// restart every job waits for the user.
    #[serde(skip)]
    waits: bool,
    /// The worker puts the file in its place, which can replace another one: it is not
    /// stopped in the middle ([`TransferJob::must_stop`]).
    #[serde(skip)]
    finishing: bool,
    /// An attempt has written its whole `.part`, and none has opened one since: the file
    /// can be in its place although nobody heard so ([`arrived`]). Not saved.
    #[serde(skip)]
    placed: bool,
    /// The source as it was when the job's `.part` was opened. Not saved.
    #[serde(skip)]
    source: Option<Version>,
    /// When it last began to run (`dispatch`): anew after a pause and for every retry.
    /// Not saved, like `ended_at`: after a restart both are unknown.
    pub started_at: Option<std::time::SystemTime>,
    /// When it was done, failed or cancelled; `None` in every other state (`settle`).
    pub ended_at: Option<std::time::SystemTime>,
    /// ServerCopy only: target session (job's `session_id` is the SOURCE).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_session_id: Option<String>,
    /// ServerCopy only: target server name (display in the queue panel).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_server_name: Option<String>,
    /// ServerCopy only: saved-server id of the target session (see
    /// `server_id`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_server_id: Option<String>,
    /// ServerCopy only: absolute remote destination path on the target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_remote_path: Option<String>,
    /// What to do with a leftover `.part`. `None` until the job has opened one, and when it
    /// has lost that again ([`TransferJob::lose_part`]): one that is there is then not this
    /// job's, and the job starts over.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resume: Option<ResumeMode>,
    /// What the user chose for a destination that already exists.
    pub on_exists: OnExists,
    /// The job failed because its destination exists and nobody chose to
    /// replace it: the queue row then offers to.
    pub exists: bool,
    /// Preserve timestamps (FileZilla "Preserve timestamps of transferred
    /// files"): after a successful transfer, carry the source mtime over to
    /// the destination - onto the REMOTE file via setstat after an upload /
    /// server-copy target leg, onto the LOCAL file via `File::set_modified`
    /// after a download. Additive Option so construction sites that don't care
    /// keep compiling (default false).
    #[serde(skip)]
    pub preserve_ts: Option<bool>,
    /// Automatic-retry counter (distinct from a user clicking Retry, which
    /// resets this to 0): incremented each time `handle_job_failure`
    /// re-queues a retryable failure. Auto-retry stops once this reaches
    /// `MAX_AUTO_RETRIES` and the job lands in `Failed` with the last error.
    pub attempts: u32,
    /// When set, the earliest instant `dispatch` may start this Queued job -
    /// the backoff timer for an in-flight auto-retry. `None` means eligible
    /// immediately (a freshly enqueued job, or one resumed by the user).
    /// A `SystemTime` (not `Instant`) so it round-trips through
    /// `emit_queue`'s JSON and survives a restore from `restore_pending`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_at: Option<std::time::SystemTime>,
    /// Opt-in post-transfer SHA-256 check (`setting.sftpVerifyTransfers`),
    /// stamped from the setting at enqueue time so every job in a batch is
    /// consistent even if the setting changes mid-batch. `None` behaves as
    /// `Some(false)` (off) - kept optional so a restored job whose persisted
    /// row predates this column still reconstructs cleanly via
    /// `restore_pending`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify: Option<bool>,
    /// Last time this job's `bytes_done` was written to the `transfer_queue`
    /// table (see `update_progress`). Progress ticks arrive many times a
    /// second; persisting every one would hammer the disk for no benefit; a
    /// crash between two persisted points just re-downloads/re-uploads a
    /// little more on the next resume, which is cheap. Not part of the wire
    /// format - purely internal bookkeeping.
    #[serde(skip)]
    last_persist_at: Option<std::time::Instant>,
}

impl TransferJob {
    /// Cumulative byte total the workers report against, i.e. what
    /// `bytes_done` reaches when the job completes. A ServerCopy moves the
    /// data TWICE (leg 1: source → local staging, leg 2: staging → target),
    /// and its progress is reported cumulatively across both legs, so its
    /// total is 2× the source size; plain transfers total the source size.
    /// The renderer maps `bytesDone / progressTotal` onto the bar (for
    /// serverCopy it computes 2×size itself, sftp.js "totalUnits").
    fn progress_total(&self) -> u64 {
        match self.kind {
            JobKind::ServerCopy => self.size.saturating_mul(2),
            _ => self.size,
        }
    }

    /// Its session, and that of its target.
    fn sessions(&self) -> impl Iterator<Item = &str> {
        [Some(&self.session_id), self.target_session_id.as_ref()]
            .into_iter()
            .flatten()
            .map(String::as_str)
    }

    /// Whether it runs or waits for its turn.
    fn on_its_way(&self) -> bool {
        matches!(self.state, JobState::Active | JobState::Queued)
    }

    /// Whether it was cancelled and its worker has yet to stop.
    fn stopping(&self) -> bool {
        self.state == JobState::Active
            && self
                .cancel
                .as_ref()
                .is_some_and(|c| c.load(Ordering::SeqCst))
    }

    /// Whether it was paused and its worker has yet to stop.
    fn pausing(&self) -> bool {
        self.state == JobState::Active
            && self
                .pause
                .as_ref()
                .is_some_and(|p| p.load(Ordering::SeqCst))
    }

    /// Whether its worker has to stop now, whatever it waits for. The last step goes to
    /// its end, or the old file could be gone and the new one not there yet. Only an
    /// upload without its connection has nothing left to end.
    fn must_stop(&self) -> bool {
        let cut_off = self.waits && self.kind == JobKind::Upload;
        (self.stopping() || self.pausing()) && (!self.finishing || cut_off)
    }

    /// The next attempt goes on from the job's own `.part`, if it has opened one.
    fn continue_part(&mut self) {
        self.resume = self.resume.map(|_| ResumeMode::Resume);
    }

    /// The job's `.part` is gone, or what has that name is not its own: the next attempt
    /// starts over.
    fn lose_part(&mut self) {
        self.resume = None;
        self.bytes_done = 0;
        self.source = None;
        self.placed = false;
    }

    /// `files` are written by another transfer now ([`written`]): the job loses its `.part`
    /// if that is one of them.
    fn part_taken(&mut self, files: &[Written]) -> Change {
        let has_part = self.state != JobState::Done && self.resume.is_some();
        if !has_part || !files.contains(&self.writes()[1]) {
            return Change::Nothing;
        }
        self.lose_part();
        Change::Made
    }

    /// The state that a job comes to when its worker reports `state`: one that was
    /// cancelled after its worker had seen a pause is cancelled.
    fn end_state(&self, state: JobState) -> JobState {
        if state == JobState::Paused && self.stopping() {
            JobState::Cancelled
        } else {
            state
        }
    }

    /// Put the job in a state, with the time if that state ends it.
    fn settle(&mut self, state: JobState) {
        self.state = state;
        let ended = matches!(
            state,
            JobState::Done | JobState::Failed | JobState::Cancelled
        );
        self.ended_at = ended.then(std::time::SystemTime::now);
        self.waits &= state == JobState::Paused;
    }

    fn snapshot(&self, speed: Option<f64>) -> serde_json::Value {
        serde_json::json!({
            "id": self.id,
            "kind": self.kind,
            "sessionId": self.session_id,
            "serverName": self.server_name,
            "serverId": self.server_id,
            "localPath": self.local_path,
            "remotePath": self.remote_path,
            "size": self.size,
            "bytesDone": self.bytes_done,
            "state": self.state,
            "stopping": self.stopping(),
            "removed": self.remove,
            "waits": self.state == JobState::Paused && self.waits,
            "error": self.error,
            "speed": speed,
            "targetSessionId": self.target_session_id,
            "targetServerName": self.target_server_name,
            "targetServerId": self.target_server_id,
            "targetRemotePath": self.target_remote_path,
            "resume": self.resume,
            "exists": self.exists,
            "attempts": self.attempts,
            // Millis-since-epoch (or null) rather than SystemTime's default
            // {secs_since_epoch, nanos_since_epoch} shape - a plain number is
            // what a renderer countdown wants, and it can't go negative or
            // fail to serialize the way a pre-epoch SystemTime subtraction
            // could.
            "retryAt": self.retry_at.and_then(system_time_to_millis),
            "startedAt": self.started_at.and_then(system_time_to_millis),
            "endedAt": self.ended_at.and_then(system_time_to_millis),
            "verify": self.verify.unwrap_or(false),
        })
    }

    /// Snapshot the persisted subset of this job as a `transfer_queue` row
    /// (see `db::QueueJobRow`). `session_id`/`target_session_id` are stored
    /// as-is even though they're only valid for the run that created them -
    /// turning a stale one into a "needs reconnect" job is `restore_pending`'s
    /// job on the NEXT startup, not this method's. The saved-server ids are
    /// stored alongside precisely because they outlive the run: they are what
    /// `rebind_job` matches a reconnected session against.
    fn to_row(&self) -> crate::db::QueueJobRow {
        crate::db::QueueJobRow {
            id: self.id as i64,
            kind: self.kind.as_db_str().to_string(),
            session_id: self.session_id.clone(),
            server_name: self.server_name.clone(),
            local_path: self.local_path.clone(),
            remote_path: self.remote_path.clone(),
            size: self.size as i64,
            // Only those of a `.part`: `job_from_row` takes bytes for the sign of one. A
            // "Send to" has some from its first leg, which starts over after a restart.
            bytes_done: self.resume.map_or(0, |_| self.bytes_done) as i64,
            state: if self.exists {
                HELD_STATE.to_string()
            } else if self.stopping() {
                // Should the app end before its worker does.
                JobState::Cancelled.as_db_str().to_string()
            } else {
                self.state.as_db_str().to_string()
            },
            error: self.error.clone(),
            resume: self.resume.map(|r| r.as_db_str().to_string()),
            preserve_ts: self.preserve_ts,
            target_session_id: self.target_session_id.clone(),
            target_server_name: self.target_server_name.clone(),
            target_remote_path: self.target_remote_path.clone(),
            attempts: self.attempts as i64,
            verify: self.verify,
            server_id: self.server_id.clone(),
            target_server_id: self.target_server_id.clone(),
            on_exists: Some(self.on_exists.as_db_str().to_string()),
        }
    }

    /// The files this job writes. Two running jobs must not share one, and only one job
    /// may go on from a `.part` ([`part_opened`]).
    fn writes(&self) -> [Written; 2] {
        let (place, path) = match self.kind {
            JobKind::Download => (None, self.local_path.as_str()),
            JobKind::Upload => (
                Some(self.server_id.as_deref().unwrap_or(&self.session_id)),
                self.remote_path.as_str(),
            ),
            JobKind::ServerCopy => (
                self.target_server_id
                    .as_deref()
                    .or(self.target_session_id.as_deref())
                    .or(Some("")),
                self.target_remote_path.as_deref().unwrap_or_default(),
            ),
        };
        written(place, path)
    }
}

/// A file that a transfer writes: the server it is on (`None`: this computer), and its path.
type Written = (Option<String>, String);

/// The destination `path` and the `.part` beside it, each in one spelling: "a//b/./c" is
/// "a/b/c". Case does not count, because some file systems ignore it, on servers too. At
/// worst a job waits for another for nothing, or starts over.
fn written(place: Option<&str>, path: &str) -> [Written; 2] {
    let mut names = Vec::new();
    for name in path.split('/') {
        match name {
            "" | "." => {}
            ".." => drop(names.pop()),
            _ => names.push(name),
        }
    }
    let path = names.join("/").to_lowercase();
    let part = part_path(&path);
    [path, part].map(|path| (place.map(str::to_string), path))
}

/// `path` with another last part, made from the old one. Only on this computer "\\" can part
/// the folders.
fn renamed(kind: JobKind, path: &str, name: impl FnOnce(&str) -> String) -> String {
    let parts = |c: char| c == '/' || kind == JobKind::Download && std::path::is_separator(c);
    let at = path.rfind(parts).map_or(0, |i| i + 1);
    format!("{}{}", &path[..at], name(&path[at..]))
}

/// `dir/name.ext` → `dir/name (n).ext` (`.bashrc` → `.bashrc (1)`, `x.tar.gz` →
/// `x.tar (1).gz`).
pub(crate) fn numbered(kind: JobKind, path: &str, n: u32) -> String {
    renamed(kind, path, |name| match name.rfind('.') {
        Some(dot) if dot > 0 => format!("{} ({n}){}", &name[..dot], &name[dot..]),
        _ => format!("{name} ({n})"),
    })
}

/// Milliseconds since the Unix epoch, or `None` for a `SystemTime` that
/// somehow predates it (never happens in practice - they are all made from
/// `SystemTime::now()` - but `duration_since` is fallible and
/// this file avoids `unwrap()` on anything not statically known-infallible).
fn system_time_to_millis(t: std::time::SystemTime) -> Option<u64> {
    t.duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_millis() as u64)
}

/// Token-bucket state backing the global bandwidth throttle (see
/// [`TransferQueue::throttle_bandwidth`]). Kept as plain data so the pacing
/// arithmetic ([`rate_bucket_step`]) is a pure function, testable without a
/// clock or a tokio runtime.
struct RateBucket {
    /// Bytes currently available to spend without sleeping. Starts at 0
    /// (not a full bucket) so a freshly lowered cap can't be blown through by
    /// a burst credit nobody paced against; it fills in at the configured
    /// rate as transfers run.
    tokens: f64,
    last_refill: std::time::Instant,
}

impl Default for RateBucket {
    fn default() -> Self {
        Self {
            tokens: 0.0,
            last_refill: std::time::Instant::now(),
        }
    }
}

/// The payload of an `sftp-queue` event: some jobs, or all, at one moment.
///
/// The page can get two events in the wrong order. A thread can be held up between
/// its look at the jobs and the send. And Tauri runs an event of the main thread,
/// where the vault lock runs, at once, but queues one of a worker: a lock
/// around the look and the send would not help there. So the page keeps, of each
/// job, the state with the highest `seq` (`queueEventJobs` in app.js).
#[derive(Debug, Clone, Serialize)]
struct QueueEvent {
    seq: u64,
    /// `jobs` is the whole list. A job that is not in it was cleared, and the page
    /// drops it.
    all: bool,
    jobs: Vec<serde_json::Value>,
}

/// What a command does to a job (see [`change_jobs`]).
#[derive(PartialEq)]
enum Change {
    Nothing,
    Made,
    /// The job leaves the list, and its row the table.
    Remove,
}

/// Global queue state (Tauri-managed).
pub struct TransferQueue {
    jobs: Mutex<Vec<TransferJob>>,
    /// Held while the saved rows are changed (see [`TransferQueue::alone`]).
    saving: Mutex<()>,
    next_id: AtomicU64,
    /// The next [`QueueEvent::seq`].
    next_event: AtomicU64,
    /// How often [`pause_all`] and [`cancel_all`] ran (see [`TransferQueue::add`]).
    pauses: AtomicU64,
    cancels: AtomicU64,
    /// The sessions of the files that are being collected for the list (see [`collecting`]).
    collecting: Mutex<Vec<Weak<Vec<String>>>>,
    /// Generation counter - dispatcher restart when jobs are added.
    generation: AtomicU64,
    /// Shared bytes/sec cap for every worker combined (0 = unlimited). Lives
    /// here rather than as its own Tauri-managed state so lib.rs's existing
    /// `app.manage(TransferQueue::new())` call needs no changes; read fresh
    /// on every chunk so [`set_rate_limit`] takes effect on already-running
    /// transfers, not just newly started ones.
    rate_bps: AtomicU64,
    rate_bucket: Mutex<RateBucket>,
}

impl Default for TransferQueue {
    fn default() -> Self {
        Self {
            jobs: Mutex::new(Vec::new()),
            saving: Mutex::new(()),
            next_id: AtomicU64::new(0),
            next_event: AtomicU64::new(0),
            generation: AtomicU64::new(0),
            pauses: AtomicU64::new(0),
            cancels: AtomicU64::new(0),
            collecting: Mutex::new(Vec::new()),
            rate_bps: AtomicU64::new(0),
            rate_bucket: Mutex::new(RateBucket::default()),
        }
    }
}

impl TransferQueue {
    pub fn new() -> Self {
        Self::default()
    }

    /// The event about `jobs`, which the caller borrows from the locked list: a
    /// higher number is then never an older state.
    fn event<'a>(
        &self,
        jobs: impl IntoIterator<Item = &'a TransferJob>,
        speed: Option<f64>,
    ) -> QueueEvent {
        QueueEvent {
            seq: self.next_event.fetch_add(1, Ordering::SeqCst),
            all: false,
            jobs: jobs.into_iter().map(|j| j.snapshot(speed)).collect(),
        }
    }

    /// The event with the whole list.
    fn list_event(&self) -> QueueEvent {
        QueueEvent {
            all: true,
            ..self.event(self.jobs.lock().unwrap().iter(), None)
        }
    }

    /// What is being collected now: the sessions of each.
    fn collections(&self) -> Vec<Arc<Vec<String>>> {
        let mut all = self.collecting.lock().unwrap();
        all.retain(|sessions| sessions.strong_count() > 0);
        all.iter().filter_map(Weak::upgrade).collect()
    }

    /// Whether a file needs this session.
    fn needs(&self, jobs: &[TransferJob], session_id: &str) -> bool {
        let runs_on = |j: &TransferJob| j.sessions().any(|id| id == session_id);
        jobs.iter().any(|j| j.on_its_way() && runs_on(j))
            || self
                .collections()
                .iter()
                .flat_map(|c| c.iter())
                .any(|id| id == session_id)
    }

    /// How many files are left for the connections that are open, without those whose worker
    /// has yet to stop. A folder that is still being read counts as one.
    pub fn left(&self) -> usize {
        let left = |j: &&TransferJob| j.on_its_way() && !j.stopping() && !j.pausing();
        self.jobs.lock().unwrap().iter().filter(left).count() + self.collections().len()
    }

    /// How many files wait until their server is connected again.
    pub fn waiting(&self) -> usize {
        self.jobs.lock().unwrap().iter().filter(|j| j.waits).count()
    }

    /// Wait until every worker has stopped, but not longer than `at_most`. For the exit: the
    /// copy that a "Send to" has in the temp folder goes with its worker.
    pub fn finish_workers(&self, at_most: std::time::Duration) {
        let began = std::time::Instant::now();
        let runs = |j: &TransferJob| j.state == JobState::Active;
        while self.jobs.lock().unwrap().iter().any(runs) && began.elapsed() < at_most {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// Put new jobs in the list, after `save` has stored the first row of each. A
    /// row stored later could replace the last one of a job that has ended by then.
    /// Saving many takes a moment: jobs that were all paused meanwhile, by the user
    /// or by a lock that stops them, are added paused. Their rows still say queued, which a
    /// restart brings back as paused too. An error, and none is added, if all jobs were
    /// cancelled since `cancels` was read, or if a session is not `open` any more: its end
    /// may have missed these jobs. The caller then removes their rows.
    fn add(
        &self,
        mut new: Vec<TransferJob>,
        cancels: u64,
        open: impl Fn(&str) -> bool,
        save: impl FnOnce(&[crate::db::QueueJobRow]),
    ) -> Result<(), &'static str> {
        let pauses = self.pauses.load(Ordering::SeqCst);
        let rows: Vec<_> = new.iter().map(TransferJob::to_row).collect();
        save(&rows);
        let mut jobs = self.jobs.lock().unwrap();
        if self.cancels.load(Ordering::SeqCst) != cancels {
            return Err("Cancel all removed these files too, while they were looked up.");
        }
        if self.pauses.load(Ordering::SeqCst) != pauses {
            for job in &mut new {
                job.state = JobState::Paused;
            }
        } else if !new.iter().flat_map(TransferJob::sessions).all(open) {
            return Err(HAS_ENDED);
        }
        jobs.extend(new);
        Ok(())
    }

    /// Run `act`, which changes saved rows, with no other such change beside it.
    /// `saving` comes before `jobs`: never call this with `jobs` locked. A worker
    /// thread waits here like for the database itself, with `block_in_place`: its
    /// other tasks go on elsewhere, and the one that saves can need one of them (the
    /// database pool gets a connection back in a task).
    fn alone<T>(&self, act: impl FnOnce() -> T) -> T {
        tokio::task::block_in_place(|| {
            let _saving = self
                .saving
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            act()
        })
    }

    /// Wait for the save that runs. For the exit: the page shows a change before it is
    /// saved, and a job that was removed would come back at the next start. A save that
    /// has yet to begin is not waited for: it does so as soon as the page was told.
    pub fn finish_save(&self) {
        self.alone(|| ());
    }

    /// Save jobs after a change: `write` gets their rows, and the ids of those that
    /// have left the list. The rows are read here and not where the change was made. So
    /// the last save of a job writes its newest state, whichever thread comes last.
    fn save(&self, ids: &[u64], write: impl FnOnce(&[crate::db::QueueJobRow], &[u64])) {
        self.alone(|| {
            let mut gone: HashSet<u64> = ids.iter().copied().collect();
            let rows: Vec<_> = self
                .jobs
                .lock()
                .unwrap()
                .iter()
                .filter(|j| gone.remove(&j.id))
                .map(TransferJob::to_row)
                .collect();
            write(&rows, &Vec::from_iter(gone));
        });
    }

    /// Change the jobs of `ids`, or all, in one turn: `change` says what it does to
    /// each. The ids of those that it changed.
    fn change(
        &self,
        ids: Option<&[u64]>,
        mut change: impl FnMut(&mut TransferJob) -> Change,
    ) -> Vec<u64> {
        let ids: Option<HashSet<u64>> = ids.map(|ids| ids.iter().copied().collect());
        let mut changed = Vec::new();
        self.jobs.lock().unwrap().retain_mut(|j| {
            if ids.as_ref().is_some_and(|ids| !ids.contains(&j.id)) {
                return true;
            }
            let done = change(j);
            if done != Change::Nothing {
                changed.push(j.id);
            }
            done != Change::Remove
        });
        changed
    }

    /// Take the jobs of `ended` out of the list, and with `delete` out of the table. A
    /// job that ends meanwhile stays in both: it is saved after this.
    fn clear(&self, ended: EndedList, delete: impl FnOnce()) {
        self.alone(|| {
            self.jobs.lock().unwrap().retain(|j| !ended.holds(j.state));
            delete();
        });
    }

    /// The job has a `.part` of its own from here on, which a later attempt may
    /// continue or remove. Saved with the next progress. The files that the job writes.
    fn part_opened(&self, job_id: u64, source: Version) -> Option<[Written; 2]> {
        let mut jobs = self.jobs.lock().unwrap();
        let job = jobs.iter_mut().find(|j| j.id == job_id)?;
        job.resume.get_or_insert(ResumeMode::Overwrite);
        job.source = Some(source);
        job.placed = false;
        Some(job.writes())
    }

    /// How an attempt begins that finds this `source`: with `resume`, or anew when its
    /// `.part` was made from another version. And whether the attempt before it can have
    /// put this version in its place already.
    fn begin(
        &self,
        job_id: u64,
        source: Version,
        resume: Option<ResumeMode>,
    ) -> (Option<ResumeMode>, bool) {
        let jobs = self.jobs.lock().unwrap();
        let Some(job) = jobs.iter().find(|j| j.id == job_id) else {
            return (resume, false);
        };
        if job.source.is_some_and(|then| then != source) {
            return (resume.map(|_| ResumeMode::Overwrite), false);
        }
        (resume, job.placed)
    }

    /// See [`TransferJob::placed`].
    fn placed(&self, job_id: u64) -> bool {
        let jobs = self.jobs.lock().unwrap();
        jobs.iter().any(|j| j.id == job_id && j.placed)
    }

    /// The worker of a job begins its last step (see [`TransferJob::finishing`]).
    fn finishing(&self, job_id: u64) {
        let mut jobs = self.jobs.lock().unwrap();
        if let Some(job) = jobs.iter_mut().find(|j| j.id == job_id) {
            job.finishing = true;
        }
    }

    /// The `.part` of a job is complete (see [`TransferJob::placed`]). Or its last step has
    /// failed: while its worker looks whether the file is there it can be stopped again.
    fn part_complete(&self, job_id: u64) {
        let mut jobs = self.jobs.lock().unwrap();
        if let Some(job) = jobs.iter_mut().find(|j| j.id == job_id) {
            job.finishing = false;
            job.placed = true;
        }
    }

    /// See [`answer_used_up`]. Whether that changed the job.
    fn use_up_answer(&self, job_id: u64) -> bool {
        let mut jobs = self.jobs.lock().unwrap();
        let Some(job) = jobs.iter_mut().find(|j| j.id == job_id) else {
            return false;
        };
        let left = job.on_exists.once_used();
        let changed = left != job.on_exists;
        job.on_exists = left;
        changed
    }

    /// Pace one chunk against the shared cap, sleeping only when this call
    /// pushed the bucket into deficit. The `rate_bucket` mutex is a plain
    /// `std::sync::Mutex` and is held only for the synchronous arithmetic in
    /// [`rate_bucket_step`] - never across the `.await` below - so a
    /// concurrent [`set_rate_limit`] or another worker's chunk is never
    /// blocked behind a sleeping one.
    async fn throttle_bandwidth(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let cap = self.rate_bps.load(Ordering::SeqCst);
        if cap == 0 {
            return; // unlimited - the common case, skip the lock entirely
        }
        let wait = {
            let mut bucket = self.rate_bucket.lock().unwrap();
            let now = std::time::Instant::now();
            let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
            bucket.last_refill = now;
            let (after, wait) = rate_bucket_step(bucket.tokens, elapsed, cap, bytes);
            bucket.tokens = after;
            wait
        };
        if let Some(d) = wait {
            tokio::time::sleep(d).await;
        }
    }
}

/// Pure token-bucket arithmetic: given the tokens on hand, the time elapsed
/// since the last refill, the bytes/sec cap, and the bytes about to be
/// spent, returns the updated token balance and - if spending would drive it
/// negative - how long to sleep to work the debt off at the current rate.
/// `cap_bps == 0` (unlimited) always returns `(tokens, None)` unchanged.
/// Refill is capped at one second's worth of tokens so a long idle gap (a
/// paused job, a queue with nothing to send) can't bank an unbounded burst
/// credit for later - the cap is a running average, not a once-a-while
/// allowance.
fn rate_bucket_step(
    tokens: f64,
    elapsed_secs: f64,
    cap_bps: u64,
    bytes: u64,
) -> (f64, Option<std::time::Duration>) {
    if cap_bps == 0 {
        return (tokens, None);
    }
    let cap = cap_bps as f64;
    let refilled = (tokens + elapsed_secs.max(0.0) * cap).min(cap);
    let after = refilled - bytes as f64;
    if after >= 0.0 {
        (after, None)
    } else {
        (
            after,
            Some(std::time::Duration::from_secs_f64(-after / cap)),
        )
    }
}

/// Emit the full queue state to the renderer.
pub fn emit_queue<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
    let q = app.state::<TransferQueue>();
    let event = q.list_event();
    tell(app, event);
}

/// Send an event to the page, but not to a locked one: it names paths and servers. After the
/// unlock the page asks for the whole list.
fn tell<R: tauri::Runtime>(app: &tauri::AppHandle<R>, event: QueueEvent) {
    if !locked(app) {
        let _ = app.emit("sftp-queue", event);
    }
}

fn locked<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> bool {
    !app.state::<crate::commands::VaultPasswordStore>().is_set()
}

// ─── queue persistence (`transfer_queue` table) ────────────────────────────
//
// Best-effort throughout: the in-memory `TransferQueue` is always the source
// of truth for a running app, so a DB write failure here is logged and
// swallowed exactly like the tolerant SETSTAT calls elsewhere in this file -
// it must never fail (or roll back) the transfer it's shadowing. Persistence
// only exists to survive a restart (see `restore_pending`).

/// Save jobs as they are now (see [`TransferQueue::save`]). Called after every
/// meaningful state transition (dispatch → Active, pause/resume, cancel/retry,
/// completion) and, throttled, on progress - never anywhere hotter than that.
/// Only [`TransferQueue::add`] saves rows itself, because its jobs are not in the
/// list yet.
fn persist_jobs<R: tauri::Runtime>(app: &tauri::AppHandle<R>, ids: &[u64]) {
    let state = app.state::<crate::AppState>();
    app.state::<TransferQueue>()
        .save(ids, |rows, gone| write_rows(&state.db, rows, gone));
}

/// Write the rows of jobs, and remove those of the jobs that have left the list: the
/// last row of one can say "active", which "Clear finished" leaves in the table.
fn write_rows(db: &crate::db::Database, rows: &[crate::db::QueueJobRow], gone: &[u64]) {
    if let Err(e) = db.save_queue_jobs(rows, gone) {
        let n = rows.len() + gone.len();
        log::warn!("[sshspan-sftp] queue persistence: save of {n} job(s) failed: {e}");
    }
}

/// See [`TransferQueue::part_opened`]. A `.part` that another job had at that name is gone.
/// If that job went on from this one, the start of one file would be joined to the end of
/// the other, and with two versions of one file the comparison before that can be blind to
/// it. So it starts over. Its row says so before this `.part` has any bytes: a restart must
/// not bring that back. The event is about those jobs only: every file of a folder can come
/// here, and the whole list each time would be too much for the page.
fn part_opened<R: tauri::Runtime>(app: &tauri::AppHandle<R>, job_id: u64, source: Version) {
    let q = app.state::<TransferQueue>();
    let Some(files) = q.part_opened(job_id, source) else {
        return;
    };
    let taken = q.change(None, |j| match j.id == job_id {
        true => Change::Nothing,
        false => j.part_taken(&files),
    });
    if taken.is_empty() {
        return;
    }
    let event = {
        let jobs = q.jobs.lock().unwrap();
        q.event(jobs.iter().filter(|j| taken.contains(&j.id)), None)
    };
    tell(app, event);
    persist_jobs(app, &taken);
}

/// [`part_opened`] for a file on this computer that is not downloaded by the queue. That
/// one deletes its `.part` when it ends, but not when the app is killed.
pub fn local_part_taken<R: tauri::Runtime>(app: &tauri::AppHandle<R>, local: &str) {
    let files = written(None, local);
    change_jobs(app, None, |j| j.part_taken(&files));
}

/// The name was free when the job looked, so its answer had no file to cover.
/// It must not cover one that turns up later either: every further attempt
/// (after a pause, a restart or a lost connection) looks again.
fn answer_used_up<R: tauri::Runtime>(app: &tauri::AppHandle<R>, job_id: u64) {
    if app.state::<TransferQueue>().use_up_answer(job_id) {
        persist_jobs(app, &[job_id]);
    }
}

/// Mirror `clear_finished`'s in-memory retain: drop the persisted rows of that list.
fn persist_clear_finished<R: tauri::Runtime>(app: &tauri::AppHandle<R>, ended: EndedList) {
    if let Err(e) = app
        .state::<crate::AppState>()
        .db
        .delete_queue_jobs_in(ended.saved_states())
    {
        log::warn!("[sshspan-sftp] queue persistence: clear finished failed: {e}");
    }
}

/// Fetch the live SFTP channel-count setting (1..=4, default 4).
/// Many small files in a folder copy are per-file round-trip bound, so a
/// higher default parallelism matters more than a larger chunk size there.
fn parallel_limit<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> usize {
    app.state::<crate::AppState>()
        .db
        .get_config("setting.sftpParallel")
        .ok()
        .flatten()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.clamp(1, 4))
        .unwrap_or(4)
}

/// Fetch whether opt-in post-transfer SHA-256 verification is on
/// (`setting.sftpVerifyTransfers`). Off unless the value is exactly "true"
/// or "1" (case-insensitive) - verification re-reads every byte on both
/// ends, so anything unrecognized must fail closed to "off", not "on".
fn verify_enabled<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> bool {
    app.state::<crate::AppState>()
        .db
        .get_config("setting.sftpVerifyTransfers")
        .ok()
        .flatten()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1"))
        .unwrap_or(false)
}

/// Fetch the shared bandwidth cap in bytes/sec (`setting.sftpMaxBps`); 0 (or
/// an absent/unparseable value) means unlimited. Same settings-read pattern
/// as [`parallel_limit`]; the live value workers actually pace against lives
/// on `TransferQueue::rate_bps` (see [`set_rate_limit`]), not re-read from
/// the DB on every chunk.
fn rate_limit_bps<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> u64 {
    app.state::<crate::AppState>()
        .db
        .get_config("setting.sftpMaxBps")
        .ok()
        .flatten()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

/// Change the shared bandwidth cap live, without touching any in-flight
/// transfer: every worker reads `rate_bps` fresh on every chunk (see
/// [`TransferQueue::throttle_bandwidth`]), so a raise, a drop, or a change to
/// 0 (unlimited) takes effect the very next chunk any of them copies - never
/// a restart, and never a wait on anything that could deadlock. Also
/// persists the choice as `setting.sftpMaxBps` so it survives a restart
/// (read back into `rate_bps` by [`restore_pending`] at the next startup).
pub fn set_rate_limit<R: tauri::Runtime>(app: &tauri::AppHandle<R>, bytes_per_sec: u64) {
    app.state::<TransferQueue>()
        .rate_bps
        .store(bytes_per_sec, Ordering::SeqCst);
    if let Err(e) = app
        .state::<crate::AppState>()
        .db
        .set_config("setting.sftpMaxBps", &bytes_per_sec.to_string())
    {
        log::warn!("[sshspan-sftp] set_rate_limit: persisting setting failed: {e}");
    }
}

/// One fully-expanded transfer to enqueue.
///
/// Deliberately does NOT carry a `verify` field: every construction site
/// (`commands/sftp.rs`'s `expand_upload`/`expand_download`/
/// `expand_server_copy`/`sftp_server_copy`) builds this struct with an
/// exhaustive field list and no `..Default::default()`, so adding a required
/// field here would be a breaking change to code outside this file. Instead
/// [`enqueue`] stamps every job in a batch from the global
/// `setting.sftpVerifyTransfers` setting directly (the same pattern
/// `parallel_limit` uses for `sftpParallel`) - see `verify_enabled`.
pub struct QueuedItem {
    pub kind: JobKind,
    pub session_id: String,
    pub server_name: String,
    pub local_path: String,
    pub remote_path: String,
    pub size: u64,
    /// ServerCopy only: target session id, server name, and absolute remote
    /// destination path on the target server.
    pub target: Option<ServerCopyTarget>,
    /// What the user chose for a destination that already exists.
    pub on_exists: OnExists,
    /// Keep the source mtime on the destination (default false): the remote
    /// file's on an upload / server-copy target leg, the local file's on a
    /// download.
    pub preserve_ts: Option<bool>,
}

/// Destination half of a server-to-server copy job.
pub struct ServerCopyTarget {
    pub session_id: String,
    pub server_name: String,
    pub remote_path: String,
}

impl QueuedItem {
    /// Plain upload/download item (no copy target).
    pub fn simple(
        kind: JobKind,
        session_id: String,
        server_name: String,
        local_path: String,
        remote_path: String,
        size: u64,
    ) -> Self {
        Self {
            kind,
            session_id,
            server_name,
            local_path,
            remote_path,
            size,
            target: None,
            on_exists: OnExists::Ask,
            preserve_ts: None,
        }
    }
}

/// Add jobs and kick the dispatcher. `items` are fully-expanded file pairs
/// (directories were expanded by the caller). The error says why nothing was added.
pub fn enqueue<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    items: Vec<QueuedItem>,
) -> Result<(), String> {
    enqueue_more(app, items, cancels(app))
}

/// Files for these sessions are being collected. As long as the answer lives, a lock of the
/// vault that lets files go on keeps their connections: the files are not in the list yet.
#[must_use]
pub fn collecting<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    sessions: Vec<String>,
) -> Arc<Vec<String>> {
    let sessions = Arc::new(sessions);
    let q = app.state::<TransferQueue>();
    q.collecting.lock().unwrap().push(Arc::downgrade(&sessions));
    sessions
}

const HAS_ENDED: &str = "The connection has ended.";

/// How often all transfers were cancelled, for [`enqueue_more`].
pub fn cancels<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> u64 {
    let q = app.state::<TransferQueue>();
    q.cancels.load(Ordering::SeqCst)
}

/// [`enqueue`] for the files of folders, which take a while to find. The connection can
/// be gone by then: a job without a known server could never go on. And the user can have
/// cancelled all transfers since `cancels` was read, which is when the search began. The
/// error is the reason, as a sentence: the user reads it after what was not queued.
pub fn enqueue_more<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    items: Vec<QueuedItem>,
    cancels: u64,
) -> Result<(), String> {
    let q = app.state::<TransferQueue>();
    let verify = verify_enabled(app);
    // Remember which SAVED SERVER each session belongs to: the session ids die
    // with the connection, the server ids are what a reconnected session is
    // matched on (A7-17).
    let registry = app.state::<Arc<SessionRegistry>>();
    let server_ids = endpoint_server_ids(&items, |session| registry.server_id_of(session));
    let mut ends = items.iter().zip(&server_ids);
    if ends.any(|(i, (from, to))| from.is_none() || i.target.is_some() && to.is_none()) {
        return Err(HAS_ENDED.into());
    }
    let mut jobs = Vec::new();
    for (item, (server_id, target_server_id)) in items.into_iter().zip(server_ids) {
        let id = q.next_id.fetch_add(1, Ordering::SeqCst);
        jobs.push(new_job(id, item, server_id, target_server_id, verify));
    }
    let ids: Vec<u64> = jobs.iter().map(|j| j.id).collect();
    let state = app.state::<crate::AppState>();
    // One that is lost can still be in the registry. Of a folder on it only a part was read.
    let open = |session: &str| registry.is_lost(session) == Some(false);
    if let Err(why) = q.add(jobs, cancels, open, |rows| write_rows(&state.db, rows, &[])) {
        persist_jobs(app, &ids);
        return Err(why.into());
    }
    q.generation.fetch_add(1, Ordering::SeqCst);
    drop(q);
    emit_queue(app);
    dispatch(app);
    Ok(())
}

/// The saved-server id of each item's session and, for a server copy, of its
/// target session - what [`enqueue`] stamps on the new jobs. `server_id_of` is
/// the session registry's lookup (a parameter so the mapping is testable).
fn endpoint_server_ids(
    items: &[QueuedItem],
    server_id_of: impl Fn(&str) -> Option<String>,
) -> Vec<(Option<String>, Option<String>)> {
    items
        .iter()
        .map(|item| {
            (
                server_id_of(&item.session_id),
                item.target
                    .as_ref()
                    .and_then(|t| server_id_of(&t.session_id)),
            )
        })
        .collect()
}

/// A freshly queued job for `item`, carrying the saved-server ids its
/// endpoints were looked up as.
fn new_job(
    id: u64,
    item: QueuedItem,
    server_id: Option<String>,
    target_server_id: Option<String>,
    verify: bool,
) -> TransferJob {
    TransferJob {
        id,
        kind: item.kind,
        session_id: item.session_id,
        server_name: item.server_name,
        server_id,
        target_server_id,
        local_path: item.local_path,
        remote_path: item.remote_path,
        size: item.size,
        bytes_done: 0,
        state: JobState::Queued,
        error: None,
        cancel: None,
        pause: None,
        remove: false,
        waits: false,
        finishing: false,
        placed: false,
        source: None,
        started_at: None,
        ended_at: None,
        target_session_id: item.target.as_ref().map(|t| t.session_id.clone()),
        target_server_name: item.target.as_ref().map(|t| t.server_name.clone()),
        target_remote_path: item.target.as_ref().map(|t| t.remote_path.clone()),
        resume: None,
        on_exists: item.on_exists,
        exists: false,
        preserve_ts: item.preserve_ts,
        attempts: 0,
        retry_at: None,
        verify: Some(verify),
        last_persist_at: None,
    }
}

/// Whether `dispatch` may start this job right now: it must be Queued, and
/// if it's mid-backoff from an auto-retry (`retry_at` set by
/// `handle_job_failure`), that instant must have passed. Paused jobs never
/// match - pulling this predicate out as a free function of plain data (no
/// `TransferQueue`/`AppHandle`) makes "dispatch skips a paused job" and "a
/// backoff still counting down is skipped too" unit-testable without a live
/// Tauri app.
fn is_dispatchable(job: &TransferJob, now: std::time::SystemTime) -> bool {
    job.state == JobState::Queued && job.retry_at.is_none_or(|t| t <= now)
}

/// The queued jobs `dispatch` starts now, as indexes: the first ones that fit
/// beside the running ones. Jobs that write one file run one after the other:
/// together they would share a `.part`, and both would find the name free.
fn next_jobs(jobs: &[TransferJob], limit: usize, now: std::time::SystemTime) -> Vec<usize> {
    let running: Vec<&TransferJob> = jobs
        .iter()
        .filter(|j| j.state == JobState::Active)
        .collect();
    let mut writing: HashSet<_> = running.iter().flat_map(|j| j.writes()).collect();
    let capacity = limit.saturating_sub(running.len());
    let mut next = Vec::new();
    for (i, job) in jobs.iter().enumerate() {
        if next.len() >= capacity {
            break;
        }
        if !is_dispatchable(job, now) {
            continue;
        }
        let files = job.writes();
        if !files.iter().any(|file| writing.contains(file)) {
            writing.extend(files);
            next.push(i);
        }
    }
    next
}

/// Queue the jobs that wait for their connection and have it. One that waits for its
/// other server too moves to the session of this one, which the user can end. Whether a job
/// changed.
fn go_on(jobs: &mut [TransferJob], live: &[LiveSession]) -> bool {
    let mut changed = false;
    for j in jobs {
        if !j.waits || j.state != JobState::Paused {
            continue;
        }
        let was = (j.session_id.clone(), j.target_session_id.clone());
        if rebind_job(j, live) == Rebind::Ready {
            queue_again(j);
        }
        changed |= !j.waits || was != (j.session_id.clone(), j.target_session_id.clone());
    }
    changed
}

const NOT_SAVED: &str = "The connection has ended, and this file belongs to a Quick connect that \
     was not saved then. Connect and send it again.";

/// End the jobs that wait for a server that was not saved and that nobody `knows` any more: a
/// lock of the vault forgets it. Their ids.
fn give_up(
    jobs: &mut [TransferJob],
    live: &[LiveSession],
    knows: impl Fn(&str) -> bool,
) -> Vec<u64> {
    let is_gone = |id: &String| {
        crate::quick_connect::is_ephemeral_id(id)
            && !knows(id)
            && !live.iter().any(|s| s.server_id == *id)
    };
    let mut failed = Vec::new();
    let waiting = |j: &&mut TransferJob| j.waits && j.state == JobState::Paused;
    for j in jobs.iter_mut().filter(waiting) {
        let ends = [&j.server_id, &j.target_server_id];
        if ends.into_iter().flatten().any(is_gone) {
            j.settle(JobState::Failed);
            j.error = Some(NOT_SAVED.into());
            failed.push(j.id);
        }
    }
    failed
}

/// Spawn workers for queued jobs while fewer than the limit are active.
/// Cheap to call repeatedly: each call checks state under the lock and only
/// spawns when there is work and capacity. Jobs that wait for their connection are
/// looked at here too ([`go_on`], [`give_up`]), so it is also called when a session begins or
/// ends.
pub fn dispatch<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
    let q = app.state::<TransferQueue>();
    let limit = parallel_limit(app);

    let event;
    let changed;
    let failed;
    let to_start: Vec<(
        u64,
        String,
        JobKind,
        String,
        String,
        u64,
        Option<ServerCopyTarget>,
        Option<ResumeMode>,
        OnExists,
        bool,
        bool,
    )> = {
        let mut guard = q.jobs.lock().unwrap();
        // Read under the lock, under which a session also ends (`session_ended`): one
        // that is over is never taken for a live one.
        let live = live_sessions(app);
        let unsaved = app.state::<crate::quick_connect::EphemeralRegistry>();
        failed = give_up(&mut guard, &live, |id| unsaved.get(id).is_some());
        changed = go_on(&mut guard, &live) || !failed.is_empty();
        let next = next_jobs(&guard, limit, std::time::SystemTime::now());
        let mut started = Vec::new();
        for &i in &next {
            let j = &mut guard[i];
            j.state = JobState::Active;
            j.cancel = Some(Arc::new(AtomicBool::new(false)));
            j.pause = Some(Arc::new(AtomicBool::new(false)));
            j.finishing = false;
            j.started_at = Some(std::time::SystemTime::now());
            let target = match (
                j.target_session_id.clone(),
                j.target_server_name.clone(),
                j.target_remote_path.clone(),
            ) {
                (Some(sid), Some(name), Some(path)) => Some(ServerCopyTarget {
                    session_id: sid,
                    server_name: name,
                    remote_path: path,
                }),
                _ => None,
            };
            started.push((
                j.id,
                j.session_id.clone(),
                j.kind,
                j.local_path.clone(),
                j.remote_path.clone(),
                j.size,
                target,
                j.resume,
                j.on_exists,
                j.preserve_ts.unwrap_or(false),
                j.verify.unwrap_or(false),
            ));
        }
        event = q.event(next.iter().map(|&i| &guard[i]), None);
        started
    };

    if changed {
        emit_queue(app);
    }
    if !failed.is_empty() {
        persist_jobs(app, &failed);
    }
    if to_start.is_empty() {
        return;
    }
    let gen = q.generation.load(Ordering::SeqCst);
    drop(q);

    // Without it the page had them waiting until their first progress.
    tell(app, event);
    persist_jobs(app, &to_start.iter().map(|job| job.0).collect::<Vec<_>>());

    for (
        id,
        session_id,
        kind,
        local,
        remote,
        size,
        target,
        resume,
        on_exists,
        preserve_ts,
        verify,
    ) in to_start
    {
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            run_job(
                app,
                gen,
                id,
                session_id,
                kind,
                local,
                remote,
                size,
                target,
                resume,
                on_exists,
                preserve_ts,
                verify,
            )
            .await;
        });
    }
}

/// How often it is looked whether a worker has to stop, or whether its session is over.
const LOOK_AGAIN: std::time::Duration = std::time::Duration::from_millis(100);

/// Wait until a running job has to stop ([`TransferJob::must_stop`]).
async fn stopped<R: tauri::Runtime>(app: &tauri::AppHandle<R>, job_id: u64) {
    let q = app.state::<TransferQueue>();
    let must_stop = |j: &TransferJob| j.id == job_id && j.must_stop();
    while !q.jobs.lock().unwrap().iter().any(must_stop) {
        tokio::time::sleep(LOOK_AGAIN).await;
    }
}

/// Whether the connection of one of the sessions is gone. Then it returns when that
/// session is over: before, nobody has said what becomes of its jobs ([`session_ended`]).
async fn connection_gone<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    sessions: &[String],
) -> bool {
    let registry = app.state::<Arc<SessionRegistry>>();
    if sessions
        .iter()
        .all(|id| registry.is_lost(id) == Some(false))
    {
        return false;
    }
    while sessions.iter().all(|id| registry.is_lost(id).is_some()) {
        tokio::time::sleep(LOOK_AGAIN).await;
    }
    true
}

/// Ask the SSH session actor for a fresh SFTP channel (browse session stays
/// untouched - each transfer gets its own channel over the same connection).
pub(crate) async fn open_transfer_channel<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    session_id: &str,
) -> Result<russh_sftp::client::SftpSession, String> {
    let registry = app.state::<Arc<SessionRegistry>>();
    let tx = registry
        .file_tx(session_id)
        .ok_or_else(|| "Session closed.".to_string())?;
    let (reply, rx) = tokio::sync::oneshot::channel();
    let _ = tx.send(reply); // refused or dropped, it is the same
    let Ok(opened) = rx.await else {
        // The session is over. In a moment `session_ended` says what becomes of its jobs,
        // and until then this one would count as failed.
        while registry.is_lost(session_id).is_some() {
            tokio::time::sleep(LOOK_AGAIN).await;
        }
        return Err("Session closed before channel opened.".into());
    };
    opened.map_err(|e| format!("channel open failed: {e}"))
}

/// Chunked copy with progress + cancellation. Returns bytes copied.
/// `max_read` clamps each read (downloads pass the remaining file size) so
/// the final read never crosses EOF - some SFTP servers answer such reads
/// with SSH_FX_FAILURE instead of a short read, which would fail the whole
/// transfer on the last chunk. When the remote size is unknown, callers pass
/// `Some(u64::MAX)`: an effectively unclamped stream that still survives the
/// "unknown size treated as 0 → silent empty file" failure mode.
/// `progress_offset` is added to the copied count when reporting job
/// progress, so a multi-leg transfer can show its overall position (0 for
/// plain uploads/downloads).
///
/// Also the single choke point for the global bandwidth throttle: every job
/// kind's every leg calls this to move bytes, so pacing here (via
/// `TransferQueue::throttle_bandwidth`) caps all of them without needing a
/// separate check in each caller.
#[allow(clippy::too_many_arguments)]
async fn copy_with_progress<RT, R, W>(
    app: &tauri::AppHandle<RT>,
    job_id: u64,
    reader: &mut R,
    writer: &mut W,
    cancel: Arc<AtomicBool>,
    pause: Arc<AtomicBool>,
    max_read: Option<u64>,
    progress_offset: u64,
) -> Result<u64, String>
where
    RT: tauri::Runtime,
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    copy_chunks(
        reader,
        writer,
        &cancel,
        &pause,
        max_read,
        progress_offset,
        |position, speed| update_progress(app, job_id, position, Some(speed)),
        |bytes| async move {
            // Global bandwidth pacing: a no-op (no lock taken) when unlimited.
            app.state::<TransferQueue>().throttle_bandwidth(bytes).await
        },
    )
    .await
}

/// The copy loop behind [`copy_with_progress`], with everything that needs a
/// Tauri app (progress events, the shared bandwidth bucket) passed in as
/// closures so the loop itself - clamping, pause/cancel, short-copy detection -
/// can be unit-tested against in-memory readers and writers.
///
/// `on_progress(position, bytes_per_sec)` fires about every 200 ms, and once more at
/// the end when there was a report before, with the job-relative position
/// (`progress_offset` + bytes copied here);
/// `throttle(bytes)` is awaited after every chunk.
#[allow(clippy::too_many_arguments)]
async fn copy_chunks<R, W, P, T, TF>(
    reader: &mut R,
    writer: &mut W,
    cancel: &AtomicBool,
    pause: &AtomicBool,
    max_read: Option<u64>,
    progress_offset: u64,
    mut on_progress: P,
    throttle: T,
) -> Result<u64, String>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
    P: FnMut(u64, f64),
    T: Fn(u64) -> TF,
    TF: std::future::Future<Output = ()>,
{
    use tokio::io::AsyncReadExt;
    // Unwrap russh-sftp read failures the same way download_to does, so a bare
    // server SSH_FX_FAILURE surfaces as a truthful single-layer message in the
    // queue row instead of the doubled "Failure: Failure". The helper prefixes
    // "download failed: ", which reads oddly on upload/write legs, so strip it.
    // Include the byte position so a failure reports the offset/len that the
    // server rejected (a read crossing EOF fails on some sftp bridges).
    let read_err = |e: std::io::Error, off: u64, len: usize| {
        let inner = crate::commands::sftp::describe_download_read_error(e)
            .to_string()
            .trim_start_matches("download failed: ")
            .to_string();
        format!("{inner} (at offset {off}, len {len})")
    };
    let write_err = |e: std::io::Error| format!("write failed: {e}");
    let mut buf = vec![0u8; CHUNK];
    let mut done: u64 = 0;
    let mut last_emit = std::time::Instant::now();
    let mut last_bytes: u64 = 0;
    let mut speed: f64 = 0.0;
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Err(CANCELLED_SENTINEL.into());
        }
        // Checked at the same chunk boundary as cancel, right before the
        // next read: an Active job's `.part` (or partial ServerCopy leg) is
        // left exactly where it stands, never truncated or rewound.
        if pause.load(Ordering::SeqCst) {
            return Err(PAUSED_SENTINEL.into());
        }
        if let Some(max) = max_read {
            if done >= max {
                break;
            }
        }
        let want = match max_read {
            Some(max) => ((max - done) as usize).min(buf.len()),
            None => buf.len(),
        };
        // saturating: an unknown-size leg 2 passes `u64::MAX` as its offset.
        let off = progress_offset.saturating_add(done);
        let n = reader
            .read(&mut buf[..want])
            .await
            .map_err(|e| read_err(e, off, want))?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n]).await.map_err(write_err)?;
        done += n as u64;

        throttle(n as u64).await;

        let now = std::time::Instant::now();
        if last_emit.elapsed().as_millis() >= 200 {
            let dt = now.duration_since(last_emit).as_secs_f64();
            if dt > 0.0 {
                speed = (done - last_bytes) as f64 / dt;
            }
            on_progress(progress_offset.saturating_add(done), speed);
            last_emit = now;
            last_bytes = done;
        }
    }
    // The bytes since the last report: a page that has them all can say that the copy
    // is checked now. One that was too quick for any report needs none.
    if last_bytes > 0 && done > last_bytes {
        on_progress(progress_offset.saturating_add(done), speed);
    }
    writer.flush().await.map_err(write_err)?;
    // Not shut down here: for a russh-sftp File that sends the CLOSE, and an
    // upload first sets its `.part`'s attributes through the handle
    // (`keep_attributes`). The callers close it. A second CLOSE is answered
    // with a failure (pinned by `sftp::testkit`'s double-close test).
    // Short-copy detection (A7-18): hitting EOF before `max_read` bytes means
    // the source ended early - a remote file truncated or rotated mid-download,
    // a server answering an early EOF, a local file that shrank during an
    // upload. This used to return `Ok(done)` and the callers went on to rename
    // the `.part` into place and finish the job as Done with a short file and
    // no warning. Checked AFTER the flush so what did arrive is on disk and a
    // later Resume can continue from it; `u64::MAX` is the "size unknown"
    // sentinel, where reading until EOF is the only option.
    if let Some(expected) = max_read {
        if expected != u64::MAX && done < expected {
            return Err(incomplete_transfer_error(done, expected));
        }
    }
    Ok(done)
}

/// How often a job's `bytes_done` is written to the `transfer_queue` table.
/// Progress ticks fire every ~200ms (see `copy_with_progress`); persisting
/// every one would be a DB write several times a second per active transfer
/// for no real benefit - a crash between two persisted points just costs a
/// few more seconds of re-transfer on the next resume.
const PROGRESS_PERSIST_INTERVAL: std::time::Duration = std::time::Duration::from_secs(3);

fn update_progress<RT: tauri::Runtime>(
    app: &tauri::AppHandle<RT>,
    job_id: u64,
    bytes_done: u64,
    speed: Option<f64>,
) {
    let q = app.state::<TransferQueue>();
    let (event, due) = {
        let mut guard = q.jobs.lock().unwrap();
        match guard.iter_mut().find(|j| j.id == job_id) {
            Some(j) => {
                j.bytes_done = bytes_done;
                let now = std::time::Instant::now();
                let due = j
                    .last_persist_at
                    .is_none_or(|t| now.duration_since(t) >= PROGRESS_PERSIST_INTERVAL);
                if due {
                    j.last_persist_at = Some(now);
                }
                (Some(q.event(std::slice::from_ref(j), speed)), due)
            }
            None => (None, false),
        }
    };
    drop(q);
    if let Some(event) = event {
        tell(app, event);
    }
    if due {
        persist_jobs(app, &[job_id]);
    }
}

/// Set a job's resting state - a terminal one (Done/Failed/Cancelled) or the
/// Paused suspension - and emit it. Also used for Paused because pausing
/// frees the job's concurrency slot exactly like a terminal state does; the
/// `state == Done` special case below is the only place the two are treated
/// differently.
fn finish_job<RT: tauri::Runtime>(
    app: &tauri::AppHandle<RT>,
    job_id: u64,
    state: JobState,
    error: Option<String>,
) {
    let q = app.state::<TransferQueue>();
    let event = {
        let mut guard = q.jobs.lock().unwrap();
        match guard.iter_mut().find(|j| j.id == job_id) {
            Some(j) => {
                let state = j.end_state(state);
                j.settle(state);
                j.error = error;
                if state == JobState::Done {
                    // Completed bytes = the job's full progress total. For a
                    // ServerCopy that is 2× the source size (both legs done) -
                    // normalizing to `size` here left every finished Send-to
                    // row at a half-filled bar.
                    // A skipped file moved nothing.
                    j.bytes_done = if j.error.as_deref().is_some_and(is_skip_note) {
                        0
                    } else {
                        j.progress_total()
                    };
                }
                Some(q.event(std::slice::from_ref(j), None))
            }
            None => None,
        }
    };
    drop(q);
    if let Some(event) = event {
        tell(app, event);
        change_jobs(app, Some(&[job_id]), remove_stopped);
        persist_jobs(app, &[job_id]);
    }
    // Something finished (or paused) - try to start the next queued job.
    dispatch(app);
}

/// Deletes a staged temp file when dropped (best-effort). Guarantees the
/// staging file never outlives the job: success, failure, cancel, and
/// worker panic all drop the guard, so the file is removed on every exit
/// path (FileZilla removes the temp file once the transfer is cleared).
struct StageGuard(std::path::PathBuf);

/// Core setstat: push `secs` as mtime (and atime) onto a remote path.
/// Tolerant - some servers refuse SETSTAT, which must never fail a
/// completed transfer.
async fn set_remote_mtime(sftp: &russh_sftp::client::SftpSession, dest_remote: &str, secs: u32) {
    let mut attrs = russh_sftp::protocol::FileAttributes::default();
    attrs.mtime = Some(secs);
    attrs.atime = Some(secs);
    match sftp.set_metadata(dest_remote, attrs).await {
        Ok(()) => log::info!("[sshspan-sftp] preserved mtime {secs} on {dest_remote}"),
        Err(e) => log::warn!(
            "[sshspan-sftp] setstat mtime on {dest_remote} refused ({e}) - \
             some servers disallow SETSTAT; timestamps not preserved"
        ),
    }
}

/// Preserve-timestamps helper (FileZilla "Preserve timestamps of transferred
/// files"): after the data has landed on the remote end, stat the LOCAL
/// source file's mtime and push it onto the remote destination via setstat.
async fn apply_preserved_mtime(
    sftp: &russh_sftp::client::SftpSession,
    source_local: &std::path::Path,
    dest_remote: &str,
) {
    let mtime = tokio::fs::metadata(source_local)
        .await
        .and_then(|md| md.modified())
        .and_then(|t| {
            t.duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as u32)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        });
    match mtime {
        Ok(secs) => set_remote_mtime(sftp, dest_remote, secs).await,
        Err(e) => log::warn!(
            "[sshspan-sftp] could not read source mtime {}: {e} - timestamps not preserved",
            source_local.display()
        ),
    }
}

/// The remote mtime worth stamping onto a downloaded file: `None` when the
/// server did not send one, and also for `0`, which servers that fill in
/// "dummy" attributes send for "unknown" - stamping 1970 onto a file would be
/// worse than leaving its fresh timestamp.
fn preservable_mtime(remote_mtime: Option<u32>) -> Option<u32> {
    remote_mtime.filter(|&secs| secs != 0)
}

/// Set a finished local file's modification time to `secs` (Unix seconds) -
/// the download half of "preserve timestamps". `File::set_modified` is stable
/// and portable (Windows `SetFileTime`, Unix `futimens`), which is what the
/// old "std has no portable mtime setter" note got wrong. The file is opened
/// for write (Windows needs write access for `SetFileTime`) but not truncated.
fn set_local_mtime(path: &std::path::Path, secs: u32) -> std::io::Result<()> {
    let file = std::fs::OpenOptions::new().write(true).open(path)?;
    file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(u64::from(secs)))
}

impl Drop for StageGuard {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_file(&self.0) {
            if e.kind() != std::io::ErrorKind::NotFound {
                log::warn!(
                    "[sshspan-sftp] could not remove staged copy {}: {e}",
                    self.0.display()
                );
            }
        }
    }
}

/// Diagnostic/fallback helper: perform the same size-clamped read of
/// `source_remote` into the local staging file, but over an EXISTING SFTP
/// session (the interactive browse channel) instead of a fresh channel.
/// Used by `run_server_copy` to distinguish "fresh channel read is refused"
/// from "the read pattern itself fails on this server".
#[allow(clippy::too_many_arguments)]
async fn read_via_session<RT: tauri::Runtime>(
    app: &tauri::AppHandle<RT>,
    job_id: u64,
    sftp: &russh_sftp::client::SftpSession,
    source_remote: &str,
    stage: &std::path::Path,
    size: u64,
    cancel: Arc<AtomicBool>,
    pause: Arc<AtomicBool>,
) -> Result<(), String> {
    let mut rf = sftp
        .open(source_remote)
        .await
        .map_err(|e| crate::commands::sftp::sftp_error_detail(e))?;
    // Truncate the staging file (the failed fresh-channel attempt may have
    // left a partial write) before re-reading into it.
    let mut lf = crate::sftp::create_transfer_file(std::path::Path::new(stage))
        .await
        .map_err(|e| format!("local recreate failed: {e}"))?;
    copy_with_progress(app, job_id, &mut rf, &mut lf, cancel, pause, Some(size), 0).await?;
    lf.flush()
        .await
        .map_err(|e| format!("local flush failed: {e}"))?;
    drop(lf);
    if let Err(e) = rf.close().await {
        log::warn!("[sshspan-sftp] interactive close after copy of {source_remote}: {e}");
    }
    Ok(())
}

/// [`arrived`] for a server copy, with its source as `md` says, and with `verify` also
/// [`same_content`].
async fn copy_arrived(
    source: &russh_sftp::client::SftpSession,
    source_remote: &str,
    md: &russh_sftp::protocol::FileAttributes,
    sftp: &russh_sftp::client::SftpSession,
    target: &ServerCopyTarget,
    verify: bool,
    cancel: &AtomicBool,
) -> bool {
    let (Some(size), Ok(mut file)) = (md.size, source.open(source_remote).await) else {
        return false;
    };
    let there = &target.remote_path;
    let hash = async {
        crate::commands::sftp::remote_sha256(source, source_remote, Some(cancel))
            .await
            .map_err(|e| e.0)
    };
    arrived(sftp, there, &mut file, size).await
        && (!verify || same_content(sftp, there, hash, cancel).await)
}

/// Run one server-to-server copy: fresh-channel download from the source
/// session into a temp staging file, then fresh-channel upload to the target
/// session. Never touches the interactive SftpRegistry sessions - both legs
/// get their own channel over the respective SSH connections, exactly like
/// plain queue downloads/uploads (that is what makes this path work on
/// servers whose interactive channel fails reads with SSH_FX_FAILURE).
/// The target leg stages into `<target>.sshspan-part` and renames on success.
#[allow(clippy::too_many_arguments)]
async fn run_server_copy<RT: tauri::Runtime>(
    app: &tauri::AppHandle<RT>,
    job_id: u64,
    source_session: &str,
    source_remote: &str,
    target: &ServerCopyTarget,
    cancel: Arc<AtomicBool>,
    pause: Arc<AtomicBool>,
    resume: Option<ResumeMode>,
    on_exists: OnExists,
    preserve_ts: bool,
    verify: bool,
) -> Result<Option<String>, Stop> {
    let open_source = || async {
        let sftp = open_transfer_channel(app, source_session)
            .await
            .map_err(|e| {
                log::error!("[sshspan-sftp] sendto leg1 channel open: {e}");
                format!("source channel: {e}")
            })?;
        let md = sftp.metadata(source_remote).await.map_err(|e| {
            let d = crate::commands::sftp::sftp_error_detail(e);
            log::error!("[sshspan-sftp] sendto leg1 stat {source_remote}: {d}");
            format!("source stat: {d}")
        })?;
        Ok::<_, String>((sftp, md))
    };
    // The destination first, before the source is copied to this computer. Only a
    // rule needs to know the source for that, and the look for a copy that has arrived.
    let placed = app.state::<TransferQueue>().placed(job_id);
    let judged = match placed || on_exists.rule().is_some() {
        true => Some(open_source().await?),
        false => None,
    };
    let dest = {
        let source = judged.as_ref().map(|(_, md)| SizeTime::of_remote(md));
        let source = source.unwrap_or_default();
        let sftp = open_transfer_channel(app, &target.session_id)
            .await
            .map_err(|e| format!("target channel: {e}"))?;
        // Before the look at what is there, as for an upload.
        if let Some((from, md)) = judged.as_ref().filter(|_| placed) {
            let version = Version::of_remote(md);
            let (_, placed) = app.state::<TransferQueue>().begin(job_id, version, resume);
            if placed && copy_arrived(from, source_remote, md, &sftp, target, verify, &cancel).await
            {
                return Ok(None);
            }
        }
        match remote_target(&sftp, &target.remote_path, on_exists, source).await? {
            Some(dest) => dest,
            None => {
                let note = left_alone_remote(&sftp, &target.remote_path, on_exists, resume).await?;
                return Ok(Some(note));
            }
        }
    };
    if dest.old.is_none() {
        answer_used_up(app, job_id);
    }
    let file_name = source_remote.rsplit('/').next().unwrap_or("file");
    // Staged copy lives in the same 0700 temp dir + unpredictable-name
    // convention as edit/"Send to" staging (see sftp::staged_file_name).
    let stage = crate::sftp::edit_temp_dir().join(format!(
        "sendto-{}",
        crate::sftp::staged_file_name(file_name)
    ));
    // Drop guard: removed on success, failure, cancel, and panic alike.
    let _guard = StageGuard(stage.clone());

    // Stat first (same order as download_to): the size clamp below relies on
    // it, and a readable error here beats a failed first read.
    let (sftp, md) = match judged {
        Some(source) => source,
        None => open_source().await?,
    };
    let version = Version::of_remote(&md);
    let (resume, _) = app.state::<TransferQueue>().begin(job_id, version, resume);
    let size = md.size;
    // Single-file Send-to jobs are enqueued with size 0 ("stat'd by the
    // worker") - write the stat'd size back into the job record so the queue
    // row gets a real progress denominator (the worker's own clamp below
    // needs it too).
    if let Some(real) = size {
        let q = app.state::<TransferQueue>();
        let mut guard = q.jobs.lock().unwrap();
        if let Some(j) = guard.iter_mut().find(|j| j.id == job_id) {
            if j.size == 0 {
                j.size = real;
            }
        }
        drop(guard);
    }
    // Unknown remote size must never mean "0-byte file": clamp to an
    // effectively unbounded stream so the copy reads until a real short read
    // (the EOF signal on well-behaved servers).
    let size = size.unwrap_or(u64::MAX);
    let mut rf = sftp.open(source_remote).await.map_err(|e| {
        let d = crate::commands::sftp::sftp_error_detail(e);
        log::error!("[sshspan-sftp] sendto leg1 open {source_remote}: {d}");
        format!("source open: {d}")
    })?;
    let mut lf = tokio::fs::File::create(&stage)
        .await
        .map_err(|e| format!("local create failed: {e}"))?;
    // Size-clamped reads (EOF-crossing read defense), progress = first half.
    let fresh_result = copy_with_progress(
        app,
        job_id,
        &mut rf,
        &mut lf,
        cancel.clone(),
        pause.clone(),
        Some(size),
        0,
    )
    .await;
    if let Err(fresh_err) = fresh_result {
        // Two failures that are not "this server read-blocks fresh channels"
        // (see `leg1_retries_on_interactive_channel`): a user-requested stop,
        // and a source that ENDED EARLY. Clean up and return - the
        // diagnostic/fallback path below exists to tell a read-blocked channel
        // apart from "the read pattern itself is broken", so it must never
        // fire just because the user paused or cancelled mid-read (retrying
        // via the interactive session at that point would ignore the request
        // and keep transferring), nor re-read the whole file only to end early
        // again.
        if !leg1_retries_on_interactive_channel(&fresh_err) {
            let _ = lf.flush().await;
            drop(lf);
            if let Err(e) = rf.close().await {
                log::debug!("[sshspan-sftp] sendto leg1 close after {fresh_err}: {e}");
            }
            drop(sftp);
            // A stop reaches `run_job` as the bare sentinel, which it matches
            // on; a source that ended early is a genuine failure and says so.
            return Err(if is_incomplete_transfer(&fresh_err) {
                log::warn!(
                    "[sshspan-sftp] sendto leg1 source {source_remote} ended early: {fresh_err}"
                );
                format!("source read: {fresh_err} (stat size {size})").into()
            } else {
                fresh_err.into()
            });
        }
        // DIAGNOSTIC + FALLBACK: the fresh transfer channel failed the read.
        // Retry the identical clamped read on the interactive browse session -
        // but only after releasing every resource from the failed attempt, so
        // the retry is an independent test of the channel, not a side effect
        // of a half-open handle or a locked staging file.
        log::error!(
            "[sshspan-sftp] sendto leg1 fresh-channel read failed ({fresh_err}); \
             cleaning up before interactive-channel retry"
        );
        // 1. Flush + drop the local staging file so the retry can recreate it
        //    (Windows refuses a second create on a file still open).
        let _ = lf.flush().await;
        drop(lf);
        // 2. Close the failed fresh remote read handle.
        if let Err(e) = rf.close().await {
            log::warn!("[sshspan-sftp] close of failed fresh handle for {source_remote}: {e}");
        }
        // 3. Drop the fresh channel's SFTP session entirely.
        drop(sftp);

        let interactive = app.state::<crate::sftp::SftpRegistry>().get(source_session);
        match interactive {
            Some(isftp) => {
                match read_via_session(
                    app,
                    job_id,
                    &isftp,
                    source_remote,
                    &stage,
                    size,
                    cancel.clone(),
                    pause.clone(),
                )
                .await
                {
                    Ok(()) => {
                        log::warn!(
                            "[sshspan-sftp] sendto leg1 succeeded via INTERACTIVE browse session \
                             (fresh channel is read-blocked on this server)"
                        );
                        // Fall through to leg 2 with the staged file in place.
                    }
                    Err(ie) if ie == CANCELLED_SENTINEL || ie == PAUSED_SENTINEL => {
                        return Err(ie.into());
                    }
                    Err(ie) => {
                        return Err(Stop::Error(format!(
                            "source read: fresh channel failed ({fresh_err}); \
                             interactive browse channel also failed ({ie}) (stat size {size})"
                        )));
                    }
                }
            }
            None => {
                return Err(Stop::Error(format!(
                    "source read: {fresh_err} (stat size {size}); no interactive browse session to retry on"
                )));
            }
        }
    } else {
        lf.flush()
            .await
            .map_err(|e| format!("local flush failed: {e}"))?;
        drop(lf);
        // Tolerant close, same as download_to: a FAILURE reply to CLOSE after a
        // fully-copied read handle means the data already landed.
        if let Err(e) = rf.close().await {
            log::warn!("[sshspan-sftp] close after copy of {source_remote}: {e}");
        }
        drop(sftp);
    }

    // ── leg 2: upload to the TARGET via a second fresh channel ───────────
    let target_sftp = open_transfer_channel(app, &target.session_id)
        .await
        .map_err(|e| {
            log::error!("[sshspan-sftp] sendto leg2 channel open: {e}");
            format!("target channel: {e}")
        })?;
    let mut lf = tokio::fs::File::open(&stage)
        .await
        .map_err(|e| format!("local open failed: {e}"))?;
    // Stage into `<target>.sshspan-part`; only a fully uploaded file is renamed to
    // the final name, so an interrupted copy leaves a resumable partial
    // rather than a truncated "complete" file on the target. Resume only the
    // TARGET leg (the local staging file above is always rebuilt from scratch
    // by leg 1 - it is removed on every exit path). The same preparation as
    // an upload: the destination's parent folders are made (a folder Send-to
    // expands into nested per-file jobs, and the server does not create
    // missing parents on open), and the `.part` is checked before it is
    // continued or replaced.
    let (tpart, offset) = prepare_upload(&target_sftp, &dest.path, size, resume).await?;
    // Leaves `lf` at the offset the upload goes on from (0 when the `.part`
    // was not this copy's and was replaced).
    let (mut rf, offset) =
        open_upload_part(&target_sftp, &tpart, offset, &mut lf, dest.old.as_ref())
            .await
            .map_err(|d| {
                log::error!("[sshspan-sftp] sendto leg2 open {tpart}: {d}");
                format!("target open: {d}")
            })?;
    part_opened(app, job_id, version);
    // Progress = second half of the overall copy, reported absolutely
    // (leg 1 already covered 0..size; a resumed leg 2 starts at
    // size + already-uploaded prefix).
    copy_with_progress(
        app,
        job_id,
        &mut lf,
        &mut rf,
        cancel.clone(),
        pause.clone(),
        Some(size.saturating_sub(offset)),
        size + offset,
    )
    .await
    .map_err(|e| {
        // A user-requested stop must reach `run_job` as the bare sentinel
        // (see the matching leg-1 guard above) - wrapping it into a
        // "target write: ..." message would hide the pause/cancel from the
        // state-transition match and land the job in Failed instead.
        if e == CANCELLED_SENTINEL || e == PAUSED_SENTINEL {
            return e;
        }
        log::error!(
            "[sshspan-sftp] sendto leg2 write {} (size {size}): {e}",
            tpart
        );
        format!("target write: {e}")
    })?;
    let note = match &dest.old {
        Some(old) => keep_attributes(&rf, old, 0).await,
        None => None,
    };
    // Tolerant close: a FAILURE reply to CLOSE after a fully-written .part
    // (e.g. a server that reports "No such file" for the handle) does not mean
    // the data is missing - leg-1 read-close and download_to already treat this
    // as benign. Verify the .part actually landed (size matches what we wrote)
    // before trusting it for the rename, so we never rename an empty file.
    if let Err(e) = rf.close().await {
        let expected = size;
        match target_sftp.symlink_metadata(&tpart).await {
            Ok(md) if expected == u64::MAX || md.size == Some(expected) => {
                log::warn!(
                    "[sshspan-sftp] sendto leg2 close of {tpart} failed ({e}) but size matches; proceeding"
                );
            }
            Ok(md) => {
                return Err(Stop::Error(format!(
                    "target close failed ({e}) and staged size {:?} != expected {expected}",
                    md.size
                )));
            }
            Err(se) => {
                return Err(Stop::Error(format!(
                    "target close failed ({e}); staged stat also failed: {se}"
                )));
            }
        }
    }
    // Opt-in verification hashes both remote ends. The source channel was
    // closed after leg 1, so this opens a fresh one purely for the hash.
    let hash = || async {
        let sftp = open_transfer_channel(app, source_session)
            .await
            .map_err(|e| format!("reopening it for verification: {e}"))?;
        crate::commands::sftp::remote_sha256(&sftp, source_remote, Some(cancel.as_ref()))
            .await
            .map_err(|e| e.0)
    };
    let written = (size != u64::MAX).then_some(size);
    let last_step = || app.state::<TransferQueue>().finishing(job_id);
    let source_hash = verify.then(hash);
    app.state::<TransferQueue>().part_complete(job_id);
    let put = finish_remote(
        &target_sftp,
        &tpart,
        &dest,
        written,
        source_hash,
        &cancel,
        last_step,
    )
    .await;
    if let Err(d) = put {
        app.state::<TransferQueue>().part_complete(job_id);
        if !arrived_late(&target_sftp, &dest.path, &mut lf, size, hash(), &cancel).await {
            log::error!("[sshspan-sftp] sendto leg2 {tpart} -> {}: {d}", dest.path);
            return Err(d);
        }
    }
    // Preserve timestamps (after the rename finalizes the destination): stat
    // the STAGED file (its data equals the remote source) and push its mtime
    // onto the target. Best-effort setstat.
    if preserve_ts {
        apply_preserved_mtime(&target_sftp, &stage, &dest.path).await;
    }
    Ok(note)
}

#[allow(clippy::too_many_arguments)]
async fn run_job<RT: tauri::Runtime + 'static>(
    app: tauri::AppHandle<RT>,
    _gen: u64,
    job_id: u64,
    session_id: String,
    kind: JobKind,
    local: String,
    remote: String,
    size: u64,
    target: Option<ServerCopyTarget>,
    resume: Option<ResumeMode>,
    on_exists: OnExists,
    preserve_ts: bool,
    verify: bool,
) {
    let (cancel, pause) = {
        let q = app.state::<TransferQueue>();
        let guard = q.jobs.lock().unwrap();
        match guard.iter().find(|j| j.id == job_id) {
            Some(j) => (j.cancel.clone(), j.pause.clone()),
            None => (None, None),
        }
    };
    let (Some(cancel), Some(pause)) = (cancel, pause) else {
        finish_job(&app, job_id, JobState::Failed, Some("job vanished".into()));
        return;
    };
    // A "Send to" runs on two.
    let mut sessions = vec![session_id.clone()];
    sessions.extend(target.as_ref().map(|t| t.session_id.clone()));

    let mut part = None;
    let work = transfer(
        app.clone(),
        job_id,
        session_id,
        kind,
        local,
        remote,
        target,
        resume,
        on_exists,
        preserve_ts,
        verify,
        cancel,
        pause.clone(),
        &mut part,
    );
    let result = tokio::select! {
        biased;
        result = work => result,
        // The work looks at the flags too, but not while it waits for a server that is
        // silent, and a write waits without a limit.
        () = stopped(&app, job_id) => Err(Stop::Error(PAUSED_SENTINEL.into())),
    };
    // The system can still be writing the last block. The next attempt goes on from the
    // end of the file, so it must not begin before that.
    if let Some(mut file) = part {
        let _ = file.flush().await;
    }

    match result {
        Ok(note) => finish_job(&app, job_id, JobState::Done, note),
        Err(Stop::Error(e)) if e == CANCELLED_SENTINEL => {
            finish_job(&app, job_id, JobState::Cancelled, None)
        }
        Err(Stop::Error(e)) if e == PAUSED_SENTINEL => {
            finish_job(&app, job_id, JobState::Paused, None)
        }
        Err(why) => {
            // Without its connection the file has not failed.
            if connection_gone(&app, &sessions).await {
                pause.store(true, Ordering::SeqCst);
            }
            handle_job_failure(&app, job_id, why)
        }
    }
    let _ = size;
}

/// The work of a job, from the first look at both files to the last step. Dropped where
/// it waits when the job has to stop. `Ok(Some(note))`: finished, with something to say
/// about it. `part`: the file on this computer that a download writes to, until it is
/// complete.
#[allow(clippy::too_many_arguments)]
async fn transfer<RT: tauri::Runtime + 'static>(
    app: tauri::AppHandle<RT>,
    job_id: u64,
    session_id: String,
    kind: JobKind,
    local: String,
    remote: String,
    target: Option<ServerCopyTarget>,
    resume: Option<ResumeMode>,
    on_exists: OnExists,
    preserve_ts: bool,
    verify: bool,
    cancel: Arc<AtomicBool>,
    pause: Arc<AtomicBool>,
    part: &mut Option<tokio::fs::File>,
) -> Result<Option<String>, Stop> {
    let last_step = || app.state::<TransferQueue>().finishing(job_id);
    match (kind, target) {
        (JobKind::ServerCopy, Some(target)) => {
            run_server_copy(
                &app,
                job_id,
                &session_id,
                &remote,
                &target,
                cancel,
                pause,
                resume,
                on_exists,
                preserve_ts,
                verify,
            )
            .await
        }
        (JobKind::ServerCopy, None) => {
            Err(Stop::Error("server copy job is missing its target".into()))
        }
        (kind, _) => {
            async {
                let sftp = open_transfer_channel(&app, &session_id).await?;
                let note = match kind {
                    JobKind::Upload => {
                        let mut lf = tokio::fs::File::open(&local)
                            .await
                            .map_err(|e| format!("local open failed: {e}"))?;
                        let lmd = lf
                            .metadata()
                            .await
                            .map_err(|e| format!("local stat failed: {e}"))?;
                        let lsize = lmd.len();
                        let source = SizeTime::of_local(&lmd);
                        // Preserve timestamps (after the rename finalizes the
                        // destination): the time of the version that was opened
                        // and judged, so a file saved meanwhile is still newer.
                        // Best-effort.
                        let kept = source.secs.and_then(|secs| u32::try_from(secs).ok());
                        let kept = kept.filter(|_| preserve_ts);
                        let version = Version::of_local(&lmd);
                        let (resume, placed) =
                            app.state::<TransferQueue>().begin(job_id, version, resume);
                        let hash = || local_sha256(std::path::Path::new(&local), cancel.clone());
                        // Before the look at what is there: a rule would judge our own file.
                        if placed
                            && arrived(&sftp, &remote, &mut lf, lsize).await
                            && (!verify || same_content(&sftp, &remote, hash(), &cancel).await)
                        {
                            if let Some(secs) = kept {
                                set_remote_mtime(&sftp, &remote, secs).await;
                            }
                            return Ok(None);
                        }
                        let Some(dest) =
                            remote_target(&sftp, &remote, on_exists, source).await?
                        else {
                            let note = left_alone_remote(&sftp, &remote, on_exists, resume).await?;
                            return Ok(Some(note));
                        };
                        if dest.old.is_none() {
                            answer_used_up(&app, job_id);
                        }
                        // Stage into `<remote>.sshspan-part`; the rename to the final
                        // name happens only after a complete upload, so an
                        // interrupted upload leaves a resumable partial (never
                        // a truncated file that looks complete).
                        let (rpart, offset) =
                            prepare_upload(&sftp, &dest.path, lsize, resume).await?;
                        // Leaves `lf` at the offset the upload goes on from
                        // (0 when the `.part` was not this upload's).
                        let old = dest.old.as_ref();
                        let (mut rf, offset) =
                            open_upload_part(&sftp, &rpart, offset, &mut lf, old)
                                .await
                                .map_err(|d| format!("remote open failed: {d}"))?;
                        part_opened(&app, job_id, version);
                        // Report progress absolutely: offset = already-uploaded
                        // prefix that this attempt skips.
                        copy_with_progress(
                            &app,
                            job_id,
                            &mut lf,
                            &mut rf,
                            cancel.clone(),
                            pause.clone(),
                            Some(lsize.saturating_sub(offset)),
                            offset,
                        )
                        .await?;
                        let note = match old {
                            Some(old) => keep_attributes(&rf, old, 0).await,
                            None => None,
                        };
                        // Tolerant close (same rationale as ServerCopy leg-2):
                        // a FAILURE on CLOSE after a fully-written .part does not
                        // mean the data is missing. Verify size before the rename.
                        if let Err(e) = rf.close().await {
                            match sftp.symlink_metadata(&rpart).await {
                                Ok(md) if md.size == Some(lsize) => {
                                    log::warn!(
                                        "[sshspan-sftp] upload close of {rpart} failed ({e}) but size matches; proceeding"
                                    );
                                }
                                Ok(md) => {
                                    return Err(Stop::Error(format!(
                                        "close failed ({e}) and staged size {:?} != expected {lsize}",
                                        md.size
                                    )));
                                }
                                Err(se) => {
                                    return Err(Stop::Error(format!(
                                        "close failed ({e}); staged stat also failed: {se}"
                                    )));
                                }
                            }
                        }
                        let source_hash = verify.then(hash);
                        let written = Some(lsize);
                        app.state::<TransferQueue>().part_complete(job_id);
                        let put = finish_remote(
                            &sftp,
                            &rpart,
                            &dest,
                            written,
                            source_hash,
                            &cancel,
                            last_step,
                        )
                        .await;
                        if let Err(d) = put {
                            app.state::<TransferQueue>().part_complete(job_id);
                            let to = &dest.path;
                            if !arrived_late(&sftp, to, &mut lf, lsize, hash(), &cancel).await {
                                return Err(d);
                            }
                        }
                        if let Some(secs) = kept {
                            set_remote_mtime(&sftp, &dest.path, secs).await;
                        }
                        note
                    }
                    JobKind::Download => {
                        let stat = || async {
                            sftp.metadata(&remote).await.map_err(|e| {
                                format!(
                                    "remote stat failed: {}",
                                    crate::commands::sftp::sftp_error_detail(e)
                                )
                            })
                        };
                        // Only a rule needs to know the source for the look at
                        // what is there.
                        let judged = match on_exists.rule() {
                            Some(_) => Some(stat().await?),
                            None => None,
                        };
                        let source = judged.as_ref().map(SizeTime::of_remote);
                        let source = source.unwrap_or_default();
                        // The write deny-list on the final path, again, before
                        // anything is opened: the job may run long after it
                        // was queued (resumed after a reconnect, restored
                        // after a restart), and nothing may be written into
                        // `~/.ssh`, a Startup folder, a shell rc file or
                        // SSHSpan's own folders (A6-02). Filesystem work, so
                        // on a blocking thread; a check that cannot run
                        // refuses. Then the look at what is there.
                        let target = {
                            let local = local.clone();
                            tokio::task::spawn_blocking(move || {
                                let path = std::path::Path::new(&local);
                                match crate::commands::sftp::local_write_refusal(path) {
                                    Some(why) => Err(format!("{local}: {why}").into()),
                                    None => local_target(&local, on_exists, source),
                                }
                            })
                            .await
                        };
                        let Some(dest) = target.unwrap_or_else(|e| {
                            let why = format!("{local}: the local path could not be checked ({e})");
                            Err(why.into())
                        })?
                        else {
                            return Ok(Some(left_alone_local(&local, on_exists, resume).await));
                        };
                        if dest.old.is_none() {
                            answer_used_up(&app, job_id);
                        }
                        let local = dest.path.clone();
                        // Stat first: the size clamp and resume-alignment
                        // check both rely on it, and the mtime is what
                        // "preserve timestamps" stamps onto the finished file.
                        let remote_md = match judged {
                            Some(md) => md,
                            None => stat().await?,
                        };
                        let version = Version::of_remote(&remote_md);
                        let (resume, _) =
                            app.state::<TransferQueue>().begin(job_id, version, resume);
                        let size = remote_md.size;
                        let remote_mtime = remote_md.mtime;
                        // Unknown remote size must never mean "0-byte file":
                        // clamp to an effectively unbounded stream so the copy
                        // reads until a real short read (the EOF signal on
                        // well-behaved servers). An unknown size also makes
                        // resume alignment unverifiable → start over.
                        let size = size.unwrap_or(u64::MAX);
                        let mut rf = sftp.open(&remote).await.map_err(|e| {
                            format!(
                                "remote open failed: {}",
                                crate::commands::sftp::sftp_error_detail(e)
                            )
                        })?;
                        // Stage into `<local>.sshspan-part` (same directory as the
                        // final file, so the completion rename is atomic on
                        // the same filesystem, never a cross-volume move).
                        let lpart = part_path(&local);
                        let (lf, offset) =
                            open_download_part(&mut rf, &lpart, size, resume).await?;
                        let lf = part.insert(lf);
                        part_opened(&app, job_id, version);
                        // As on the server (`open_upload_part`): the new
                        // content of a private file is private from the start.
                        keep_local_mode(lf, dest.old.as_ref(), 0o600).await;
                        let copied = copy_with_progress(
                            &app,
                            job_id,
                            &mut rf,
                            lf,
                            cancel.clone(),
                            pause.clone(),
                            Some(size.saturating_sub(offset)),
                            offset,
                        )
                        .await?;
                        lf.flush()
                            .await
                            .map_err(|e| format!("local flush failed: {e}"))?;
                        lf.sync_all()
                            .await
                            .map_err(|e| format!("local fsync failed: {e}"))?;
                        let mtime = preservable_mtime(remote_mtime).filter(|_| preserve_ts);
                        let whole = (lpart, offset + copied);
                        finish_download(
                            &sftp, &remote, part, whole, dest, mtime, verify, &cancel, last_step,
                        )
                        .await?;
                        None
                    }
                    JobKind::ServerCopy => unreachable!("handled above"),
                };
                Ok(note)
            }
            .await
        }
    }
}

/// Stream a local file through SHA-256 in the same 256 KiB chunk size as
/// `copy_with_progress`, so verifying even a very large transfer never holds
/// more than one chunk in memory. Checked against `cancel` between chunks so
/// a cancel raised mid-verification doesn't hang shutdown behind hashing a
/// huge file.
async fn local_sha256(path: &std::path::Path, cancel: Arc<AtomicBool>) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncReadExt;
    let mut f = tokio::fs::File::open(path)
        .await
        .map_err(|e| format!("open for hashing failed: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Err(CANCELLED_SENTINEL.into());
        }
        let n = f
            .read(&mut buf)
            .await
            .map_err(|e| format!("read for hashing failed: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Opt-in verification (`setting.sftpVerifyTransfers`): whether the complete
/// `.part` has the SHA-256 of its source. `Err`: one of them could not be read.
fn same_checksum(
    source: Result<String, String>,
    part: Result<String, String>,
) -> Result<bool, String> {
    let source =
        source.map_err(|e| format!("checksum mismatch: could not hash the source: {e}"))?;
    let part = part.map_err(|e| format!("checksum mismatch: could not hash the new copy: {e}"))?;
    if source != part {
        log::warn!("[sshspan-sftp] checksum mismatch: source {source}, new copy {part}");
    }
    Ok(source == part)
}

const CHECKSUM_MISMATCH: &str = "checksum mismatch: the new copy differs from its source, so it \
     was deleted. Nothing was replaced.";

/// Finish an upload, or the second leg of a server copy, whose `.part` is
/// complete. `source_hash` is given when transfers are verified: the `.part` is
/// checked BEFORE the rename, so a bad copy costs only itself and never the
/// file it was to replace. `last_step` is told when that is done: from there on the
/// worker is not stopped any more.
async fn finish_remote(
    sftp: &russh_sftp::client::SftpSession,
    part: &str,
    dest: &RemoteTarget,
    written: Option<u64>,
    source_hash: Option<impl std::future::Future<Output = Result<String, String>>>,
    cancel: &AtomicBool,
    last_step: impl FnOnce(),
) -> Result<(), Stop> {
    if let Some(source_hash) = source_hash {
        let source = source_hash.await;
        let copy = crate::commands::sftp::remote_sha256(sftp, part, Some(cancel)).await;
        if !same_checksum(source, copy.map_err(|e| e.0))? {
            let _ = sftp.remove_file(part).await;
            return Err(Stop::Error(CHECKSUM_MISMATCH.into()));
        }
    }
    last_step();
    put_remote_in_place(sftp, part, dest, written).await
}

/// [`finish_remote`] for a download. `file` is the synced `.part`, which is closed
/// before it is renamed, with its path and the bytes written to it, `mtime` the remote
/// file's time when timestamps are preserved (A7-36).
#[allow(clippy::too_many_arguments)]
async fn finish_download(
    sftp: &russh_sftp::client::SftpSession,
    remote: &str,
    file: &mut Option<tokio::fs::File>,
    (part, written): (String, u64),
    dest: LocalTarget,
    mtime: Option<u32>,
    verify: bool,
    cancel: &Arc<AtomicBool>,
    last_step: impl FnOnce(),
) -> Result<(), Stop> {
    if verify {
        let source = crate::commands::sftp::remote_sha256(sftp, remote, Some(cancel)).await;
        let copy = local_sha256(std::path::Path::new(&part), cancel.clone()).await;
        if !same_checksum(source.map_err(|e| e.0), copy)? {
            *file = None;
            let _ = tokio::fs::remove_file(&part).await;
            return Err(Stop::Error(CHECKSUM_MISMATCH.into()));
        }
    }
    last_step();
    // Stamped before the `.part` gets the permissions of the file it replaces,
    // which can be read-only. Best-effort like the upload side - a refused
    // timestamp must never fail a completed download.
    if let Some(secs) = mtime {
        let path = std::path::PathBuf::from(&part);
        match tokio::task::spawn_blocking(move || set_local_mtime(&path, secs)).await {
            Ok(Ok(())) => log::info!("[sshspan-sftp] preserved mtime {secs} on {part}"),
            Ok(Err(e)) => {
                log::warn!("[sshspan-sftp] could not preserve mtime on {part}: {e}")
            }
            Err(e) => log::warn!("[sshspan-sftp] mtime task for {part} failed: {e}"),
        }
    }
    if let Some(file) = file.take() {
        keep_local_mode(&file, dest.old.as_ref(), 0).await;
    }
    let part = std::path::PathBuf::from(part);
    tokio::task::spawn_blocking(move || put_local_in_place(&part, written, &dest))
        .await
        .unwrap_or_else(|e| Err(format!("final rename failed: {e}").into()))
}

/// Classification of a transfer failure for the auto-retry policy (see
/// [`handle_job_failure`]): whether the exact same operation stands a
/// reasonable chance of succeeding on a fresh attempt (a network blip, a
/// closed pipe, a timeout) versus a structural problem that retrying cannot
/// fix (permission denied, a missing file, a full disk, an unsupported
/// operation). Conservative by design: an error this function doesn't
/// recognize is `Terminal`, so auto-retry can never turn an actionable
/// failure into a silent multi-minute stall in an unattended batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ErrorClass {
    Retryable,
    Terminal,
}

/// Classify a failure by its already-rendered message. Every fallible step
/// in this file reaches its caller as a `String` (the
/// `.map_err(|e| format!(...))` convention used throughout `run_job` /
/// `run_server_copy`), and that rendered text already carries the
/// OS-level/SFTP-protocol wording - `std::io::Error`'s `Display` and
/// `sftp_error_detail`'s output both surface it in the message itself - so
/// matching on the final string here recognizes the same failures a
/// typed-error classification would, without a wider refactor of every
/// fallible call site's return type. Case-insensitive; a message containing
/// both a terminal and a retryable phrase is treated as terminal (the
/// stronger signal to trust when the two disagree).
fn classify_error(msg: &str) -> ErrorClass {
    let m = msg.to_ascii_lowercase();
    const TERMINAL: &[&str] = &[
        "permission denied",
        "access denied",
        "no such file",
        "not found",
        "quota",
        "disk full",
        "no space left",
        "invalid handle",
        "unsupported",
        "not supported",
        "already exists",
        "not a directory",
        "is a directory",
        "checksum mismatch",
        "not replaced: ", // NOT_REPLACED, whatever the file is called
        NO_ANSWER,
    ];
    const RETRYABLE: &[&str] = &[
        "connection reset",
        "connection closed",
        "connection aborted",
        "broken pipe",
        "timed out",
        "timeout",
        "temporarily unavailable",
        "temporary failure",
        "unexpected eof",
        "eof at",
    ];
    if TERMINAL.iter().any(|k| m.contains(k)) {
        return ErrorClass::Terminal;
    }
    if RETRYABLE.iter().any(|k| m.contains(k)) {
        return ErrorClass::Retryable;
    }
    ErrorClass::Terminal
}

/// Auto-retry ceiling: after this many automatic attempts a retryable
/// failure still gives up and lands the job in `Failed` - an unattended
/// batch must eventually surface a real, persistent problem instead of
/// retrying forever.
const MAX_AUTO_RETRIES: u32 = 3;

/// Exponential backoff schedule for auto-retry: the Nth retry (1-based, i.e.
/// the value `attempts` holds right after incrementing) waits `2^N` seconds
/// - 2s, 4s, 8s for N = 1, 2, 3.
fn backoff_delay(attempt: u32) -> std::time::Duration {
    std::time::Duration::from_secs(2u64.saturating_pow(attempt))
}

/// Handle a job failure that is neither a pause nor a cancel: classify it
/// and either schedule an automatic retry with exponential backoff or land
/// the job in `Failed` with the real error, exactly as before auto-retry
/// existed. Mirrors `finish_job`'s lock-compute-then-emit discipline.
///
/// Guards against a race between this failure and a pause/cancel request
/// that arrived while the attempt was in flight: the worker may hit a real
/// I/O error before it next checks the flag, so the CURRENT flag state (not
/// just the sentinel this attempt happened to return) decides whether the
/// job is actually cancelled/paused rather than genuinely failed - auto-retry
/// must never resurrect a job the user just stopped.
fn handle_job_failure<RT: tauri::Runtime>(app: &tauri::AppHandle<RT>, job_id: u64, why: Stop) {
    let q = app.state::<TransferQueue>();
    let error = why.to_string();
    let event = {
        let mut guard = q.jobs.lock().unwrap();
        let Some(j) = guard.iter_mut().find(|j| j.id == job_id) else {
            return;
        };
        if error.contains(CHECKSUM_MISMATCH) {
            j.lose_part(); // it was deleted
        }
        if j.stopping() {
            j.settle(JobState::Cancelled);
            j.error = None;
        } else if j.pausing() {
            j.state = JobState::Paused;
            j.error = None;
        } else {
            let retryable =
                classify_error(&error) == ErrorClass::Retryable && j.attempts < MAX_AUTO_RETRIES;
            if retryable {
                j.attempts += 1;
                let delay = backoff_delay(j.attempts);
                j.state = JobState::Queued;
                j.continue_part();
                j.retry_at = Some(std::time::SystemTime::now() + delay);
                j.error = Some(format!(
                    "{error} - retrying ({}/{MAX_AUTO_RETRIES})",
                    j.attempts
                ));
                j.cancel = None;
                j.pause = None;
                // Nudge the dispatcher once the backoff elapses so an
                // otherwise-idle queue doesn't wait on some unrelated event
                // to notice the job is due. `retry_at` (checked by
                // `is_dispatchable`) remains the actual source of truth, so a
                // missed or early wakeup here can't start the job too soon -
                // worst case it waits for the next incidental `dispatch`
                // call, which a busy queue has plenty of anyway.
                let app2 = app.clone();
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(delay).await;
                    dispatch(&app2);
                });
            } else {
                j.settle(JobState::Failed);
                j.exists = matches!(why, Stop::Taken(_));
                j.error = Some(error);
            }
        }
        q.event(std::slice::from_ref(j), None)
    };
    drop(q);
    tell(app, event);
    change_jobs(app, Some(&[job_id]), remove_stopped);
    persist_jobs(app, &[job_id]);
    // A retry frees no slot (the job stays Queued/counted-not-Active only
    // once dispatched again), but Failed/Cancelled/Paused all do - cheap to
    // call unconditionally, same as `finish_job`.
    dispatch(app);
}

/// Change jobs for the user (see [`TransferQueue::change`]), with one event and one
/// save for all of them.
fn change_jobs<RT: tauri::Runtime>(
    app: &tauri::AppHandle<RT>,
    ids: Option<&[u64]>,
    change: impl FnMut(&mut TransferJob) -> Change,
) {
    let changed = app.state::<TransferQueue>().change(ids, change);
    if !changed.is_empty() {
        emit_queue(app);
        persist_jobs(app, &changed);
    }
}

/// [`change_jobs`] for jobs that are to run again, on the sessions that are live, and
/// start them. The sessions are read with the queue locked. The end of a session and a lock
/// of the vault need that too: they come before, and the job finds no session, or after, and
/// find the job.
fn run_again<RT: tauri::Runtime>(
    app: &tauri::AppHandle<RT>,
    ids: Option<&[u64]>,
    mut change: impl FnMut(&mut TransferJob, &[LiveSession]) -> Change,
) {
    let mut live = None;
    change_jobs(app, ids, |j| {
        change(j, live.get_or_insert_with(|| live_sessions(app)))
    });
    dispatch(app);
}

/// Cancel those of the jobs that are not over. They are listed as cancelled, or with
/// `remove` not any more.
pub fn cancel_jobs<RT: tauri::Runtime>(app: &tauri::AppHandle<RT>, ids: &[u64], remove: bool) {
    change_jobs(app, Some(ids), |j| cancel(j, remove));
}

/// Cancel all jobs that are not over and take them off the list, and end the folders
/// that are still being queued (see [`enqueue_more`]).
pub fn cancel_all<RT: tauri::Runtime>(app: &tauri::AppHandle<RT>) {
    let q = app.state::<TransferQueue>();
    q.cancels.fetch_add(1, Ordering::SeqCst);
    change_jobs(app, None, |j| cancel(j, true));
}

fn cancel(j: &mut TransferJob, remove: bool) -> Change {
    match j.state {
        // Its worker stops (`must_stop`), and then the job ends.
        JobState::Active => {
            if let Some(c) = &j.cancel {
                c.store(true, Ordering::SeqCst);
            }
            j.remove |= remove;
            Change::Made
        }
        // No worker to wind down. Paused matters especially for a job restored from a
        // previous run whose session is gone: resume cannot start it, so without this
        // it could never leave the queue at all.
        JobState::Queued | JobState::Paused if remove => Change::Remove,
        JobState::Queued | JobState::Paused => {
            j.settle(JobState::Cancelled);
            j.error = None; // the note of its retry or its pause
            Change::Made
        }
        JobState::Done | JobState::Failed | JobState::Cancelled => Change::Nothing,
    }
}

/// A job that was removed while it ran leaves the list when it has ended. One that was
/// done before its worker saw that is listed as done.
fn remove_stopped(j: &mut TransferJob) -> Change {
    if j.remove && j.state == JobState::Cancelled {
        Change::Remove
    } else {
        Change::Nothing
    }
}

/// Take those of the jobs that are over off the list. One that was retried since the
/// page looked stays.
pub fn remove_jobs<RT: tauri::Runtime>(app: &tauri::AppHandle<RT>, ids: &[u64]) {
    change_jobs(app, Some(ids), remove_ended);
}

fn remove_ended(j: &mut TransferJob) -> Change {
    match j.state {
        JobState::Done | JobState::Failed | JobState::Cancelled => Change::Remove,
        JobState::Queued | JobState::Active | JobState::Paused => Change::Nothing,
    }
}

/// Failed/Cancelled → Queued. A user-initiated retry is a fresh start for the
/// auto-retry counter too: `attempts` resets to 0 and any pending backoff
/// (`retry_at`) is cleared, distinguishing this from `handle_job_failure`'s
/// automatic re-queue. A job whose session died is first re-pointed at a
/// reconnected session of the same saved server (see [`rebind_job`]); if there
/// is none it stays as it is with a reconnect note, since a retry could only
/// fail again with "Session closed.".
///
/// `on_exists`: the user's answer for a job that was held back because its
/// destination exists. It counts only when the job is really queued again: one
/// that waits for a reconnect asks again. So does a held-back job that is
/// retried without an answer: the choice it has did not cover the file. A rule
/// stays, because it judges the file that is there then.
fn retry_failed(j: &mut TransferJob, live: &[LiveSession], on_exists: Option<OnExists>) {
    if rebind_job(j, live) == Rebind::NeedsReconnect {
        j.error = Some(reconnect_note(j, live, "retry"));
        return;
    }
    j.settle(JobState::Queued);
    j.remove = false;
    j.started_at = None;
    j.error = None;
    let had = if j.exists && j.on_exists.rule().is_none() {
        j.on_exists.once_used()
    } else {
        j.on_exists
    };
    j.exists = false;
    j.on_exists = on_exists.unwrap_or(had);
    // Its own `.part` is continued, so the row keeps its position.
    j.continue_part();
    if j.resume.is_none() {
        j.bytes_done = 0;
    }
    j.cancel = None;
    j.pause = None;
    j.attempts = 0;
    j.retry_at = None;
}

/// Paused → Queued, on a session that is live (see [`queue_again`]). A job whose session
/// died is first re-pointed at a reconnected session of the same saved server
/// (see [`rebind_job`]); if there is none it stays Paused with a reconnect
/// note instead of being started only to fail with "Session closed.".
fn resume_paused(j: &mut TransferJob, live: &[LiveSession]) {
    if rebind_job(j, live) == Rebind::NeedsReconnect {
        j.error = Some(reconnect_note(j, live, "resume"));
        return;
    }
    queue_again(j);
}

/// Paused → Queued, to go on from its own `.part`: the whole point of pausing is that it
/// survives. What failed before that, maybe because the line was dying, does not count.
fn queue_again(j: &mut TransferJob) {
    j.state = JobState::Queued;
    j.waits = false;
    j.error = None;
    j.retry_at = None;
    j.attempts = 0;
    j.continue_part();
}

/// Re-queue failed/cancelled jobs - see [`retry_failed`]. An answer is only for those
/// that were held back: of no other one was the user told which file it replaces.
pub fn retry_jobs<RT: tauri::Runtime>(
    app: &tauri::AppHandle<RT>,
    ids: &[u64],
    on_exists: Option<OnExists>,
) {
    run_again(app, Some(ids), |j, live| retry(j, live, on_exists));
}

fn retry(j: &mut TransferJob, live: &[LiveSession], on_exists: Option<OnExists>) -> Change {
    match j.state {
        JobState::Failed | JobState::Cancelled if j.exists || on_exists.is_none() => {
            retry_failed(j, live, on_exists);
            Change::Made
        }
        _ => Change::Nothing,
    }
}

/// Remove the jobs of one list (and their persisted rows, so a restart's
/// `restore_pending` doesn't resurrect them). The other list stays.
pub fn clear_finished<RT: tauri::Runtime>(app: &tauri::AppHandle<RT>, ended: EndedList) {
    app.state::<TransferQueue>()
        .clear(ended, || persist_clear_finished(app, ended));
    emit_queue(app);
}

// ─── rebinding to reconnected sessions (A7-17) ──────────────────────────────
//
// A job names the SSH SESSION it runs on, and a session id is minted per
// connection. After a drop, most vault locks or an app restart the id is dead for
// good, so a paused/restored job pointing at it could never be resumed even
// after the user reconnected. Each job therefore also carries the id of the
// SAVED SERVER its session belonged to, and resume/retry re-point it at the
// newest live session of that same server.
//
// A job whose session has ended pauses and does not fail ([`session_ended`]). What a
// LOST connection stopped goes on by itself when the server is connected again; after a
// Disconnect, a closed tab or the end of the shell the user has to press Resume. A lock of
// the vault stops no job that has its connection, unless the user has switched that off
// ([`vault_locked`]). A connection that is lost behind the lock is not opened again: its files
// wait for the next connect like all others.

/// A live SSH session as far as rebinding queued transfers is concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LiveSession {
    session_id: String,
    server_id: String,
    started_at_ms: i64,
}

/// Snapshot of the live sessions that the page has, or that a lock has left for files. It is
/// taken with the queue locked: never lock the queue while the registry is locked.
fn live_sessions<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> Vec<LiveSession> {
    app.state::<Arc<SessionRegistry>>()
        .live_server_sessions()
        .into_iter()
        .map(|(session_id, server_id, started_at_ms)| LiveSession {
            session_id,
            server_id,
            started_at_ms,
        })
        .collect()
}

/// Whether a job can reach its server(s) right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rebind {
    /// Every endpoint has a live session (possibly just assigned).
    Ready,
    /// An endpoint's session is gone and no live session of the same saved
    /// server exists (or the job predates `server_id`), so nothing can be
    /// started until the user reconnects.
    NeedsReconnect,
}

/// Where one endpoint of a job should run now: the current session while it is
/// still live, otherwise the NEWEST live session of the same saved server
/// (never another server's - a transfer must not silently move hosts),
/// otherwise nowhere.
fn rebind_endpoint(current: &str, server_id: Option<&str>, live: &[LiveSession]) -> Option<String> {
    if live.iter().any(|s| s.session_id == current) {
        return Some(current.to_string());
    }
    let server_id = server_id?;
    live.iter()
        .filter(|s| s.server_id == server_id)
        .max_by_key(|s| s.started_at_ms)
        .map(|s| s.session_id.clone())
}

/// Point `job` at live sessions (see [`rebind_endpoint`]; a ServerCopy has two
/// endpoints and needs both). Each endpoint moves by itself: a job that waits for its other
/// server must hear when the user ends this one ([`stop_jobs`]).
fn rebind_job(job: &mut TransferJob, live: &[LiveSession]) -> Rebind {
    let mut found = Rebind::Ready;
    let mut rebind = |session: &mut String, server_id: Option<&str>| {
        let now = rebind_endpoint(session, server_id, live);
        match now {
            Some(now) => *session = now,
            None => found = Rebind::NeedsReconnect,
        }
    };
    rebind(&mut job.session_id, job.server_id.as_deref());
    if let Some(target) = &mut job.target_session_id {
        rebind(target, job.target_server_id.as_deref());
    }
    found
}

/// The note a paused/failed job carries while it waits for a server to come
/// back; `then` finishes the sentence ("resume", "retry"). It names the servers that are
/// not connected, after [`rebind_job`] has looked for them.
fn reconnect_note(j: &TransferJob, live: &[LiveSession], then: &str) -> String {
    let source = Some((&j.session_id, &j.server_name));
    let target = j
        .target_session_id
        .as_ref()
        .zip(j.target_server_name.as_ref());
    let mut names: Vec<_> = [source, target]
        .into_iter()
        .flatten()
        .filter(|(session, _)| !live.iter().any(|s| s.session_id == **session))
        .map(|(_, name)| format!("\"{name}\""))
        .collect();
    names.dedup();
    format!("Reconnect to {} to {then}.", names.join(" and "))
}

/// A session has ended: take it out of the registry and pause its running and waiting
/// jobs. When its connection was `lost` they go on by themselves as soon as the server
/// is connected, here also in another tab. After every other end they are for the user
/// to resume, and so are those that waited for the connection until now. If the user ends the
/// last tab of a server so, what a lock of the vault has left open there ends too: he has no
/// tab for those files.
///
/// The rows are not saved: whatever they say, a restart brings these jobs back as paused.
pub fn session_ended<RT: tauri::Runtime>(app: &tauri::AppHandle<RT>, session_id: &str, lost: bool) {
    let changed = {
        let q = app.state::<TransferQueue>();
        let mut jobs = q.jobs.lock().unwrap();
        let registry = app.state::<Arc<SessionRegistry>>();
        let mut end = |id: &str| {
            let changed = stop_jobs(&mut jobs, id, lost);
            // After that: a worker that misses its session raises its own pause flag, and the
            // job would look as if the user had paused it.
            crate::ssh_client::session_disconnect(&registry, id);
            changed
        };
        let server = registry.server_of_tab(session_id);
        let mut changed = end(session_id);
        if let Some(server) = server.filter(|_| !lost && !locked(app)) {
            for id in registry.left_behind(&server) {
                changed |= end(&id);
            }
        }
        changed
    };
    if changed {
        emit_queue(app);
    }
    dispatch(app);
}

/// See [`session_ended`]. Whether that changed a job.
fn stop_jobs(jobs: &mut [TransferJob], session_id: &str, lost: bool) -> bool {
    let mut changed = false;
    for j in jobs {
        if !j.sessions().any(|id| id == session_id) {
            continue;
        }
        let stopped = match (j.state, &j.pause) {
            // Its worker puts it to rest. One that the user has paused stays paused.
            (JobState::Active, Some(flag)) => !flag.swap(true, Ordering::SeqCst),
            (JobState::Queued, _) => {
                j.state = JobState::Paused;
                j.retry_at = None;
                j.error = None;
                true
            }
            (JobState::Paused, _) => false,
            _ => continue,
        };
        let waits = lost && (stopped || j.waits);
        changed |= stopped || waits != j.waits;
        j.waits = waits;
    }
    changed
}

/// The page ends a session: a Disconnect, or a tab that is closed. After a lock of the vault
/// it closes all tabs. That says nothing about the files: those of a connection that the lock
/// has left go on, and those that wait for one still wait. A tab can have lost its own
/// connection before: then only the page knows its `server`.
pub fn tab_closed<RT: tauri::Runtime>(
    app: &tauri::AppHandle<RT>,
    session_id: &str,
    server: Option<&str>,
) {
    let registry = app.state::<Arc<SessionRegistry>>();
    // In this order: a connection can break in between.
    let is_kept = registry.is_files_only(session_id);
    let is_gone = registry.is_lost(session_id).is_none();
    if is_kept || is_gone && locked(app) {
        return;
    }
    session_ended(app, session_id, false);
    if is_gone {
        for id in server.map_or_else(Vec::new, |server| registry.left_behind(server)) {
            session_ended(app, &id, false);
        }
    }
}

/// The vault locks, and every session ends. The connections that files need stay for them
/// until [`vault_locked`]. A folder that is still being read for the list counts as a file.
pub fn end_sessions<RT: tauri::Runtime>(app: &tauri::AppHandle<RT>) {
    let q = app.state::<TransferQueue>();
    // So no file is queued meanwhile on a session that ends.
    let jobs = q.jobs.lock().unwrap();
    app.state::<Arc<SessionRegistry>>()
        .lock(|id| q.needs(&jobs, id));
}

/// The vault is locked. With `go_on` the files go on over the connections that
/// [`end_sessions`] has left. Without it these end too, and all files pause. What the audit
/// log says about it.
pub fn vault_locked<RT: tauri::Runtime>(app: &tauri::AppHandle<RT>, go_on: bool) -> String {
    let registry = app.state::<Arc<SessionRegistry>>();
    if !go_on {
        registry.kill_all();
        pause_all(app);
        return String::new();
    }
    let (connections, files) = (registry.files_only(), app.state::<TransferQueue>().left());
    dispatch(app); // it knows now which files cannot go on any more (`give_up`)
    let stay = if connections == 1 { " stays" } else { "s stay" };
    let many = if files == 1 { "" } else { "s" };
    match connections {
        0 => String::new(),
        n => format!("{n} connection{stay} open for {files} file{many}"),
    }
}

/// A connection that a lock has left open asks this once a second: does a file still need it?
/// If not, it is out of the registry in the same moment, and no file can be queued on it. A
/// session with a shell gets a no and stays there: [`session_ended`] has yet to be told.
pub fn still_needed<RT: tauri::Runtime>(app: &tauri::AppHandle<RT>, session_id: &str) -> bool {
    let q = app.state::<TransferQueue>();
    let jobs = q.jobs.lock().unwrap();
    app.state::<Arc<SessionRegistry>>()
        .still_files_only(session_id, || q.needs(&jobs, session_id))
}

/// Pause jobs, or all. Of an Active job only the flag is raised here: its worker stops
/// ([`TransferJob::must_stop`]), leaving its `.part` (or partial ServerCopy leg) exactly
/// where it stood, and `run_job` finalizes the state to `Paused`. A Queued job
/// (including one sitting out an auto-retry backoff) has no worker to observe a flag,
/// so it is paused immediately. One that waits for its connection does not go on by
/// itself any more. Any other state (Done/Failed/Cancelled/already Paused) is left
/// untouched.
pub fn pause_jobs<RT: tauri::Runtime>(app: &tauri::AppHandle<RT>, ids: Option<&[u64]>) {
    change_jobs(app, ids, pause);
}

fn pause(j: &mut TransferJob) -> Change {
    let waited = std::mem::take(&mut j.waits);
    match j.state {
        JobState::Active => {
            if let Some(p) = &j.pause {
                p.store(true, Ordering::SeqCst);
            }
            Change::Nothing
        }
        JobState::Queued => {
            j.state = JobState::Paused;
            j.retry_at = None;
            Change::Made
        }
        JobState::Paused if waited => Change::Made,
        _ => Change::Nothing,
    }
}

/// Pause every job, and those that are being added (see [`TransferQueue::add`]). So does a
/// lock of the vault that stops the files, and every exit: nothing goes on by itself then.
pub fn pause_all<RT: tauri::Runtime>(app: &tauri::AppHandle<RT>) {
    let q = app.state::<TransferQueue>();
    q.pauses.fetch_add(1, Ordering::SeqCst);
    pause_jobs(app, None);
}

/// Resume paused jobs, or all: `Paused` → `Queued` (see [`resume_paused`]), then
/// kick the dispatcher. Jobs whose server is not connected stay Paused (with a
/// note), so this is safe to call blindly.
pub fn resume_jobs<RT: tauri::Runtime>(app: &tauri::AppHandle<RT>, ids: Option<&[u64]>) {
    run_again(app, ids, resume);
}

fn resume(j: &mut TransferJob, live: &[LiveSession]) -> Change {
    if j.state != JobState::Paused {
        return Change::Nothing;
    }
    resume_paused(j, live);
    Change::Made
}

/// Rebuild a job from its persisted row as a PAUSED job carrying a "needs
/// reconnect" note - or, when it was held back because its destination exists,
/// as that same failed job with its reason. Pure (no app needed) so the row ↔ job mapping - above all
/// that the saved-server ids survive, which is what makes the job resumable
/// after a reconnect - is unit-testable. `Err` says why a row cannot be
/// restored.
fn job_from_row(row: crate::db::QueueJobRow) -> Result<TransferJob, String> {
    let Some(kind) = JobKind::from_db_str(&row.kind) else {
        return Err(format!("has unknown kind {:?}", row.kind));
    };
    let held = row.state == HELD_STATE;
    let (state, error) = if held {
        (JobState::Failed, row.error)
    } else {
        let note = format!(
            "Session closed before restart - reconnect to \"{}\" and resume.",
            row.server_name
        );
        (JobState::Paused, Some(note))
    };
    let first_leg = match kind {
        JobKind::ServerCopy => row.size,
        _ => 0,
    };
    Ok(TransferJob {
        id: row.id.max(0) as u64,
        kind,
        session_id: row.session_id,
        server_name: row.server_name,
        server_id: row.server_id,
        local_path: row.local_path,
        remote_path: row.remote_path,
        size: row.size.max(0) as u64,
        bytes_done: row.bytes_done.max(0) as u64,
        state,
        error,
        cancel: None,
        pause: None,
        remove: false,
        waits: false,
        finishing: false,
        placed: false,
        source: None,
        started_at: None,
        ended_at: None,
        target_session_id: row.target_session_id,
        target_server_name: row.target_server_name,
        target_server_id: row.target_server_id,
        target_remote_path: row.target_remote_path,
        // A row of an older version can leave out that the job had opened a `.part`.
        // Its bytes say so: those after the first leg, for a "Send to".
        resume: match row.resume.as_deref() {
            Some(word) => Some(ResumeMode::from_db_str(word)),
            None => (row.bytes_done > first_leg).then_some(ResumeMode::Overwrite),
        },
        // Rows of older versions have none, and their "overwrite" only meant
        // that nobody had looked: nothing is replaced until the user says so.
        on_exists: row
            .on_exists
            .as_deref()
            .and_then(OnExists::parse)
            .unwrap_or_default(),
        exists: held,
        preserve_ts: row.preserve_ts,
        attempts: row.attempts.max(0) as u32,
        retry_at: None,
        verify: row.verify,
        last_persist_at: None,
    })
}

/// When the rows of two jobs say that they have the same `.part`, it is not known whose it
/// is, and both start over. The save that takes it from one of them ([`part_opened`]) can
/// have failed.
fn share_no_part(jobs: &mut [TransferJob]) {
    let has = |j: &TransferJob| j.resume.is_some().then(|| j.writes()[1].clone());
    let mut seen = HashSet::new();
    let of_two: HashSet<_> = jobs
        .iter()
        .filter_map(has)
        .filter(|part| !seen.insert(part.clone()))
        .collect();
    for j in jobs {
        if has(j).is_some_and(|part| of_two.contains(&part)) {
            j.lose_part();
        }
    }
}

/// Reload jobs left `Queued`/`Active`/`Paused` from a previous run and bring
/// them back as `Paused` - never auto-started - and the held-back ones as they
/// were. The previous run's SSH
/// sessions no longer exist (a new run has fresh, differently-numbered
/// ones), so silently reconnecting and resuming writes at startup would
/// surprise a user who never asked for it; surfacing the job as Paused with
/// an explicit "needs reconnect" error lets them resume it deliberately
/// ([`resume_jobs`]) once they've reopened the right connection, which
/// then re-points the job at that new session by its persisted saved-server id
/// (see `rebind_job`). Returns the number of jobs restored.
///
/// Must be called once at startup, AFTER both `AppState` (the DB) and
/// `TransferQueue` are managed - see lib.rs's `setup()`. Also seeds the
/// shared bandwidth cap from `setting.sftpMaxBps`: `TransferQueue::new()`
/// runs before the DB exists, so this is the first opportunity to read it.
pub fn restore_pending<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> usize {
    app.state::<TransferQueue>()
        .rate_bps
        .store(rate_limit_bps(app), Ordering::SeqCst);

    let rows = match app.state::<crate::AppState>().db.list_pending_queue_jobs() {
        Ok(rows) => rows,
        Err(e) => {
            log::warn!("[sshspan-sftp] queue restore: list failed: {e}");
            return 0;
        }
    };
    if rows.is_empty() {
        return 0;
    }

    let q = app.state::<TransferQueue>();
    let mut restored = Vec::new();
    {
        let mut guard = q.jobs.lock().unwrap();
        let mut max_id = q.next_id.load(Ordering::SeqCst);
        for row in rows {
            let id = row.id.max(0) as u64;
            max_id = max_id.max(id + 1);
            let job = match job_from_row(row) {
                Ok(job) => job,
                Err(why) => {
                    log::warn!("[sshspan-sftp] queue restore: job {id} {why}, skipping");
                    continue;
                }
            };
            restored.push(id);
            guard.push(job);
        }
        share_no_part(&mut guard);
        q.next_id.store(max_id, Ordering::SeqCst);
    }
    drop(q);

    // Normalize the persisted rows to the restored Paused state/error so
    // a second restart doesn't need to re-derive it.
    persist_jobs(app, &restored);
    if !restored.is_empty() {
        emit_queue(app);
    }
    restored.len()
}

/// For the folder tests in `commands::sftp`.
#[cfg(all(test, unix))]
pub(crate) use tests::{download_file, upload_file};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn part_path_appends_suffix_in_same_directory() {
        assert_eq!(part_path("/srv/x/file.bin"), "/srv/x/file.bin.sshspan-part");
        assert_eq!(
            part_path(r"C:\Users\a\doc.txt"),
            r"C:\Users\a\doc.txt.sshspan-part"
        );
        assert_eq!(part_path("/tmp/a.part"), "/tmp/a.part.sshspan-part");
    }

    /// A user's own `<name>.part` - a browser's, or an SSHSpan leftover from
    /// before the suffix named the app - is not the staging file of `<name>`: it
    /// is not read, renamed or deleted, whether a transfer starts fresh or
    /// continues. A folder that holds both arrives complete.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_users_own_part_file_is_never_touched() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        for resume in [ResumeMode::Overwrite, ResumeMode::Resume] {
            // A real prefix of the upload, so a resume would have continued it.
            fx.write("/d/a.part", b"012");
            let offset = upload_via_part(&sftp, "/d/a", b"0123456789", resume).await;
            assert_eq!(offset, Ok(0), "{resume:?}");
            assert_eq!(fx.read("/d/a"), b"0123456789");
            assert_eq!(fx.read("/d/a.part"), b"012", "{resume:?}");
        }
        for (name, bytes) in [("/up/a", b"new"), ("/up/a.part", b"own")] {
            upload(&sftp, name, bytes, OnExists::Ask).await.unwrap();
        }
        assert_eq!(fx.read("/up/a"), b"new");
        assert_eq!(fx.read("/up/a.part"), b"own");

        let dir = scratch();
        for (name, bytes) in [("a.part", b"own"), ("a", b"new")] {
            download(&dir.join(name), bytes, OnExists::Ask)
                .await
                .unwrap();
        }
        assert_eq!(std::fs::read(dir.join("a")).unwrap(), b"new");
        assert_eq!(std::fs::read(dir.join("a.part")).unwrap(), b"own");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn alignment_allows_no_part_longer_than_the_source() {
        // Missing/empty partial → fresh start.
        assert_eq!(part_alignment(0, 500), Ok(0));
        // Prefix → resume at that offset. A whole one lacks only the rename.
        assert_eq!(part_alignment(300, 500), Ok(300));
        assert_eq!(part_alignment(500, 500), Ok(500));
        // Larger partial → stale, must fall back to Overwrite.
        assert!(part_alignment(700, 500).is_err());
        // Unknown total (the u64::MAX sentinel) is unverifiable → Overwrite.
        assert!(part_alignment(300, u64::MAX).is_err());
    }

    // ── the order of the `sftp-queue` events ─────────────────────────────────

    /// What the page shows after `events` arrived in this order: of each job the
    /// state with the highest number, unless a newer whole list is without it
    /// (`queueEventJobs` in app.js).
    fn shown<'a>(
        events: impl IntoIterator<Item = &'a QueueEvent>,
    ) -> std::collections::BTreeMap<u64, serde_json::Value> {
        let mut page = std::collections::BTreeMap::new();
        let mut list = 0;
        for event in events {
            if event.all {
                list = list.max(event.seq);
            }
            for job in &event.jobs {
                let id = job["id"].as_u64().unwrap();
                if !matches!(page.get(&id), Some((seq, _)) if event.seq < *seq) {
                    page.insert(id, (event.seq, job.clone()));
                }
            }
            page.retain(|_, (seq, _)| *seq >= list);
        }
        page.into_iter().map(|(id, (_, job))| (id, job)).collect()
    }

    /// A thread can be held up between its look at the jobs and the send, so that
    /// what it saw arrives after a newer event. The page then showed a finished
    /// file as running until the next event, which may never come.
    #[test]
    fn an_event_that_arrives_late_does_not_undo_a_newer_one() {
        let q = TransferQueue::new();
        q.jobs
            .lock()
            .unwrap()
            .extend([test_job(1, JobState::Active), test_job(2, JobState::Queued)]);
        let (send, page) = std::sync::mpsc::channel();
        let late = send.clone();
        let (looked, sent) = (std::sync::Barrier::new(2), std::sync::Barrier::new(2));
        std::thread::scope(|s| {
            // `emit_queue`, held up before the send.
            s.spawn(|| {
                let event = q.list_event();
                looked.wait();
                sent.wait();
                late.send(event).unwrap();
            });
            // `finish_job` of job 1 meanwhile.
            s.spawn(|| {
                looked.wait();
                let event = {
                    let mut jobs = q.jobs.lock().unwrap();
                    jobs[0].state = JobState::Done;
                    q.event(&jobs[..1], None)
                };
                send.send(event).unwrap();
                sent.wait();
            });
        });
        let arrived: Vec<_> = page.try_iter().collect();
        assert_eq!(
            arrived.iter().map(|e| e.jobs.len()).collect::<Vec<_>>(),
            [1, 2]
        );
        let page = shown(&arrived);
        assert_eq!(page[&1]["state"], "done", "the newest state of job 1");
        assert_eq!(page[&2]["state"], "queued", "the only one of job 2");
    }

    /// The same for events of many threads that arrive in the worst order, the
    /// newest first.
    #[test]
    fn the_page_ends_with_the_newest_state_in_any_order() {
        let q = TransferQueue::new();
        let jobs = (0..4).map(|id| test_job(id, JobState::Active));
        q.jobs.lock().unwrap().extend(jobs);
        let events = Mutex::new(Vec::new());
        std::thread::scope(|s| {
            for thread in 0..4 {
                let (q, events) = (&q, &events);
                s.spawn(move || {
                    for round in 0..100 {
                        let mut jobs = q.jobs.lock().unwrap();
                        let i = (thread + round) % 4;
                        jobs[i].bytes_done += 1;
                        let event = match round % 10 {
                            0 => {
                                drop(jobs);
                                q.list_event()
                            }
                            _ => q.event(&jobs[i..=i], Some(1.0)),
                        };
                        events.lock().unwrap().push(event);
                    }
                });
            }
        });
        let mut events = events.into_inner().unwrap();
        events.reverse();
        let bytes: Vec<u64> = shown(&events)
            .values()
            .map(|job| job["bytesDone"].as_u64().unwrap())
            .collect();
        assert_eq!(bytes, [100; 4]);
    }

    /// "Clear finished" removes jobs while others end. In whatever order the events
    /// arrive, the page ends with the jobs that are left: a cleared one neither
    /// stays as it was before its end nor comes back with a list from before.
    #[test]
    fn a_cleared_job_is_gone_in_any_order() {
        let q = TransferQueue::new();
        q.jobs
            .lock()
            .unwrap()
            .extend((1..4).map(|id| test_job(id, JobState::Active)));
        let ends = |i: usize| {
            let mut jobs = q.jobs.lock().unwrap();
            jobs[i].state = JobState::Failed;
            q.event(&jobs[i..=i], None)
        };
        let mut events = vec![q.list_event(), ends(0), q.list_event()];
        q.jobs
            .lock()
            .unwrap()
            .retain(|j| j.state != JobState::Failed);
        events.extend([q.list_event(), ends(1)]);
        // Every order of the five.
        for mut n in 0..120 {
            let mut left: Vec<_> = events.iter().collect();
            let mut order = Vec::new();
            while !left.is_empty() {
                order.push(left.remove(n % left.len()));
                n /= left.len() + 1;
            }
            let page = shown(order.iter().copied());
            let page: Vec<_> = page.iter().map(|(id, job)| (*id, &job["state"])).collect();
            let seqs: Vec<_> = order.iter().map(|e| e.seq).collect();
            assert_eq!(
                page,
                [(2, &"active".into()), (3, &"failed".into())],
                "{seqs:?}"
            );
        }
    }

    /// Every place that sends the event sends a numbered one. A job that ends sends
    /// its own, made with the change: in a list that is taken later, a job that was
    /// cleared meanwhile is missing, and with 20,000 jobs a list has 7 MB.
    #[test]
    fn every_queue_event_has_a_number() {
        let source = include_str!("queue.rs");
        let code = source.split("\nmod tests {").next().unwrap();
        let count = |text: &str| code.matches(text).count();
        assert_eq!(
            count("\"sftp-queue\""),
            1,
            "nothing sends one past the lock"
        );
        assert_eq!(count(".emit(\"sftp-queue\", event)"), 1);
        assert_eq!(
            count("    tell("),
            6,
            "list, start, lost partial file, progress, end and failure of a job"
        );
        assert_eq!(count("q.event(std::slice::from_ref(j), "), 3);
        assert_eq!(count("= q.list_event();"), 1);
        // The start is told as it was made too, before the list is free again.
        let start = code.split("pub fn dispatch<").nth(1).unwrap();
        let start = start.split("if to_start.is_empty()").next().unwrap();
        assert!(start.contains("event = q.event(next.iter().map(|&i| &guard[i]), None);"));
        for end in ["fn finish_job", "fn handle_job_failure"] {
            let body = code.split(end).nth(1).unwrap();
            let body = body.split("\n}\n").next().unwrap();
            assert!(
                body.contains("q.event(std::slice::from_ref(j), None)"),
                "{end}"
            );
            assert!(!body.contains("emit_queue("), "{end}");
        }
    }

    /// The first row of a job is saved before a worker can see the job. Saved after,
    /// it could replace the row of a job that has ended meanwhile: after a restart
    /// that one was listed as paused, and Resume did it again.
    #[test]
    fn a_new_job_is_saved_before_it_can_run() {
        let q = TransferQueue::new();
        let listed = || {
            q.jobs
                .lock()
                .unwrap()
                .iter()
                .map(|j| (j.id, j.state))
                .collect::<Vec<_>>()
        };
        let new = |ids: [u64; 2]| ids.map(|id| test_job(id, JobState::Queued)).to_vec();
        let mut saved = Vec::new();
        let save = |rows: &[crate::db::QueueJobRow]| {
            assert_eq!(listed(), [], "they could run already");
            saved.extend(rows.iter().map(|row| (row.id, row.state.clone())));
        };
        q.add(new([1, 2]), 0, |_| true, save).unwrap();
        assert_eq!(saved, [(1, "queued".into()), (2, "queued".into())]);
        let queued = [(1, JobState::Queued), (2, JobState::Queued)];
        assert_eq!(listed(), queued);
        // "Pause all" and a lock that stops the files mean the new ones too.
        let pause = |_: &[_]| {
            q.pauses.fetch_add(1, Ordering::SeqCst);
        };
        q.add(new([3, 4]), 0, |_| true, pause).unwrap();
        assert_eq!(listed()[..2], queued);
        assert_eq!(
            listed()[2..],
            [(3, JobState::Paused), (4, JobState::Paused)]
        );
        let source = include_str!("queue.rs");
        let code = source.split("\nmod tests {").next().unwrap();
        assert_eq!(
            code.matches("q.add(jobs, cancels, open, |rows| write_rows(&state.db, rows, &[]))")
                .count(),
            1
        );
        let pause_all = code.split("pub fn pause_all<").nth(1).unwrap();
        let pause_all = pause_all.split("\n}\n").next().unwrap();
        assert!(pause_all.contains("q.pauses.fetch_add(1, Ordering::SeqCst);"));
    }

    /// "Cancel all" while a folder is still being queued: neither the files that are
    /// being saved then nor those found later get into the list, or come back after a
    /// restart. What is queued after it is.
    #[test]
    fn cancel_all_ends_what_is_still_being_queued() {
        let (q, db, dir) = saved_queue(1);
        let began = q.cancels.load(Ordering::SeqCst);
        let add = |id, cancels, meanwhile: u64| {
            let save = |rows: &[_]| {
                write_rows(&db, rows, &[]);
                q.cancels.fetch_add(meanwhile, Ordering::SeqCst);
            };
            let job = test_job(id, JobState::Queued);
            q.add(vec![job], cancels, |_| true, save).is_ok()
        };
        assert!(add(2, began, 0));
        assert!(!add(3, began, 1), "cancelled while it was saved");
        assert!(!add(4, began, 0), "found after that");
        assert!(add(5, began + 1, 0), "queued anew");
        q.save(&[3, 4], |rows, gone| write_rows(&db, rows, gone)); // as `enqueue_more` does
        let listed: Vec<_> = q.jobs.lock().unwrap().iter().map(|j| j.id).collect();
        assert_eq!(listed, [1, 2, 5]);
        let ids: Vec<_> = unfinished(&db).iter().map(|row| row.0).collect();
        assert_eq!(ids, [1, 2, 5]);
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
        let source = include_str!("queue.rs");
        let code = source.split("\nmod tests {").next().unwrap();
        // Counted before the list is changed: a file added in between is in it by then.
        assert!(body(code, "pub fn cancel_all<").contains(
            "fetch_add(1, Ordering::SeqCst);\n    change_jobs(app, None, |j| cancel(j, true));"
        ));
        // An upload or a download of folders: counted before they are read.
        let add = body(
            include_str!("../commands/sftp.rs"),
            "pub async fn sftp_queue_add(",
        );
        let at = |text| add.find(text).expect(text);
        assert!(at("let cancels = tfq::cancels(&app);") < at("expand_upload_batch("));
        assert!(at("expand_download_batch(") < at("tfq::enqueue_more(&app, jobs, cancels)"));
        // What a lock of the vault takes away it has before it waits for anything.
        let first_wait = at(".await");
        assert!(at("let _collecting = tfq::collecting(&app, ") < first_wait);
        assert!(at("sftp_from_session(") < first_wait && at(".list()") < first_wait);
    }

    /// The text of the function that begins with `head`.
    fn body<'a>(code: &'a str, head: &str) -> &'a str {
        let from = code.split(head).nth(1).expect(head);
        from.split("\n}\n").next().unwrap()
    }

    /// One call for many jobs is one event and one save. The commands run on a worker
    /// thread: the window does not wait for that save.
    #[test]
    fn a_command_for_many_jobs_sends_one_event_and_saves_once() {
        let source = include_str!("queue.rs");
        let code = source.split("\nmod tests {").next().unwrap();
        let change = body(code, "fn change_jobs<");
        for text in ["emit_queue(app);", "persist_jobs(app, &changed);"] {
            assert_eq!(change.matches(text).count(), 1, "{text}");
        }
        assert!(!change.contains("for "));
        // Outside a loop, which would have them deeper.
        let start =
            "\n    persist_jobs(app, &to_start.iter().map(|job| job.0).collect::<Vec<_>>());";
        assert!(body(code, "pub fn dispatch<").contains(start));
        assert!(
            body(code, "pub fn restore_pending<").contains("\n    persist_jobs(app, &restored);")
        );
        let commands = include_str!("../commands/sftp.rs");
        for name in [
            "cancel",
            "cancel_all",
            "remove",
            "retry",
            "pause",
            "resume",
            "pause_all",
            "resume_all",
            "clear_finished",
        ] {
            let (before, _) = commands
                .split_once(&format!("\npub fn sftp_queue_{name}("))
                .expect(name);
            assert!(before.ends_with("command(async)]"), "{name}");
        }
        assert!(body(commands, "pub fn sftp_queue_cancel(")
            .contains("tfq::cancel_jobs(&app, &job_ids, remove);"));
    }

    // ── the saved rows ───────────────────────────────────────────────────────

    /// A queue with active jobs 1 to `n` and its database, all of them saved.
    fn saved_queue(n: u64) -> (TransferQueue, crate::db::Database, std::path::PathBuf) {
        let dir = scratch();
        let db = crate::db::Database::open_at(dir.join("queue.db")).expect("open test db");
        let q = TransferQueue::new();
        let jobs = (1..=n).map(|id| test_job(id, JobState::Active)).collect();
        q.add(jobs, 0, |_| true, |rows| write_rows(&db, rows, &[]))
            .unwrap();
        (q, db, dir)
    }

    /// What a restart would bring back.
    fn unfinished(db: &crate::db::Database) -> Vec<(i64, String)> {
        let rows = db.list_pending_queue_jobs().unwrap();
        rows.into_iter().map(|row| (row.id, row.state)).collect()
    }

    /// Wait until another thread has its turn at the saved rows. The caller has locked
    /// `jobs`: a thread that needs the list before its turn does not get there.
    fn wait_for_a_turn(q: &TransferQueue) {
        let start = std::time::Instant::now();
        while q.saving.try_lock().is_ok() {
            assert!(start.elapsed().as_secs() < 20, "the list before the turn");
            std::thread::yield_now();
        }
    }

    /// "Resume all" changes many jobs and then saves them. Some end meanwhile. Their last
    /// rows were replaced by what "Resume all" had seen: after a restart they were listed
    /// as paused, and Resume did them again.
    #[test]
    fn a_save_writes_what_the_job_is_now() {
        let (q, db, dir) = saved_queue(2);
        let save = |ids: &[u64]| q.save(ids, |rows, gone| write_rows(&db, rows, gone));
        let (looked, ended) = (std::sync::Barrier::new(2), std::sync::Barrier::new(2));
        std::thread::scope(|s| {
            // `resume_all`, held up before its saves.
            s.spawn(|| {
                let mut ids = Vec::new();
                for job in q.jobs.lock().unwrap().iter_mut() {
                    job.state = JobState::Queued;
                    ids.push(job.id);
                }
                looked.wait();
                ended.wait();
                save(&ids);
            });
            // `finish_job` of job 2 meanwhile.
            s.spawn(|| {
                looked.wait();
                q.jobs.lock().unwrap()[1].state = JobState::Done;
                save(&[2]);
                ended.wait();
            });
        });
        assert_eq!(unfinished(&db), [(1, "queued".into())]);
        // No other function reads a row, to write it later.
        let source = include_str!("queue.rs");
        let code = source.split("\nmod tests {").next().unwrap();
        for (text, times) in [
            ("new.iter().map(TransferJob::to_row)", 1),
            ("TransferJob::to_row", 2), // that one, and the one in `save`
            ("to_row(", 1),             // the function
            ("save_queue_jobs(", 1),
        ] {
            assert_eq!(code.matches(text).count(), times, "{text}");
        }
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The job is read when its save has its turn. A row that was read before the wait
    /// would be old when the save of the end goes first.
    #[test]
    fn a_save_reads_the_job_in_its_turn() {
        let q = TransferQueue::new();
        q.jobs.lock().unwrap().push(test_job(1, JobState::Active));
        std::thread::scope(|s| {
            let mut jobs = q.jobs.lock().unwrap();
            s.spawn(|| q.save(&[1], |rows, _| assert_eq!(rows[0].state, "done")));
            wait_for_a_turn(&q);
            jobs[0].state = JobState::Done;
        });
    }

    /// A job can also end after a save has read it and before that is written. The
    /// save of the end then waits for this one.
    #[test]
    fn saves_run_one_after_the_other() {
        let (q, db, dir) = saved_queue(1);
        let ended = std::sync::Barrier::new(2);
        std::thread::scope(|s| {
            q.save(&[1], |rows, gone| {
                s.spawn(|| {
                    q.jobs.lock().unwrap()[0].state = JobState::Done;
                    ended.wait();
                    q.save(&[1], |rows, gone| write_rows(&db, rows, gone));
                });
                ended.wait();
                assert_eq!(rows[0].state, "active");
                assert!(q.saving.try_lock().is_err(), "the newer row can be first");
                assert!(q.jobs.try_lock().is_ok(), "the list waits for the disk");
                write_rows(&db, rows, gone);
            });
        });
        assert_eq!(unfinished(&db), []);
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// "Clear finished" while jobs end. One that has ended but is not saved yet is
    /// still "active" in the table: its row goes with its late save. One that ends
    /// after the look at the list stays in the table too: no job is saved between the
    /// look and the removal of the rows.
    #[test]
    fn a_cleared_job_leaves_no_row_and_the_others_keep_theirs() {
        let (q, db, dir) = saved_queue(3);
        let held_back = |id| {
            let mut jobs = q.jobs.lock().unwrap();
            let job = jobs.iter_mut().find(|j| j.id == id).unwrap();
            (job.state, job.exists) = (JobState::Failed, true);
        };
        held_back(1);
        let delete = || {
            assert_eq!(q.jobs.lock().unwrap().len(), 2);
            held_back(2);
            assert!(q.saving.try_lock().is_err(), "job 2 could be saved now");
            db.delete_queue_jobs_in(EndedList::Failed.saved_states())
                .unwrap();
        };
        std::thread::scope(|s| {
            let _jobs = q.jobs.lock().unwrap();
            s.spawn(|| q.clear(EndedList::Failed, delete));
            wait_for_a_turn(&q);
        });
        q.save(&[1, 2], |rows, gone| write_rows(&db, rows, gone));
        assert_eq!(unfinished(&db), [(2, "held".into()), (3, "active".into())]);
        let source = include_str!("queue.rs");
        let code = source.split("\nmod tests {").next().unwrap();
        for text in [
            ".clear(ended, || persist_clear_finished(app, ended));",
            ".delete_queue_jobs_in(ended.saved_states())",
        ] {
            assert_eq!(code.matches(text).count(), 1, "{text}");
        }
        // The look and the removal are one turn.
        assert_eq!(code.matches("self.alone(").count(), 3, "and `finish_save`");
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The page shows a change before it is saved. A user who quits then has a save that
    /// still runs, and transfers that were removed came back at the next start.
    #[test]
    fn the_exit_waits_for_the_save_that_runs() {
        let q = TransferQueue::new();
        let saved = AtomicBool::new(false);
        let (runs, running) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            s.spawn(|| {
                q.save(&[1], |_, _| {
                    runs.send(()).unwrap();
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    saved.store(true, Ordering::SeqCst);
                })
            });
            running.recv().unwrap();
            q.finish_save();
            assert!(saved.load(Ordering::SeqCst));
        });
        let exit = body(include_str!("../lib.rs"), "fn exit_teardown(");
        let (lock, save) = (exit.find("end_for_exit("), exit.find(".finish_save()"));
        assert!(lock.is_some() && lock < save, "the lock saves too");
    }

    /// "Clear finished" empties one list, in memory and in the table, and leaves the
    /// other. A held-back job is a failed one, and so is a cancelled one.
    #[test]
    fn clearing_one_list_leaves_the_other() {
        use JobState::*;
        let states = [Queued, Active, Paused, Done, Failed, Cancelled, Failed];
        let saved = [
            "queued",
            "active",
            "paused",
            "done",
            "failed",
            "cancelled",
            "held",
        ];
        for (list, left) in [
            (EndedList::Done, [1, 1, 1, 0, 1, 1, 1]),
            (EndedList::Failed, [1, 1, 1, 1, 0, 0, 0]),
        ] {
            let (q, db, dir) = saved_queue(states.len() as u64);
            for (job, state) in q.jobs.lock().unwrap().iter_mut().zip(states) {
                job.settle(state);
                job.exists = job.id == 7;
            }
            let all: Vec<u64> = (1..=7).collect();
            q.save(&all, |rows, gone| write_rows(&db, rows, gone));
            q.clear(list, || {
                db.delete_queue_jobs_in(list.saved_states()).unwrap()
            });
            let listed = |id| q.jobs.lock().unwrap().iter().filter(|j| j.id == id).count();
            assert_eq!([1, 2, 3, 4, 5, 6, 7].map(listed), left, "{list:?}");
            let rows = saved.map(|state| db.count_queue_jobs_in(state) as usize);
            assert_eq!(rows, left, "{list:?} in the table");
            drop(db);
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// Cancel and Remove take ids. Cancel is for jobs that are not over and Remove for
    /// those that are, so one that ends while the page asks is not lost from the list it
    /// has come to.
    #[test]
    fn jobs_are_cancelled_and_removed_by_their_ids() {
        use JobState::*;
        let states = [Queued, Paused, Active, Active, Done, Failed, Queued];
        let picked = [1, 2, 3, 5, 6];
        let run = |change: fn(&mut TransferJob) -> Change| {
            let (q, db, dir) = saved_queue(states.len() as u64);
            let all = q.change(None, |j| {
                j.settle(states[j.id as usize - 1]);
                j.cancel = Some(Arc::default());
                Change::Made
            });
            let save = |ids: &[u64]| q.save(ids, |rows, gone| write_rows(&db, rows, gone));
            save(&all);
            let changed = q.change(Some(&picked), change);
            save(&changed);
            let list = q.jobs.lock().unwrap().clone();
            let left: Vec<_> = list.iter().map(|j| (j.id, j.state)).collect();
            let rows: i64 = ["queued", "active", "paused", "done", "failed", "cancelled"]
                .map(|state| db.count_queue_jobs_in(state))
                .iter()
                .sum();
            assert_eq!(rows, left.len() as i64, "as many rows as jobs");
            let after_a_restart: Vec<_> = unfinished(&db).iter().map(|row| row.0).collect();
            drop(db);
            let _ = std::fs::remove_dir_all(dir);
            (changed, left, after_a_restart)
        };

        let (changed, left, again) = run(|j| cancel(j, false));
        assert_eq!(changed, [1, 2, 3]);
        assert_eq!(left[..3], [(1, Cancelled), (2, Cancelled), (3, Active)]);
        assert_eq!(
            left[3..],
            [(4, Active), (5, Done), (6, Failed), (7, Queued)]
        );
        assert_eq!(
            again,
            [4, 7],
            "3 was cancelled, though its worker still runs"
        );

        let (changed, left, again) = run(|j| cancel(j, true));
        assert_eq!(changed, [1, 2, 3]);
        assert_eq!(
            left[0],
            (3, Active),
            "a running job stays until it has stopped"
        );
        assert_eq!(
            left[1..],
            [(4, Active), (5, Done), (6, Failed), (7, Queued)]
        );
        assert_eq!(again, [4, 7]);

        let (changed, left, again) = run(remove_ended);
        assert_eq!(changed, [5, 6]);
        assert_eq!(
            left.iter().map(|j| j.0).collect::<Vec<_>>(),
            [1, 2, 3, 4, 7]
        );
        assert_eq!(again, [1, 2, 3, 4, 7]);
    }

    /// What becomes of a running job that was cancelled, when its worker is done with it.
    #[test]
    fn a_job_removed_while_it_runs_leaves_with_its_end() {
        use JobState::*;
        let q = TransferQueue::new();
        let running = (1..=4).map(|id| TransferJob {
            cancel: Some(Arc::default()),
            ..test_job(id, Active)
        });
        q.jobs.lock().unwrap().extend(running);
        assert!(q.jobs.lock().unwrap().iter().all(|j| !j.stopping()));
        q.change(Some(&[1, 2]), |j| cancel(j, true));
        q.change(Some(&[3]), |j| cancel(j, false));
        let shown = q.list_event();
        let stopping: Vec<_> = shown.jobs.iter().map(|j| j["stopping"].clone()).collect();
        assert_eq!(stopping, [true, true, true, false]);
        // The log of the page has a line for one that ends with its X, but not for these.
        let removed: Vec<_> = shown.jobs.iter().map(|j| j["removed"].clone()).collect();
        assert_eq!(removed, [true, true, false, false]);
        // The second one had all its bytes before the worker looked.
        for (job, end) in q
            .jobs
            .lock()
            .unwrap()
            .iter_mut()
            .zip([Cancelled, Done, Cancelled])
        {
            job.settle(end);
        }
        assert_eq!(q.change(None, remove_stopped), [1]);
        let list = q.jobs.lock().unwrap();
        let left: Vec<_> = list.iter().map(|j| (j.id, j.state)).collect();
        assert_eq!(left, [(2, Done), (3, Cancelled), (4, Active)]);
        assert!(list.iter().all(|j| !j.stopping()));
        // A Retry that comes before it has left: the X is an X again.
        let mut job = test_job(5, Active);
        cancel(&mut job, true);
        job.settle(Cancelled);
        retry(&mut job, &[live("s1", "server-1", 0)], None);
        job.settle(Active);
        cancel(&mut job, false);
        job.settle(Cancelled);
        assert!(remove_stopped(&mut job) == Change::Nothing);
        // A running job ends in one of two functions.
        let source = include_str!("queue.rs");
        let code = source.split("\nmod tests {").next().unwrap();
        for end in ["fn finish_job", "fn handle_job_failure"] {
            let body = code.split(end).nth(1).unwrap();
            let body = body.split("\n}\n").next().unwrap();
            assert!(
                body.contains("(app, Some(&[job_id]), remove_stopped);"),
                "{end}"
            );
        }
    }

    /// A cancel wins over a pause that the worker had seen just before.
    #[test]
    fn a_job_that_is_cancelled_after_its_pause_ends_as_cancelled() {
        use JobState::*;
        let mut job = test_job(1, Active);
        job.cancel = Some(Arc::default());
        for state in [Paused, Done, Failed] {
            assert_eq!(job.end_state(state), state);
        }
        cancel(&mut job, false);
        assert_eq!(job.end_state(Paused), Cancelled);
        assert_eq!(job.end_state(Done), Done, "it had all its bytes");
        let source = include_str!("queue.rs");
        let code = source.split("\nmod tests {").next().unwrap();
        assert!(body(code, "fn finish_job<").contains("let state = j.end_state(state);"));
    }

    /// Pause, Resume and Retry of a selection change only what they fit. The answer to
    /// "Replace" is only for files that were held back.
    #[test]
    fn pause_resume_and_retry_take_only_the_jobs_that_they_fit() {
        use JobState::*;
        let here = [live("s1", "server-1", 0)];
        let run = |change: &dyn Fn(&mut TransferJob) -> Change| {
            let q = TransferQueue::new();
            let states = [Queued, Active, Paused, Done, Failed, Cancelled, Failed];
            let mut jobs: Vec<_> = (1..).zip(states).map(|(id, s)| test_job(id, s)).collect();
            jobs[1].pause = Some(Arc::default());
            jobs[6].exists = true;
            q.jobs.lock().unwrap().extend(jobs);
            let changed = q.change(None, change);
            let jobs = q.jobs.lock().unwrap().clone();
            (changed, jobs)
        };
        let (changed, jobs) = run(&pause);
        assert_eq!((changed, jobs[0].state), (vec![1], Paused));
        assert!(jobs[1].pause.as_ref().unwrap().load(Ordering::SeqCst));
        let (changed, jobs) = run(&|j| resume(j, &here));
        assert_eq!((changed, jobs[2].state), (vec![3], Queued));
        let (changed, jobs) = run(&|j| retry(j, &here, None));
        assert_eq!(changed, [5, 6, 7]);
        assert!(jobs[4..].iter().all(|j| j.state == Queued));
        let (changed, jobs) = run(&|j| retry(j, &here, Some(OnExists::Overwrite)));
        assert_eq!(changed, [7], "no other one was asked about");
        assert_eq!(jobs[6].on_exists, OnExists::Overwrite);
    }

    /// The page asks for a list by one of two words. Any other is refused before the
    /// command runs.
    #[test]
    fn only_two_lists_can_be_cleared() {
        let list = |word: &str| serde_json::from_value::<EndedList>(word.into()).ok();
        assert_eq!(list("done"), Some(EndedList::Done));
        assert_eq!(list("failed"), Some(EndedList::Failed));
        for word in [
            "",
            "Done",
            "queued",
            "active",
            "paused",
            "cancelled",
            "held",
            "all",
        ] {
            assert_eq!(list(word), None, "{word}");
        }
    }

    /// A job has the time of its end only while it is over: a Retry takes it away.
    #[test]
    fn a_job_has_an_end_only_while_it_is_over() {
        use JobState::*;
        let mut job = test_job(1, Active);
        job.started_at = Some(std::time::SystemTime::now());
        for (state, ended) in [
            (Done, true),
            (Paused, false),
            (Failed, true),
            (Cancelled, true),
        ] {
            job.settle(state);
            let shown = job.snapshot(None);
            assert_eq!(shown["endedAt"].is_u64(), ended, "{state:?}");
            assert!(shown["startedAt"].is_u64(), "{state:?}");
        }
        retry_failed(&mut job, &[live("s1", "server-1", 0)], None);
        let shown = job.snapshot(None);
        assert_eq!(
            (&shown["state"], &shown["startedAt"], &shown["endedAt"]),
            (
                &"queued".into(),
                &serde_json::Value::Null,
                &serde_json::Value::Null
            )
        );
        // Every change to an end goes through `settle`. Here the state is an argument.
        let source = include_str!("queue.rs");
        let code = source.split("\nmod tests {").next().unwrap();
        for state in ["Done", "Failed", "Cancelled"] {
            assert!(
                !code.contains(&format!("state = JobState::{state};")),
                "{state}"
            );
        }
        let body = |name: &str| {
            let rest = code.split(name).nth(1).unwrap();
            rest.split("\n}\n").next().unwrap()
        };
        assert!(body("fn finish_job").contains("j.settle(state);"));
        // Every run begins with a time of its own.
        let start = "j.started_at = Some(std::time::SystemTime::now());";
        assert!(body("pub fn dispatch<").contains(start));
    }

    /// A cancelled job does not keep the note of its last retry or of its pause: the
    /// page shows the note as the reason why it ended.
    #[test]
    fn a_cancelled_job_has_no_old_note() {
        let source = include_str!("queue.rs");
        let code = source.split("\nmod tests {").next().unwrap();
        let after = code.split("j.settle(JobState::Cancelled);").skip(1);
        let left = after.map(|rest| rest.trim_start().starts_with("j.error = None;"));
        assert_eq!(left.collect::<Vec<_>>(), [true, true]);
    }

    /// A save that waits for another one keeps no worker thread from its tasks. With
    /// all of them waiting, the save that runs could wait for one of these tasks: the
    /// database pool gets a connection back in one. Here there is one worker thread.
    #[test]
    fn a_save_that_waits_holds_up_no_other_task() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        let q = Arc::new(TransferQueue::new());
        let (other, (ran, runs)) = (q.clone(), std::sync::mpsc::channel());
        q.save(&[1], |_, _| {
            // Run in this order.
            runtime.spawn(async move { other.save(&[2], |_, _| {}) });
            runtime.spawn(async move { ran.send(()).unwrap() });
            runs.recv_timeout(std::time::Duration::from_secs(20))
                .expect("the worker thread only waits");
        });
    }

    /// The rows of many jobs are one transaction. Each one waits for the disk: 5,000
    /// rows on their own took seconds. SQLite counts the transactions in the file.
    #[test]
    fn many_jobs_are_saved_in_one_transaction() {
        let (q, db, dir) = saved_queue(50);
        let transactions = || {
            let file = std::fs::read(dir.join("queue.db")).unwrap();
            u32::from_be_bytes(file[24..28].try_into().unwrap())
        };
        let save = |ids: &[u64]| q.save(ids, |rows, gone| write_rows(&db, rows, gone));
        let before = transactions();
        // Of every two jobs one is paused, and one leaves the list.
        let changed = q.change(None, |j| {
            j.state = JobState::Paused;
            if j.id % 2 == 0 {
                Change::Remove
            } else {
                Change::Made
            }
        });
        assert_eq!(changed.len(), 50);
        save(&changed);
        assert_eq!(transactions() - before, 1);
        let left: Vec<_> = (1..=50)
            .step_by(2)
            .map(|id| (id, "paused".into()))
            .collect();
        assert_eq!(unfinished(&db), left);
        save(&[1, 3]);
        assert_eq!(transactions() - before, 2);
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    // ── a resumed download ───────────────────────────────────────────────────

    /// Download `remote` to `part` as the leg of a resumed job does, from the
    /// opened source to the last byte. The offset it went on from.
    #[cfg(unix)]
    async fn resume_download(
        sftp: &russh_sftp::client::SftpSession,
        remote: &str,
        part: &std::path::Path,
    ) -> Result<u64, String> {
        let size = sftp.metadata(remote).await.unwrap().size.unwrap();
        let mut rf = sftp.open(remote).await.unwrap();
        let resume = Some(ResumeMode::Resume);
        let (mut lf, offset) =
            open_download_part(&mut rf, part.to_str().unwrap(), size, resume).await?;
        let (cancel, pause) = (AtomicBool::new(false), AtomicBool::new(false));
        copy_chunks(
            &mut rf,
            &mut lf,
            &cancel,
            &pause,
            Some(size - offset),
            offset,
            |_, _| {},
            |_| async {},
        )
        .await?;
        Ok(offset)
    }

    /// `len` bytes that differ from place to place and from seed to seed.
    #[cfg(unix)]
    fn noise(seed: u32, len: usize) -> Vec<u8> {
        (0..len as u32)
            .map(|i| ((i ^ seed).wrapping_mul(2_654_435_761) >> 24) as u8)
            .collect()
    }

    /// A file that was replaced on the server while its download was paused ended
    /// as the start of the old version joined to the end of the new one, and the
    /// row said Done. The last block of the partial file must be the source's.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_resumed_download_never_joins_two_versions() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        let dir = scratch();
        let part = dir.join("a.sshspan-part");
        let block = RESUME_CHECK_BYTES as usize;
        let old = noise(1, 200_000);
        let changed_at = |at: usize| {
            let mut bytes = old.clone();
            bytes[at] ^= 1;
            bytes
        };
        let grown = [&old[..], b"more lines"].concat();
        let longer = noise(2, 300_000);
        for (case, had, source, goes_on) in [
            ("a longer file", 100_000, &longer, false),
            ("unchanged", 100_000, &old, true),
            ("grown", 100_000, &grown, true),
            (
                "the block's first byte",
                100_000,
                &changed_at(100_000 - block),
                false,
            ),
            ("the block's last byte", 100_000, &changed_at(99_999), false),
            ("one block", block, &old, true),
            ("one block of a longer file", block, &longer, false),
            ("less than a block", 10, &old, true),
            ("less than a block of a longer file", 10, &longer, false),
            ("nothing yet", 0, &old, false),
            ("as long as the source", 200_000, &old, true),
            (
                "as long as another source",
                200_000,
                &changed_at(199_999),
                false,
            ),
            ("longer than the source", 200_001, &changed_at(0), false),
        ] {
            fx.write("/a", source);
            std::fs::write(&part, &grown[..had]).unwrap();
            let offset = resume_download(&sftp, "/a", &part).await;
            let expected = if goes_on { had } else { 0 };
            assert_eq!(offset, Ok(expected as u64), "{case}");
            // (`assert!`: a failure must not dump the file.)
            assert!(std::fs::read(&part).unwrap() == *source, "{case}");
        }
        // What the README says about the limit: only an earlier change goes unnoticed.
        fx.write("/a", &changed_at(100_000 - block - 1));
        std::fs::write(&part, &old[..100_000]).unwrap();
        assert_eq!(resume_download(&sftp, "/a", &part).await, Ok(100_000));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Only the compared block and the missing rest cross the wire. The old
    /// read-and-discard loop moved the whole prefix first: resuming a 10 GB
    /// download at 9.9 GB transferred 9.9 GB again before the first new byte.
    #[cfg(unix)]
    #[tokio::test]
    async fn resume_seeks_the_remote_instead_of_rereading_the_prefix() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        let dir = scratch();
        let part = dir.join("big.bin.sshspan-part");
        let data = noise(1, 1_000_000);
        fx.write("/big.bin", &data);
        std::fs::write(&part, &data[..900_000]).unwrap();
        let offset = resume_download(&sftp, "/big.bin", &part).await;
        assert_eq!(offset, Ok(900_000));
        assert!(std::fs::read(&part).unwrap() == data);
        let read = fx.knobs.lock().unwrap().bytes_read;
        assert_eq!(read, RESUME_CHECK_BYTES + 100_000);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A block that the server does not read out starts the download over. A server
    /// that is gone is an error, and the partial file stays for the next attempt.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_unreadable_block_starts_over_and_a_lost_server_does_not() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        let dir = scratch();
        let part = dir.join("a.sshspan-part");
        let source = noise(1, 200_000);
        fx.write("/a", &source);
        let resume = Some(ResumeMode::Resume);
        let path = part.to_str().unwrap();

        std::fs::write(&part, &source[..100_000]).unwrap();
        fx.knobs.lock().unwrap().read_fail_at = Some(1);
        let mut rf = sftp.open("/a").await.unwrap();
        let (mut lf, offset) = open_download_part(&mut rf, path, 200_000, resume)
            .await
            .unwrap();
        assert_eq!(offset, 0);
        // Both sides are at the start.
        fx.knobs.lock().unwrap().read_fail_at = None;
        tokio::io::copy(&mut rf, &mut lf).await.unwrap();
        lf.flush().await.unwrap();
        assert!(std::fs::read(&part).unwrap() == source);

        std::fs::write(&part, &source[..100_000]).unwrap();
        let mut rf = sftp.open("/a").await.unwrap();
        sftp.close().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let gone = open_download_part(&mut rf, path, 200_000, resume).await;
        assert!(gone.is_err(), "went on or started over without a server");
        assert!(std::fs::read(&part).unwrap() == source[..100_000]);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A slow answer is not an unreadable block. The server is there again a moment
    /// later, and the download started over although nothing was wrong with it.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_block_that_is_only_late_does_not_start_over() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        let dir = scratch();
        let part = dir.join("a.sshspan-part");
        let source = noise(1, 200_000);
        fx.write("/a", &source);
        std::fs::write(&part, &source[..100_000]).unwrap();
        sftp.set_timeout(1);
        fx.knobs.lock().unwrap().read_delay = Some(std::time::Duration::from_millis(1500));
        let late = resume_download(&sftp, "/a", &part).await;
        assert!(std::fs::read(&part).unwrap() == source[..100_000]);
        assert_eq!(classify_error(&late.unwrap_err()), ErrorClass::Retryable);
        // The next attempt goes on.
        assert_eq!(resume_download(&sftp, "/a", &part).await, Ok(100_000));
        assert!(std::fs::read(&part).unwrap() == source);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The comparison does not follow a link either: a file that is the start of the
    /// source is not appended to through a link at the partial file's name.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_planted_link_is_not_continued() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        let dir = scratch();
        let (part, victim) = (dir.join("a.sshspan-part"), dir.join("victim"));
        fx.write("/a", b"0123456789");
        std::fs::write(&victim, b"0123").unwrap();
        std::os::unix::fs::symlink("victim", &part).unwrap();
        assert_eq!(resume_download(&sftp, "/a", &part).await, Ok(0));
        assert_eq!(std::fs::read(&victim).unwrap(), b"0123");
        assert!(std::fs::symlink_metadata(&part).unwrap().is_file());
        assert_eq!(std::fs::read(&part).unwrap(), b"0123456789");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Only a job that has opened a partial file may continue or remove the one at
    /// its target. One that was paused in the queue, or that failed before it wrote
    /// anything, took the partial file of another transfer for its own.
    #[test]
    fn only_a_job_that_opened_a_partial_file_owns_it() {
        let live = [live("s1", "server-1", 1)];
        let q = TransferQueue::new();
        q.jobs.lock().unwrap().push(test_job(1, JobState::Paused));
        let again = |q: &TransferQueue, then: fn(&mut TransferJob, &[LiveSession])| {
            let mut jobs = q.jobs.lock().unwrap();
            let mut job = job_from_row(jobs[0].to_row()).unwrap();
            then(&mut job, &live);
            assert_eq!(job.state, JobState::Queued);
            jobs[0] = job;
            jobs[0].resume
        };
        let resumed: fn(&mut TransferJob, &[LiveSession]) = resume_paused;
        let retried: fn(&mut TransferJob, &[LiveSession]) = |j, live| retry_failed(j, live, None);
        // Paused while it waited, or failed at once; with a restart in between.
        assert_eq!(again(&q, resumed), None);
        assert_eq!(again(&q, retried), None);
        let version = |secs| Version {
            size: Some(9),
            time: Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs)),
        };
        q.part_opened(1, version(1));
        // It goes on, by a retry as by a resume, and later attempts do the same.
        assert_eq!(again(&q, retried), Some(ResumeMode::Resume));
        assert_eq!(again(&q, resumed), Some(ResumeMode::Resume));
        q.part_opened(1, version(1));
        assert_eq!(again(&q, retried), Some(ResumeMode::Resume));

        // Rows of older versions: a "resume" goes on, and so does a job that was
        // paused on its first attempt, which only its bytes tell.
        for (kind, word, bytes_done, resume) in [
            (
                JobKind::Download,
                Some("resume"),
                0,
                Some(ResumeMode::Resume),
            ),
            (
                JobKind::Download,
                Some("overwrite"),
                0,
                Some(ResumeMode::Resume),
            ),
            (JobKind::Download, None, 1, Some(ResumeMode::Resume)),
            (JobKind::Download, None, 0, None),
            // The first leg of a "Send to" (100 bytes) is not at its target yet.
            (JobKind::ServerCopy, None, 101, Some(ResumeMode::Resume)),
            (JobKind::ServerCopy, None, 100, None),
        ] {
            let mut row = test_job(2, JobState::Paused).to_row();
            row.kind = kind.as_db_str().into();
            row.resume = word.map(String::from);
            row.bytes_done = bytes_done;
            let mut job = job_from_row(row).unwrap();
            resume_paused(&mut job, &live);
            assert_eq!(job.resume, resume, "{kind:?}, {word:?}, {bytes_done} bytes");
        }

        // The three legs say so, and nothing else sets it on the way.
        let source = include_str!("queue.rs");
        let code = source.split("\nmod tests {").next().unwrap();
        let legs = code.matches("part_opened(app, job_id, version);").count()
            + code.matches("part_opened(&app, job_id, version);").count();
        assert_eq!(legs, 3);
        assert_eq!(code.matches("resume.get_or_insert(").count(), 1);
    }

    // ── replacing a remote file (rename over an existing one) ────────────────

    /// OpenSSH refuses RENAME onto an existing file. The queue's final step
    /// must still replace it - and must say so only when the new content is
    /// really in place.
    #[cfg(unix)]
    #[tokio::test]
    async fn rename_over_replaces_an_existing_file_despite_the_sftp_v3_rule() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/d/final.bin", b"old");
        fx.write("/d/final.bin.sshspan-part", b"new content");

        rename_over(&sftp, "/d/final.bin.sshspan-part", "/d/final.bin", None)
            .await
            .expect("rename over an existing file");

        assert_eq!(fx.read("/d/final.bin"), b"new content");
        assert!(!fx.exists("/d/final.bin.sshspan-part"));
    }

    /// The order of the requests. In one step, where the server can do that: the file is
    /// there all the time. The old way elsewhere, and after any refusal.
    #[cfg(unix)]
    #[tokio::test]
    async fn rename_over_takes_one_step_where_the_server_can() {
        use crate::sftp::testkit::{connect, serve};
        use russh_sftp::protocol::StatusCode;
        let one = "posix-rename /a.sshspan-part /a";
        let (rename, remove) = ("rename /a.sshspan-part /a", "remove /a");
        for (offered, refusal, there, ops) in [
            (true, None, true, vec![one]),
            (true, None, false, vec![one]),
            (false, None, true, vec![rename, remove, rename]),
            (false, None, false, vec![rename]),
            (
                true,
                Some(StatusCode::PermissionDenied),
                true,
                vec![one, rename, remove, rename],
            ),
            (
                true,
                Some(StatusCode::Failure),
                true,
                vec![one, rename, remove, rename],
            ),
            (
                true,
                Some(StatusCode::OpUnsupported),
                false,
                vec![one, rename],
            ),
        ] {
            let (_, fx) = serve().await;
            {
                let mut knobs = fx.knobs.lock().unwrap();
                knobs.posix_rename = offered;
                knobs.posix_rename_status = refusal;
            }
            let sftp = connect(&fx).await;
            fx.write("/a.sshspan-part", b"new");
            if there {
                fx.write("/a", b"old");
            }
            let put = rename_over(&sftp, "/a.sshspan-part", "/a", Some(3)).await;
            assert_eq!(put, Ok(()));
            assert_eq!(fx.ops(), ops, "{offered} {refusal:?} {there}");
            assert_eq!(fx.read("/a"), b"new");
            assert!(!fx.exists("/a.sshspan-part"));
        }
    }

    /// Nothing is ever replaced at a name that was free: only RENAME refuses a file that
    /// has turned up there.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_free_name_is_never_taken_with_posix_rename() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/a.sshspan-part", b"new");
        for on_exists in [OnExists::Ask, OnExists::Overwrite] {
            let dest = remote_target(&sftp, "/a", on_exists, SizeTime::default()).await;
            fx.knobs.lock().unwrap().appears_before_rename = Some(b"theirs".to_vec());
            let dest = dest.unwrap().unwrap();
            let put = put_remote_in_place(&sftp, "/a.sshspan-part", &dest, Some(3)).await;
            assert_eq!(put.unwrap_err().to_string(), target_exists_error("/a"));
            assert_eq!(fx.read("/a"), b"theirs");
            std::fs::remove_file(fx.path("/a")).unwrap();
        }
        assert_eq!(fx.ops(), ["rename /a.sshspan-part /a"; 2]);
    }

    /// The retry deletes the old target, so it must never run when the file
    /// that was supposed to replace it is not there - that would turn one
    /// failed rename into lost data.
    #[cfg(unix)]
    #[tokio::test]
    async fn rename_over_never_deletes_the_target_when_the_source_is_gone() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/d/final.bin", b"precious");

        let err = rename_over(&sftp, "/d/missing.sshspan-part", "/d/final.bin", None)
            .await
            .expect_err("nothing to rename");

        assert!(!err.is_empty());
        assert_eq!(fx.read("/d/final.bin"), b"precious");
        assert!(
            !fx.ops().iter().any(|op| op.starts_with("remove")),
            "target must not be removed: {:?}",
            fx.ops()
        );
    }

    /// A server that refuses every rename refuses the second one too, so the
    /// target must not be deleted for it.
    #[cfg(unix)]
    #[tokio::test]
    async fn rename_over_never_deletes_the_target_when_renames_are_refused() {
        use russh_sftp::protocol::StatusCode;
        for code in [StatusCode::PermissionDenied, StatusCode::OpUnsupported] {
            let (sftp, fx) = crate::sftp::testkit::serve().await;
            fx.write("/d/a", b"old");
            fx.write("/d/a.sshspan-part", b"new");
            fx.knobs.lock().unwrap().posix_rename_status = Some(code);
            fx.knobs.lock().unwrap().rename_status = Some(code);

            rename_over(&sftp, "/d/a.sshspan-part", "/d/a", Some(3))
                .await
                .expect_err("renames are refused");

            assert!(fx.exists("/d/a"), "{code:?}: {:?}", fx.ops());
            assert_eq!(fx.read("/d/a"), b"old");
            assert_eq!(fx.read("/d/a.sshspan-part"), b"new");
        }
    }

    // ── remote parent directories (A7-09) ────────────────────────────────────

    /// A7-09 end to end through the upload preparation: a folder upload
    /// enqueues one job per FILE and never makes the directories, so the first
    /// file of `/up/a/b/` must create the whole chain - the server refuses to
    /// open the `.part` in it otherwise, which is what failed every file of
    /// an uploaded folder with "No such file".
    #[cfg(unix)]
    #[tokio::test]
    async fn upload_preparation_creates_the_missing_remote_directories() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;

        let (rpart, offset) = prepare_upload(&sftp, "/up/a/b/f.bin", 10, Some(ResumeMode::Resume))
            .await
            .unwrap();

        assert_eq!((rpart.as_str(), offset), ("/up/a/b/f.bin.sshspan-part", 0));
        assert!(fx.path("/up/a/b").is_dir());
        // ...and the part file can now actually be opened for writing.
        sftp.open_with_flags(
            &rpart,
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
        )
        .await
        .expect("destination directory exists");
        // Existing directories are left alone: the second job of the same
        // folder must not fail on a mkdir of something that is already there.
        prepare_upload(&sftp, "/up/a/b/g.bin", 10, None)
            .await
            .unwrap();
        assert!(fx.path("/up/a/b").is_dir());
    }

    /// The resume decision made against an earlier attempt's `.part`: it is continued
    /// before the writes that nobody confirmed. One that is longer than the source, or
    /// any non-Resume mode, starts over and clears the stale partial.
    #[cfg(unix)]
    #[tokio::test]
    async fn upload_preparation_resumes_a_matching_part_and_clears_a_stale_one() {
        // As russh-sftp sends them.
        let config = russh_sftp::client::Config::default();
        let on_their_way = config.max_concurrent_writes as u64 * u64::from(config.max_packet_len);
        assert_eq!(on_their_way, UNCONFIRMED);

        let (sftp, fx) = crate::sftp::testkit::serve().await;
        let part = noise(1, AT_WORST + 4);
        let len = part.len() as u64;
        for (total, resume, offset) in [
            (len + 6, ResumeMode::Resume, 4),
            (len, ResumeMode::Resume, 4),
            // The source is now SHORTER than the part: it cannot be a prefix.
            (len - 1, ResumeMode::Resume, 0),
            // Overwrite never resumes, even when the part would fit.
            (len + 6, ResumeMode::Overwrite, 0),
        ] {
            fx.write("/d/f.bin.sshspan-part", &part);
            let begun = prepare_upload(&sftp, "/d/f.bin", total, Some(resume)).await;
            assert_eq!(begun.unwrap().1, offset, "{total} {resume:?}");
            assert_eq!(fx.exists("/d/f.bin.sshspan-part"), offset > 0);
        }
        // Too short to have any confirmed bytes.
        fx.write("/d/f.bin.sshspan-part", &part[..AT_WORST]);
        let begun = prepare_upload(&sftp, "/d/f.bin", len, Some(ResumeMode::Resume)).await;
        assert_eq!(begun.unwrap().1, 0);
        assert!(!fx.exists("/d/f.bin.sshspan-part"));
    }

    /// `ensure_remote_dir` itself, creating outermost first and tolerating
    /// directories that already exist or are created concurrently.
    #[cfg(unix)]
    #[tokio::test]
    async fn ensure_remote_dir_creates_each_level_once_outermost_first() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.mkdir("/srv/up");

        ensure_remote_dir(&sftp, "/srv/up/a/b/file.txt").await;

        assert!(fx.path("/srv/up/a/b").is_dir());
        // Only the missing levels were created, in order.
        assert_eq!(fx.ops(), vec!["mkdir /srv/up/a", "mkdir /srv/up/a/b"]);
        // Idempotent.
        ensure_remote_dir(&sftp, "/srv/up/a/b/other.txt").await;
        assert_eq!(fx.ops().len(), 2);
        // A file in the way stops the walk without panicking.
        fx.write("/srv/blocker", b"x");
        ensure_remote_dir(&sftp, "/srv/blocker/deeper/f.txt").await;
        assert!(!fx.exists("/srv/blocker/deeper"));
    }

    // ── A `.part` someone else planted ──────────────

    /// So many bytes before the end of a partial upload are sent again.
    #[cfg(unix)]
    const AT_WORST: usize = UNCONFIRMED as usize;

    /// Upload `bytes` to `remote` the way the upload leg does (prepare, open,
    /// write, close, rename) and return the `.part` offset it went on from.
    #[cfg(unix)]
    async fn upload_via_part(
        sftp: &russh_sftp::client::SftpSession,
        remote: &str,
        bytes: &[u8],
        resume: ResumeMode,
    ) -> Result<u64, String> {
        use tokio::io::AsyncWriteExt;
        let size = bytes.len() as u64;
        let (rpart, offset) = prepare_upload(sftp, remote, size, Some(resume)).await?;
        let mut local = std::io::Cursor::new(bytes.to_vec());
        let (mut rf, offset) = open_upload_part(sftp, &rpart, offset, &mut local, None).await?;
        assert_eq!(local.position(), offset, "the source is left at the offset");
        rf.write_all(&bytes[offset as usize..])
            .await
            .map_err(|e| e.to_string())?;
        rf.shutdown().await.map_err(|e| e.to_string())?;
        rename_over(sftp, &rpart, remote, Some(size)).await?;
        Ok(offset)
    }

    // ── A destination that already exists ────────────────────────────────────

    /// The upload leg as `run_job` runs it, from the look at the destination
    /// to the rename. `Ok(None)`: skipped; `Ok(Some(note))`: done.
    #[cfg(unix)]
    async fn upload(
        sftp: &russh_sftp::client::SftpSession,
        remote: &str,
        bytes: &[u8],
        on_exists: OnExists,
    ) -> Result<Option<Option<String>>, String> {
        upload_judged(sftp, remote, bytes, on_exists, SizeTime::default()).await
    }

    #[cfg(unix)]
    async fn upload_judged(
        sftp: &russh_sftp::client::SftpSession,
        remote: &str,
        bytes: &[u8],
        on_exists: OnExists,
        source: SizeTime,
    ) -> Result<Option<Option<String>>, String> {
        use tokio::io::AsyncWriteExt;
        let dest = remote_target(sftp, remote, on_exists, source).await;
        let Some(dest) = dest.map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let size = bytes.len() as u64;
        let (part, offset) = prepare_upload(sftp, &dest.path, size, None).await?;
        let mut local = std::io::Cursor::new(bytes.to_vec());
        let old = dest.old.as_ref();
        let (mut rf, _) = open_upload_part(sftp, &part, offset, &mut local, old).await?;
        rf.write_all(bytes).await.map_err(|e| e.to_string())?;
        rf.flush().await.map_err(|e| e.to_string())?;
        let note = match old {
            Some(old) => keep_attributes(&rf, old, 0).await,
            None => None,
        };
        rf.close().await.map_err(|e| e.to_string())?;
        let put = put_remote_in_place(sftp, &part, &dest, Some(size)).await;
        put.map(|()| Some(note)).map_err(|e| e.to_string())
    }

    /// [`upload`] of the file `local`, which a rule compares with the one that
    /// is there, by a job that made the `.part` that is there, if any. The note it ends
    /// with, if any.
    #[cfg(unix)]
    pub(crate) async fn upload_file(
        sftp: &russh_sftp::client::SftpSession,
        local: &std::path::Path,
        remote: &str,
        on_exists: OnExists,
    ) -> Result<Option<String>, String> {
        let source = SizeTime::of_local(&std::fs::metadata(local).unwrap());
        let bytes = std::fs::read(local).unwrap();
        match upload_judged(sftp, remote, &bytes, on_exists, source).await? {
            Some(note) => Ok(note),
            None => {
                let part = crate::commands::sftp::remote_entry(sftp, &part_path(remote)).await?;
                let resume = part.map(|_| ResumeMode::Overwrite);
                let note = left_alone_remote(sftp, remote, on_exists, resume).await;
                note.map(Some).map_err(|e| e.to_string())
            }
        }
    }

    /// [`upload_file`] in the other direction, as the download leg does it.
    #[cfg(unix)]
    pub(crate) async fn download_file(
        sftp: &russh_sftp::client::SftpSession,
        remote: &str,
        local: &std::path::Path,
        on_exists: OnExists,
    ) -> Result<Option<String>, String> {
        use tokio::io::AsyncReadExt;
        let source = SizeTime::of_remote(&sftp.metadata(remote).await.unwrap());
        let mut bytes = Vec::new();
        let mut file = sftp.open(remote).await.unwrap();
        file.read_to_end(&mut bytes).await.unwrap();
        match download_judged(local, &bytes, on_exists, source).await? {
            Some(()) => Ok(None),
            None => {
                let (local, resume) = (local.to_str().unwrap(), Some(ResumeMode::Overwrite));
                Ok(Some(left_alone_local(local, on_exists, resume).await))
            }
        }
    }

    /// Nothing is replaced unless the user chose to: `Ask` that reached the
    /// queue used to behave as Overwrite. Nothing is written or removed.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_existing_remote_file_is_replaced_only_when_the_user_chose_to() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/d/a.txt", b"old");

        let err = upload(&sftp, "/d/a.txt", b"new", OnExists::Ask)
            .await
            .unwrap_err();
        assert!(err.starts_with(NOT_REPLACED), "{err}");
        assert_eq!(
            classify_error(&err),
            ErrorClass::Terminal,
            "never retried by itself"
        );
        assert_eq!(
            upload(&sftp, "/d/a.txt", b"new", OnExists::Skip).await,
            Ok(None)
        );
        assert_eq!(fx.read("/d/a.txt"), b"old");
        assert_eq!(fx.ops(), Vec::<String>::new(), "the server was only asked");

        assert_eq!(
            upload(&sftp, "/d/a.txt", b"new", OnExists::Overwrite).await,
            Ok(Some(None))
        );
        assert_eq!(fx.read("/d/a.txt"), b"new");
        // A free name needs no choice.
        assert_eq!(
            upload(&sftp, "/d/b.txt", b"new", OnExists::Ask).await,
            Ok(Some(None))
        );
        assert_eq!(fx.read("/d/b.txt"), b"new");
    }

    /// The name was free when the upload began and is taken when it ends, on a
    /// server whose RENAME refuses that (OpenSSH) and on one whose RENAME
    /// replaces: the file that turned up stays, the upload stays in `.part`.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_file_that_turns_up_during_the_upload_is_not_replaced() {
        for refuses in [true, false] {
            let (sftp, fx) = crate::sftp::testkit::serve().await;
            fx.mkdir("/d");
            fx.knobs.lock().unwrap().rename_refuses_existing = refuses;
            let dest = remote_target(&sftp, "/d/a", OnExists::Ask, SizeTime::default())
                .await
                .unwrap()
                .unwrap();
            fx.write("/d/a.sshspan-part", b"new");
            if refuses {
                // As late as it gets: between the last look and the RENAME.
                fx.knobs.lock().unwrap().appears_before_rename = Some(b"theirs".to_vec());
            } else {
                fx.write("/d/a", b"theirs");
            }

            let err = put_remote_in_place(&sftp, "/d/a.sshspan-part", &dest, Some(3))
                .await
                .unwrap_err()
                .to_string();

            assert!(err.starts_with(NOT_REPLACED), "{err}");
            assert_eq!(fx.read("/d/a"), b"theirs");
            assert_eq!(
                fx.read("/d/a.sshspan-part"),
                b"new",
                "what was uploaded is kept"
            );
            assert!(
                !fx.ops().iter().any(|op| op.starts_with("remove")),
                "{:?}",
                fx.ops()
            );
        }
    }

    /// The user chose to replace a file, and a link took its place during the
    /// upload: it is held back, and the message says where the link leads.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_link_that_takes_the_files_place_during_the_upload_is_kept() {
        for refuses in [true, false] {
            let (sftp, fx) = crate::sftp::testkit::serve().await;
            fx.knobs.lock().unwrap().rename_refuses_existing = refuses;
            fx.write("/d/a", b"old");
            fx.write("/victim", b"precious");
            let dest = remote_target(&sftp, "/d/a", OnExists::Overwrite, SizeTime::default())
                .await
                .unwrap()
                .unwrap();
            fx.write("/d/a.sshspan-part", b"new");
            std::fs::remove_file(fx.path("/d/a")).unwrap();
            fx.symlink("../victim", "/d/a");

            let err = put_remote_in_place(&sftp, "/d/a.sshspan-part", &dest, Some(3))
                .await
                .unwrap_err()
                .to_string();

            assert!(err.contains("is a link to /victim."), "{err}");
            assert!(err.starts_with(NOT_REPLACED), "{err}");
            assert!(fx.path("/d/a").is_symlink());
            assert_eq!(fx.read("/victim"), b"precious");
        }
    }

    /// Another transfer can have started the same `.part` over: one machine
    /// saved as two servers. What is not what this transfer wrote does not take
    /// the final name, free or not.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_partial_file_of_another_size_is_not_put_in_place() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/d/taken", b"old");
        for (to, choice) in [
            ("/d/free", OnExists::Ask),
            ("/d/taken", OnExists::Overwrite),
        ] {
            let dest = remote_target(&sftp, to, choice, SizeTime::default())
                .await
                .unwrap()
                .unwrap();
            let part = part_path(to);
            fx.write(&part, b"cut");

            let err = put_remote_in_place(&sftp, &part, &dest, Some(5))
                .await
                .unwrap_err()
                .to_string();

            assert_eq!(
                err,
                format!("{part} holds 3 of 5 bytes, so {to} was left as it was")
            );
        }
        assert!(!fx.exists("/d/free"));
        assert_eq!(fx.read("/d/taken"), b"old");
        assert_eq!(fx.ops(), Vec::<String>::new());
    }

    #[cfg(unix)]
    fn set_mode(path: &std::path::Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
    }

    /// 755 stays 755, and the new content of a 600 file is never readable by
    /// others: its `.part` is created 600. A server that refuses FSETSTAT ends
    /// in a note, not in a failure - and never in a wider mode.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_overwrite_keeps_the_permissions_of_the_file_it_replaces() {
        for (mode, refused, after) in [
            (0o755, false, 0o755),
            (0o600, false, 0o600),
            (0o666, false, 0o666),
            (0o444, false, 0o444),
            (0o4755, false, 0o755), // setuid never comes back on new content
            (0o600, true, 0o600),
            (0o755, true, 0o755),
        ] {
            let (sftp, fx) = crate::sftp::testkit::serve().await;
            fx.write("/run.sh", b"old");
            set_mode(&fx.path("/run.sh"), mode);
            fx.knobs.lock().unwrap().fsetstat_refused = refused;

            let note = upload(&sftp, "/run.sh", b"new", OnExists::Overwrite)
                .await
                .unwrap()
                .unwrap();

            assert_eq!(fx.read("/run.sh"), b"new");
            assert_eq!(fx.mode("/run.sh"), after, "{mode:o} refused={refused}");
            assert_eq!(note, None, "{mode:o} refused={refused}: nothing was lost");
        }
        // The owner's write bit, which the upload needs, stays on a server that
        // does not take it back: that is said.
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/readonly", b"old");
        set_mode(&fx.path("/readonly"), 0o444);
        fx.knobs.lock().unwrap().fsetstat_refused = true;
        let note = upload(&sftp, "/readonly", b"new", OnExists::Overwrite)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fx.read("/readonly"), b"new", "the transfer still succeeds");
        assert!(note.is_some_and(|n| n.contains("permissions (444)")));
    }

    /// The `.part` of a read-only file can be opened again after a pause, and
    /// is no wider for anyone else.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_part_of_a_read_only_file_can_be_continued() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        for (mode, part) in [(0o444, 0o644), (0o400, 0o600)] {
            let old = russh_sftp::protocol::FileAttributes {
                permissions: Some(mode),
                ..Default::default()
            };
            let path = format!("/{mode:o}");
            let mut local = std::io::Cursor::new(b"new".to_vec());
            open_upload_part(&sftp, &path, 0, &mut local, Some(&old))
                .await
                .unwrap();
            assert_eq!(fx.mode(&path), part);
        }
    }

    /// Root's upload over a site's file must not take it away from the web
    /// server. (Needs root to have a file of someone else's; skipped without.)
    #[cfg(unix)]
    #[tokio::test]
    async fn an_overwrite_keeps_the_owner_when_the_server_allows_it() {
        use std::os::unix::fs::MetadataExt;
        for refused in [false, true] {
            // Everyone may read a 644 file, so it stays 644 with another group.
            // A 640 file must not open to a group that could not read it.
            for (mode, after_refusal) in [(0o644, 0o644), (0o640, 0o600), (0o664, 0o644)] {
                let (sftp, fx) = crate::sftp::testkit::serve().await;
                fx.write("/wp-config.php", b"old");
                let path = fx.path("/wp-config.php");
                if std::os::unix::fs::chown(&path, Some(33), Some(33)).is_err() {
                    return;
                }
                set_mode(&path, mode);
                fx.knobs.lock().unwrap().fchown_refused = refused;

                let note = upload(&sftp, "/wp-config.php", b"new", OnExists::Overwrite)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap_or_default();

                let md = std::fs::metadata(&path).unwrap();
                assert_eq!((md.uid(), md.gid()) == (33, 33), !refused);
                let after = if refused { after_refusal } else { mode };
                assert_eq!(fx.mode("/wp-config.php"), after, "{mode:o} {refused}");
                assert_eq!(note.contains("owner (33:33)"), refused, "{note}");
                assert_eq!(note.contains("permissions"), after != mode, "{note}");
            }
        }
    }

    /// A link swapped in for the `.part` does not pass the old file's
    /// permissions and owner on to the file it leads to.
    #[cfg(unix)]
    #[tokio::test]
    async fn attributes_are_never_set_through_a_link() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/d/a", b"old");
        set_mode(&fx.path("/d/a"), 0o666);
        fx.write("/victim", b"private");
        set_mode(&fx.path("/victim"), 0o600);
        let old = sftp.symlink_metadata("/d/a").await.unwrap();
        let mut local = std::io::Cursor::new(b"new".to_vec());
        let (rf, _) = open_upload_part(&sftp, "/d/part", 0, &mut local, None)
            .await
            .unwrap();
        std::fs::remove_file(fx.path("/d/part")).unwrap();
        fx.symlink("../victim", "/d/part");

        keep_attributes(&rf, &old, 0).await;

        assert_eq!(fx.mode("/victim"), 0o600);
    }

    /// Uploading over a link updated nothing: the link was replaced by a plain
    /// file and its target stayed old. The file it leads to is replaced, the
    /// link stays, and the `.part` lies next to the real file.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_overwrite_through_a_link_updates_its_target_and_keeps_the_link() {
        // A server that leaves the file types out tells a link apart too.
        for untyped in [false, true] {
            let (sftp, fx) = crate::sftp::testkit::serve().await;
            fx.knobs.lock().unwrap().untyped_modes = untyped;
            fx.write("/shared/app.conf", b"old");
            set_mode(&fx.path("/shared/app.conf"), 0o640);
            fx.symlink("../shared/app.conf", "/etc/app.conf");
            fx.symlink("../shared", "/etc/dir");
            fx.symlink("../nowhere", "/etc/dangling");

            // Only an answer about this very link follows it - a folder's or a
            // saved "Overwrite" does not - and the refusal says where it leads.
            for choice in [OnExists::Ask, OnExists::Overwrite] {
                let err = upload(&sftp, "/etc/app.conf", b"new", choice)
                    .await
                    .unwrap_err();
                assert!(err.contains("is a link to /shared/app.conf."), "{err}");
                assert!(err.starts_with(NOT_REPLACED), "{err}");
            }
            assert_eq!(OnExists::OverwriteLink.for_contents(), OnExists::Overwrite);
            assert_eq!(fx.read("/shared/app.conf"), b"old");
            upload(&sftp, "/etc/app.conf", b"new", OnExists::OverwriteLink)
                .await
                .unwrap();

            assert_eq!(fx.read("/shared/app.conf"), b"new");
            assert_eq!(fx.mode("/shared/app.conf"), 0o640);
            assert!(fx.path("/etc/app.conf").is_symlink());
            let part = part_path("open /shared/app.conf");
            assert!(fx.ops().iter().any(|op| op.starts_with(&part)));
            // A link to a folder, and one that leads nowhere, are left alone.
            for link in ["/etc/dir", "/etc/dangling"] {
                assert!(
                    upload(&sftp, link, b"new", OnExists::OverwriteLink)
                        .await
                        .is_err(),
                    "{link}"
                );
                assert!(fx.path(link).is_symlink(), "{link}");
            }
            assert!(!fx.exists("/nowhere"));
        }
    }

    /// A folder is never replaced by a file, whatever was chosen, and a
    /// destination that cannot be checked is not "free".
    #[cfg(unix)]
    #[tokio::test]
    async fn a_folder_or_an_uncheckable_destination_is_an_error() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/d/sub/keep", b"1");
        let err = upload(&sftp, "/d/sub", b"new", OnExists::Overwrite)
            .await
            .unwrap_err();
        assert!(err.contains("is a folder"), "{err}");
        assert_eq!(fx.read("/d/sub/keep"), b"1");

        fx.knobs
            .lock()
            .unwrap()
            .lstat_refused
            .push("/d/secret".into());
        let err = upload(&sftp, "/d/secret", b"new", OnExists::Overwrite)
            .await
            .unwrap_err();
        assert!(err.contains("could not be checked"), "{err}");
        assert!(!fx.exists("/d/secret.sshspan-part"));
    }

    fn scratch() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("sshspan-exists-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Download `bytes` to `to` the way the download leg does: the look at the
    /// destination, the `.part`, the finish. `Ok(None)`: skipped.
    async fn download(
        to: &std::path::Path,
        bytes: &[u8],
        on_exists: OnExists,
    ) -> Result<Option<()>, String> {
        download_judged(to, bytes, on_exists, SizeTime::default()).await
    }

    async fn download_judged(
        to: &std::path::Path,
        bytes: &[u8],
        on_exists: OnExists,
        source: SizeTime,
    ) -> Result<Option<()>, String> {
        let dest = local_target(to.to_str().unwrap(), on_exists, source);
        let Some(dest) = dest.map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let part = part_path(&dest.path);
        let mut file = crate::sftp::create_transfer_file(std::path::Path::new(&part))
            .await
            .unwrap();
        keep_local_mode(&file, dest.old.as_ref(), 0o600).await;
        file.write_all(bytes).await.unwrap();
        file.flush().await.unwrap();
        keep_local_mode(&file, dest.old.as_ref(), 0).await;
        drop(file);
        let size = bytes.len() as u64;
        let put = put_local_in_place(std::path::Path::new(&part), size, &dest);
        put.map(Some).map_err(|e| e.to_string())
    }

    /// The download side, on every platform: the look at the destination and
    /// the finish that claims a free name.
    #[tokio::test]
    async fn an_existing_local_file_is_replaced_only_when_the_user_chose_to() {
        let dir = scratch();
        let to = dir.join("README.md");
        std::fs::write(&to, b"theirs").unwrap();

        let err = download(&to, b"new", OnExists::Ask).await.unwrap_err();
        assert!(err.starts_with(NOT_REPLACED), "{err}");
        assert_eq!(download(&to, b"new", OnExists::Skip).await, Ok(None));
        assert_eq!(std::fs::read(&to).unwrap(), b"theirs");
        assert_eq!(
            download(&to, b"new", OnExists::Overwrite).await,
            Ok(Some(()))
        );
        assert_eq!(std::fs::read(&to).unwrap(), b"new");

        // A free name needs no choice; a folder is never replaced.
        assert_eq!(
            download(&dir.join("free"), b"2", OnExists::Ask).await,
            Ok(Some(()))
        );
        assert_eq!(std::fs::read(dir.join("free")).unwrap(), b"2");
        std::fs::create_dir(dir.join("sub")).unwrap();
        for choice in [OnExists::Ask, OnExists::Overwrite] {
            let err = download(&dir.join("sub"), b"3", choice).await.unwrap_err();
            assert!(err.contains("is a folder"), "{err}");
        }
        // A name that differs only in case, where the disk ignores case.
        if dir.join("readme.MD").exists() {
            assert!(download(&dir.join("readme.MD"), b"4", OnExists::Ask)
                .await
                .is_err());
            assert_eq!(std::fs::read(&to).unwrap(), b"new");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The permissions of the file a download replaces are kept.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_download_keeps_the_permissions_of_the_file_it_replaces() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch();
        let to = dir.join("run.sh");
        std::fs::write(&to, b"old").unwrap();
        for mode in [0o755, 0o600, 0o444] {
            set_mode(&to, mode);
            download(&to, b"new", OnExists::Overwrite).await.unwrap();
            let got = std::fs::metadata(&to).unwrap().permissions().mode();
            assert_eq!(got & 0o7777, mode);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A link on this computer is treated like one on the server: held back,
    /// or followed when the user was asked about it - but only to a file in its
    /// own folder, the one the user chose for the download.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_download_over_a_link_updates_its_target_and_keeps_the_link() {
        let dir = std::fs::canonicalize(scratch()).unwrap();
        let link = |name: &str, to: &str| {
            std::os::unix::fs::symlink(to, dir.join("in").join(name)).unwrap();
            dir.join("in").join(name)
        };
        std::fs::create_dir_all(dir.join("in/sub")).unwrap();
        std::fs::write(dir.join("in/real"), b"old").unwrap();
        std::fs::write(dir.join("outside"), b"old").unwrap();
        let good = link("good", "real");

        for choice in [OnExists::Ask, OnExists::Overwrite] {
            let err = download(&good, b"new", choice).await.unwrap_err();
            let real = format!("is a link to {}.", dir.join("in/real").display());
            assert!(err.contains(&real), "{err}");
            assert!(err.starts_with(NOT_REPLACED), "{err}");
        }
        assert_eq!(std::fs::read(dir.join("in/real")).unwrap(), b"old");
        download(&good, b"new", OnExists::OverwriteLink)
            .await
            .unwrap();
        assert_eq!(std::fs::read(dir.join("in/real")).unwrap(), b"new");
        assert!(good.is_symlink());

        for (name, to) in [("out", "../outside"), ("dir", "sub"), ("none", "nowhere")] {
            let bad = link(name, to);
            let result = download(&bad, b"new", OnExists::OverwriteLink).await;
            assert!(result.is_err(), "{name}");
            assert!(bad.is_symlink(), "{name}");
        }
        assert_eq!(std::fs::read(dir.join("outside")).unwrap(), b"old");
        assert!(!dir.join("in/nowhere").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// What turns up during the download stays: a file or a folder at a name
    /// that was free, and a link in place of the file the user chose to replace.
    #[test]
    fn what_turns_up_during_a_download_is_not_replaced() {
        let dir = scratch();
        let free = |name: &str| {
            local_target(
                dir.join(name).to_str().unwrap(),
                OnExists::Ask,
                SizeTime::default(),
            )
            .unwrap()
            .unwrap()
        };
        let part = dir.join("new.sshspan-part");
        std::fs::write(&part, b"new").unwrap();

        let dest = free("a");
        std::fs::write(dir.join("a"), b"theirs").unwrap();
        let err = put_local_in_place(&part, 3, &dest).unwrap_err().to_string();
        assert!(err.starts_with(NOT_REPLACED), "{err}");
        assert_eq!(std::fs::read(dir.join("a")).unwrap(), b"theirs");

        let dest = free("b");
        std::fs::create_dir(dir.join("b")).unwrap();
        assert!(put_local_in_place(&part, 3, &dest).is_err());
        assert!(dir.join("b").is_dir());

        #[cfg(unix)]
        {
            let to = dir.join("a");
            let dest = local_target(
                to.to_str().unwrap(),
                OnExists::Overwrite,
                SizeTime::default(),
            )
            .unwrap()
            .unwrap();
            std::fs::rename(&to, dir.join("moved")).unwrap();
            std::os::unix::fs::symlink("moved", &to).unwrap();
            let err = put_local_in_place(&part, 3, &dest).unwrap_err().to_string();
            assert!(err.contains("is a link to "), "{err}");
            assert!(err.starts_with(NOT_REPLACED), "{err}");
            assert!(to.is_symlink());
            assert_eq!(std::fs::read(dir.join("moved")).unwrap(), b"theirs");
        }
        assert_eq!(std::fs::read(&part).unwrap(), b"new");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Only the partial file with the bytes that were written takes the final name. What
    /// was there stays, and a free name is not left with an empty file.
    #[test]
    fn a_partial_file_that_is_not_ours_any_more_is_not_put_in_place() {
        let dir = scratch();
        let part = dir.join("a.sshspan-part");
        for old in [None, Some(b"old")] {
            let to = dir.join(format!("{}", old.is_some()));
            if let Some(old) = old {
                std::fs::write(&to, old).unwrap();
            }
            let path = to.to_str().unwrap();
            let dest = local_target(path, OnExists::Overwrite, SizeTime::default());
            let dest = dest.unwrap().unwrap();
            for left in [None, Some(&b""[..]), Some(b"ne")] {
                let _ = std::fs::remove_file(&part);
                if let Some(left) = left {
                    std::fs::write(&part, left).unwrap();
                }
                let err = put_local_in_place(&part, 3, &dest).unwrap_err().to_string();
                assert!(err.ends_with("was left as it was"), "{err}");
                assert_eq!(std::fs::read(&to).ok().as_deref(), old.map(|o| &o[..]));
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Pausing and resuming, retrying, and a restart carry the choice - and
    /// never invent one. A row of an older version says "overwrite" for every
    /// file nobody had looked at, so it replaces nothing.
    #[test]
    fn the_choice_survives_pause_retry_and_restart_and_old_rows_have_none() {
        use OnExists::{Ask, Newer, NewerOrSize, Overwrite, OverwriteLink, SizeDiffers, Skip};
        for (choice, word) in [
            (Ask, "ask"),
            (Overwrite, "overwrite"),
            (OverwriteLink, "overwriteLink"),
            (Newer, "newer"),
            (SizeDiffers, "sizeDiffers"),
            (NewerOrSize, "newerOrSize"),
            (Skip, "skip"),
        ] {
            assert_eq!(OnExists::parse(word), Some(choice));
            let mut job = test_job(1, JobState::Paused);
            job.on_exists = choice;
            resume_paused(&mut job, &[live("s1", "server-1", 1)]);
            assert_eq!((job.state, job.on_exists), (JobState::Queued, choice));
            retry_failed(&mut job, &[live("s1", "server-1", 1)], None);
            assert_eq!(job.on_exists, choice);
            let row = job.to_row();
            assert_eq!(row.on_exists.as_deref(), Some(word));
            assert_eq!(job_from_row(row).unwrap().on_exists, choice);
        }
        let mut old = test_job(2, JobState::Queued).to_row();
        old.resume = Some("overwrite".into());
        old.on_exists = None;
        assert_eq!(job_from_row(old.clone()).unwrap().on_exists, OnExists::Ask);
        old.on_exists = Some("a word of a later version".into());
        assert_eq!(job_from_row(old).unwrap().on_exists, OnExists::Ask);
    }

    /// A job that was held back because its destination exists comes back after
    /// a restart as it was - failed, with its reason and still replacing
    /// nothing - until the list is cleared. Any other failed job does not.
    #[test]
    fn a_held_back_job_is_still_there_after_a_restart() {
        let dir = scratch();
        let db = crate::db::Database::open_at(dir.join("queue.db")).expect("open test db");
        let reason = target_exists_error("/remote/a");
        for (id, exists) in [(1, true), (2, false)] {
            let mut job = test_job(id, JobState::Failed);
            job.exists = exists;
            job.error = Some(reason.clone());
            db.save_queue_jobs(&[job.to_row()], &[]).unwrap();
        }

        let mut rows = db.list_pending_queue_jobs().unwrap();
        assert_eq!(rows.len(), 1);
        let job = job_from_row(rows.remove(0)).unwrap();
        assert_eq!((job.id, job.state, job.exists), (1, JobState::Failed, true));
        assert_eq!(job.error, Some(reason));
        assert_eq!(job.on_exists, OnExists::Ask);

        db.delete_queue_jobs_in(EndedList::Done.saved_states())
            .unwrap();
        assert_eq!(db.list_pending_queue_jobs().unwrap().len(), 1);
        db.delete_queue_jobs_in(EndedList::Failed.saved_states())
            .unwrap();
        assert!(db.list_pending_queue_jobs().unwrap().is_empty());
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// "Replace the existing file" on a held-back row counts once the job is
    /// queued again: one whose server is not connected stays held back and asks
    /// again. If the file has become a link by then, it is held back again.
    #[cfg(unix)]
    #[tokio::test]
    async fn replacing_a_held_back_file_does_not_follow_a_link() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/remote/a", b"theirs");
        let mut job = test_job(1, JobState::Failed);
        job.exists = true;
        retry_failed(&mut job, &[], Some(OnExists::Overwrite));
        assert_eq!((job.state, job.exists), (JobState::Failed, true));
        assert_eq!(job.on_exists, OnExists::Ask);
        let live = [live("s1", "server-1", 1)];
        retry_failed(&mut job, &live, Some(OnExists::Overwrite));
        assert_eq!((job.state, job.exists), (JobState::Queued, false));
        upload(&sftp, "/remote/a", b"new", job.on_exists)
            .await
            .unwrap();
        assert_eq!(fx.read("/remote/a"), b"new");

        fx.write("/victim", b"precious");
        std::fs::remove_file(fx.path("/remote/a")).unwrap();
        fx.symlink("../victim", "/remote/a");
        let err = upload(&sftp, "/remote/a", b"new", job.on_exists)
            .await
            .unwrap_err();
        assert!(err.contains("is a link to /victim."), "{err}");
        assert!(err.starts_with(NOT_REPLACED), "{err}");
        assert_eq!(fx.read("/victim"), b"precious");
    }

    /// A job was held back because its answer did not cover the file, so a
    /// plain Retry must not use that answer: it replaced the file, or the one a
    /// link leads to by now. A Skip stays a Skip.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_plain_retry_of_a_held_back_job_replaces_nothing() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/remote/a", b"theirs");
        fx.write("/victim", b"precious");
        fx.symlink("victim", "/link");
        let live = [live("s1", "server-1", 1)];
        let retried = |choice| {
            let mut held = test_job(1, JobState::Failed);
            held.exists = true;
            held.on_exists = choice;
            // Also after a restart.
            let mut job = job_from_row(held.to_row()).unwrap();
            retry_failed(&mut job, &live, None);
            assert_eq!((job.state, job.exists), (JobState::Queued, false));
            job.on_exists
        };
        for (path, choice) in [
            ("/remote/a", OnExists::Overwrite),
            ("/link", OnExists::OverwriteLink),
        ] {
            let err = upload(&sftp, path, b"new", retried(choice))
                .await
                .expect_err(path);
            assert!(err.starts_with(NOT_REPLACED), "{err}");
        }
        assert_eq!(fx.read("/remote/a"), b"theirs");
        assert_eq!(fx.read("/victim"), b"precious");
        assert_eq!(retried(OnExists::Skip), OnExists::Skip);
    }

    /// An answer covers the file that is there when the transfer looks. If the
    /// name is free, it is used up: a file that turns up while the transfer is
    /// paused, or after a restart, is held back. It used to be replaced.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_file_that_turns_up_during_a_pause_is_not_replaced() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.mkdir("/d");
        let dir = scratch();
        let local = dir.join("a");
        let live = [live("s1", "server-1", 1)];
        for choice in [OnExists::Overwrite, OnExists::OverwriteLink]
            .into_iter()
            .chain(RULES)
        {
            let q = TransferQueue::new();
            let mut job = test_job(1, JobState::Active);
            job.on_exists = choice;
            q.jobs.lock().unwrap().push(job);
            // Upload and "Send to", then a download.
            let dest = remote_target(&sftp, "/d/a", choice, SizeTime::default())
                .await
                .unwrap()
                .unwrap();
            assert!(dest.old.is_none());
            let dest = local_target(local.to_str().unwrap(), choice, SizeTime::default()).unwrap();
            assert!(dest.unwrap().old.is_none());

            assert!(q.use_up_answer(1), "a change to save");
            assert!(!q.use_up_answer(1), "saved once");
            let row = q.jobs.lock().unwrap()[0].to_row();
            let mut job = job_from_row(row).unwrap();
            assert_eq!(job.state, JobState::Paused);
            resume_paused(&mut job, &live);
            fx.write("/d/a", b"theirs");
            std::fs::write(&local, b"theirs").unwrap();

            let err = upload(&sftp, "/d/a", b"new", job.on_exists).await;
            assert!(err.unwrap_err().starts_with(NOT_REPLACED));
            let err = download(&local, b"new", job.on_exists).await;
            assert!(err.unwrap_err().starts_with(NOT_REPLACED));
            assert_eq!(fx.read("/d/a"), b"theirs");
            assert_eq!(std::fs::read(&local).unwrap(), b"theirs");
            std::fs::remove_file(fx.path("/d/a")).unwrap();
            std::fs::remove_file(&local).unwrap();
        }
        // These replace nothing, so there is nothing to save.
        for choice in [OnExists::Ask, OnExists::Skip] {
            let q = TransferQueue::new();
            let mut job = test_job(1, JobState::Active);
            job.on_exists = choice;
            q.jobs.lock().unwrap().push(job);
            assert!(!q.use_up_answer(1));
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Every leg that looks at its destination tells a rule what it sends, uses the
    /// answer up when the name is free, and says why it left a file alone.
    #[test]
    fn every_leg_uses_up_an_answer_for_a_free_name() {
        let source = include_str!("queue.rs");
        let code = source.split("\nmod tests {").next().unwrap();
        let count = |call: &str| code.matches(call).count();
        let looks = count("remote_target(&sftp,") + count("local_target(&local,");
        assert_eq!(looks, 3, "upload, download, server copy");
        assert_eq!(count("answer_used_up("), looks);
        let sources = count("SizeTime::of_local(&lmd)") + count("= judged.as_ref().map(");
        assert_eq!(sources, looks);
        assert_eq!(count("on_exists, source)"), looks);
        let left = count("left_alone_remote(&sftp,") + count("left_alone_local(&local,");
        assert_eq!(left, looks);
        // Each compares the end of its partial file with the source before it goes on.
        let opens = count("open_upload_part(&sftp,")
            + count("open_upload_part(&target_sftp,")
            + count("open_download_part(&mut rf,");
        assert_eq!(opens, looks);
        assert_eq!(
            count("continues_source("),
            3,
            "one for each side, and `arrived`"
        );
    }

    /// "Keep times" gives an upload the time that a rule judged. A time read after
    /// the transfer can be that of a later save, which "If newer" then never sent.
    #[test]
    fn an_upload_keeps_the_time_of_the_version_it_opened() {
        let source = include_str!("queue.rs");
        let code = source.split("\nmod tests {").next().unwrap();
        let count = |call: &str| code.matches(call).count();
        assert_eq!(count("apply_preserved_mtime(&sftp,"), 0);
        assert_eq!(count("set_remote_mtime(&sftp, &dest.path, secs)"), 1);
    }

    /// With SHA-256 checking on, a bad copy deletes only the partial file. It
    /// used to be checked after the rename, so the old file was gone too.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_checksum_mismatch_leaves_the_old_file_as_it_was() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        let (source_sftp, source) = crate::sftp::testkit::serve().await;
        let dir = scratch();
        let cancel = Arc::new(AtomicBool::new(false));
        for (sent, ok) in [(b"good", true), (b"evil", false)] {
            let expected: &[u8] = if ok { b"good" } else { b"old" };
            let checked = |result: Result<(), Stop>| match result {
                Ok(()) => assert!(ok),
                Err(e) => {
                    let e = e.to_string();
                    assert!(!ok && e.starts_with("checksum mismatch"), "{e}");
                    assert_eq!(classify_error(&e), ErrorClass::Terminal);
                }
            };

            // Upload, then "Send to": the source is a file here, or on a server.
            let local = dir.join("source");
            std::fs::write(&local, b"good").unwrap();
            source.write("/source", b"good");
            for send_to in [false, true] {
                fx.write("/d/a", b"old");
                fx.write("/d/a.sshspan-part", sent);
                let dest = remote_target(&sftp, "/d/a", OnExists::Overwrite, SizeTime::default())
                    .await
                    .unwrap()
                    .unwrap();
                let source_hash = async {
                    if !send_to {
                        return local_sha256(&local, cancel.clone()).await;
                    }
                    crate::commands::sftp::remote_sha256(&source_sftp, "/source", None)
                        .await
                        .map_err(|e| e.0)
                };
                let part = part_path(&dest.path);
                let hash = Some(source_hash);
                let mut last_step = false;
                checked(
                    finish_remote(&sftp, &part, &dest, Some(4), hash, &cancel, || {
                        last_step = true
                    })
                    .await,
                );
                assert_eq!(last_step, ok, "it can be stopped until it is checked");
                assert_eq!(fx.read("/d/a"), expected, "send_to={send_to}");
                assert!(!fx.exists(&part), "send_to={send_to}");
            }

            let to = dir.join("a");
            std::fs::write(&to, b"old").unwrap();
            let dest = local_target(
                to.to_str().unwrap(),
                OnExists::Overwrite,
                SizeTime::default(),
            )
            .unwrap()
            .unwrap();
            let part = part_path(&dest.path);
            std::fs::write(&part, sent).unwrap();
            let file = tokio::fs::File::options()
                .write(true)
                .open(&part)
                .await
                .unwrap();
            let mut last_step = false;
            checked(
                finish_download(
                    &source_sftp,
                    "/source",
                    &mut Some(file),
                    (part.clone(), sent.len() as u64),
                    dest,
                    None,
                    true,
                    &cancel,
                    || last_step = true,
                )
                .await,
            );
            assert_eq!(last_step, ok);
            assert_eq!(std::fs::read(&to).unwrap(), expected);
            assert!(!std::path::Path::new(&part).exists());
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    // ── Overwrite only if newer, or if the size differs ─────────────────────

    const RULES: [OnExists; 3] = [
        OnExists::Newer,
        OnExists::SizeDiffers,
        OnExists::NewerOrSize,
    ];

    fn size_time(size: impl Into<Option<u64>>, secs: impl Into<Option<i64>>) -> SizeTime {
        SizeTime {
            size: size.into(),
            secs: secs.into(),
        }
    }

    /// The whole table. `Some(true)`: replace, `Some(false)`: leave alone,
    /// `None`: it cannot be told, so the file is held back. One known "yes" is
    /// enough for "newer or size differs"; a "no" needs both.
    #[test]
    fn a_rule_compares_whole_seconds_and_sizes_and_never_guesses() {
        const YES: Option<bool> = Some(true);
        const NO: Option<bool> = Some(false);
        let table = [
            // source, existing file, [newer, size differs, either]
            (size_time(5, 101), size_time(5, 100), [YES, NO, YES]),
            (size_time(5, 100), size_time(5, 100), [NO, NO, NO]),
            (size_time(5, 99), size_time(5, 100), [NO, NO, NO]),
            (size_time(6, 99), size_time(5, 100), [NO, YES, YES]),
            (size_time(4, 101), size_time(5, 100), [YES, YES, YES]),
            (size_time(0, 100), size_time(5, 100), [NO, YES, YES]),
            // A time is missing.
            (size_time(5, None), size_time(5, 100), [None, NO, None]),
            (size_time(5, 101), size_time(5, None), [None, NO, None]),
            (size_time(6, 101), size_time(5, None), [None, YES, YES]),
            // A size is missing.
            (size_time(None, 100), size_time(5, 100), [NO, None, None]),
            (size_time(5, 101), size_time(None, 100), [YES, None, YES]),
            // Nothing is known of one side.
            (size_time(5, 101), size_time(None, None), [None; 3]),
            (size_time(None, None), size_time(5, 100), [None; 3]),
        ];
        for (source, there, wanted) in table {
            let got = RULES.map(|rule| rule.judge(source, there));
            assert_eq!(got, wanted, "{source:?} over {there:?}");
        }
    }

    /// SFTP times are whole UTC seconds and a disk has fractions, so both count
    /// as the second they are in. 0 from a server means that it does not know, and
    /// so does a time that can be one before 1970, which arrives as one after
    /// January 2038. On this computer they are times like any other.
    #[test]
    fn times_count_as_whole_seconds_and_zero_from_a_server_is_unknown() {
        use std::time::{Duration, UNIX_EPOCH};
        let dir = scratch();
        let path = dir.join("a");
        std::fs::write(&path, b"12345").unwrap();
        let local = |time| {
            let file = std::fs::File::options().write(true).open(&path).unwrap();
            file.set_modified(time).unwrap();
            SizeTime::of_local(&std::fs::metadata(&path).unwrap())
        };
        let at = |ms| UNIX_EPOCH + Duration::from_millis(ms);
        assert_eq!(local(at(100_999)), size_time(5, 100));
        assert_eq!(local(at(100_000)), size_time(5, 100));
        assert_eq!(local(at(101_000)), size_time(5, 101));
        assert_eq!(local(UNIX_EPOCH), size_time(5, 0));
        assert_eq!(
            local(UNIX_EPOCH - Duration::from_millis(500)),
            size_time(5, -1)
        );
        let remote = |size, mtime| {
            SizeTime::of_remote(&russh_sftp::protocol::FileAttributes {
                size,
                mtime,
                ..Default::default()
            })
        };
        assert_eq!(remote(Some(5), Some(100)), size_time(5, 100));
        assert_eq!(remote(Some(0), Some(0)), size_time(0, None));
        let last = i32::MAX as u32;
        assert_eq!(remote(Some(5), Some(last)), size_time(5, i64::from(last)));
        assert_eq!(remote(Some(5), Some(last + 1)), size_time(5, None));
        assert_eq!(remote(Some(5), Some(u32::MAX)), size_time(5, None));
        assert_eq!(remote(None, None), size_time(None, None));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Both directions: a file is replaced when the rule says so and left alone
    /// otherwise. A file that is left alone is no error: the note names the rule
    /// and the reason, and no partial file of an earlier attempt stays.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_rule_replaces_a_file_or_leaves_it_and_says_why() {
        use OnExists::{Newer, NewerOrSize, SizeDiffers};
        let newer = "Skipped - not newer than the existing file (overwrite if newer).";
        let size = "Skipped - same size (overwrite if size differs).";
        let both = "Skipped - not newer and the same size (overwrite if newer or size differs).";
        let dir = scratch();
        for (rule, bytes, secs, note) in [
            (Newer, "new", 101, None),
            (Newer, "new", 100, Some(newer)),
            (Newer, "longer", 99, Some(newer)),
            (SizeDiffers, "longer", 99, None),
            (SizeDiffers, "new", 101, Some(size)),
            (NewerOrSize, "new", 101, None),
            (NewerOrSize, "longer", 99, None),
            (NewerOrSize, "new", 100, Some(both)),
        ] {
            let case = format!("{rule:?} {bytes} {secs}");
            let (sftp, fx) = crate::sftp::testkit::serve().await;
            let source = dir.join("source");
            for path in [&source, &fx.path("/source")] {
                std::fs::write(path, bytes).unwrap();
                set_local_mtime(path, secs).unwrap();
            }
            let to = dir.join("a");
            for path in [&to, &fx.path("/a")] {
                std::fs::write(path, b"old").unwrap();
                set_local_mtime(path, 100).unwrap();
                // Left by an attempt that a rule had let start.
                std::fs::write(part_path(path.to_str().unwrap()), b"ne").unwrap();
            }
            let after = if note.is_some() { "old" } else { bytes };

            let got = upload_file(&sftp, &source, "/a", rule).await.unwrap();
            assert_eq!(got.as_deref(), note, "{case}");
            assert_eq!(fx.read("/a"), after.as_bytes(), "{case}");
            assert!(!fx.exists(&part_path("/a")), "{case}");

            let got = download_file(&sftp, "/source", &to, rule).await.unwrap();
            assert_eq!(got.as_deref(), note, "{case}");
            assert_eq!(std::fs::read(&to).unwrap(), after.as_bytes(), "{case}");
            assert!(!dir.join(part_path("a")).exists(), "{case}");

            assert!(note.is_none_or(is_skip_note), "{case}: moved no bytes");
        }
        assert!(is_skip_note(SKIPPED));
        assert!(!is_skip_note(
            "Replaced, but the server did not keep the old file's owner (0:0)."
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The server was only asked about a file that is left alone.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_file_a_rule_leaves_alone_is_only_looked_at() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/d/a", b"old");
        let there = SizeTime::of_remote(&sftp.metadata("/d/a").await.unwrap());
        for rule in RULES {
            assert_eq!(
                upload_judged(&sftp, "/d/a", b"new", rule, there).await,
                Ok(None),
                "{rule:?}"
            );
            let note = left_alone_remote(&sftp, "/d/a", rule, None).await;
            assert_eq!(note, Ok(rule.skip_note().into()));
        }
        assert_eq!(fx.ops(), Vec::<String>::new());
    }

    /// The partial file beside a file that is left alone can belong to a transfer
    /// that is paused, or that runs through another entry for the same server. A
    /// job removes it only after it has opened one of its own.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_first_attempt_leaves_a_partial_file_that_is_there() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        let dir = scratch();
        let local = dir.join("a").display().to_string();
        let part = std::path::PathBuf::from(part_path(&local));
        for rule in RULES {
            let q = TransferQueue::new();
            q.jobs.lock().unwrap().push(TransferJob {
                on_exists: rule,
                ..test_job(1, JobState::Failed)
            });
            for stays in [true, false] {
                let mut job = q.jobs.lock().unwrap()[0].clone();
                retry_failed(&mut job, &[live("s1", "server-1", 1)], None);
                fx.write("/a.sshspan-part", b"half");
                std::fs::write(&part, b"half").unwrap();
                let note = left_alone_remote(&sftp, "/a", rule, job.resume).await;
                assert_eq!(note, Ok(rule.skip_note().into()));
                left_alone_local(&local, rule, job.resume).await;
                assert_eq!(fx.exists("/a.sshspan-part"), stays, "{rule:?}");
                assert_eq!(part.exists(), stays, "{rule:?}");
                // Its own is what a retry continues.
                let mark = (!stays).then_some(ResumeMode::Resume);
                assert_eq!(job.resume, mark);
                q.part_opened(1, Version::of_local(&std::fs::metadata(&dir).unwrap()));
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A rule that does not know a time or a size it needs transfers nothing. The
    /// file is held back like one nobody was asked about, and the row says what
    /// is missing.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_rule_that_cannot_tell_holds_the_file_back() {
        use OnExists::{Newer, NewerOrSize, SizeDiffers};
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/d/a", b"old");
        fx.write("/d/zero", b"old");
        set_local_mtime(&fx.path("/d/zero"), 0).unwrap();
        for (rule, source, target, missing) in [
            (
                Newer,
                size_time(3, 100),
                "/d/zero",
                "the time of the existing file",
            ),
            (
                NewerOrSize,
                size_time(3, 100),
                "/d/zero",
                "the time of the existing file",
            ),
            (
                Newer,
                size_time(3, None),
                "/d/a",
                "the time of the source file",
            ),
            (
                SizeDiffers,
                size_time(None, 100),
                "/d/a",
                "the size of the source file",
            ),
            (
                Newer,
                size_time(3, None),
                "/d/zero",
                "the time of the source file and the time of the existing file",
            ),
            (
                NewerOrSize,
                size_time(None, None),
                "/d/a",
                "the time and size of the source file",
            ),
        ] {
            let err = upload_judged(&sftp, target, b"new", rule, source)
                .await
                .unwrap_err();
            let words = rule.rule().unwrap();
            assert_eq!(
                err,
                format!(
                    "{NOT_REPLACED}{target} already exists, and SSHSpan does not know {missing} \
                     ({words})."
                )
            );
            assert_eq!(classify_error(&err), ErrorClass::Terminal);
        }
        // One known "yes" is enough.
        upload_judged(&sftp, "/d/zero", b"longer", NewerOrSize, size_time(6, 100))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fx.read("/d/zero"), b"longer");

        // A server that gives neither, as the target and as the source.
        fx.knobs.lock().unwrap().strip_size_mtime = true;
        let dir = scratch();
        let local = dir.join("a");
        std::fs::write(&local, b"theirs").unwrap();
        for rule in RULES {
            let up = upload_file(&sftp, &local, "/d/a", rule).await.unwrap_err();
            assert!(up.starts_with(NOT_REPLACED), "{up}");
            let down = download_file(&sftp, "/d/a", &local, rule)
                .await
                .unwrap_err();
            assert!(down.starts_with(NOT_REPLACED), "{down}");
        }
        assert_eq!(fx.read("/d/a"), b"old");
        assert_eq!(std::fs::read(&local).unwrap(), b"theirs");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A rule is about a regular file. A link, a folder and a special file are
    /// held back with the words a plain "Overwrite" gets, whatever the times
    /// say.
    #[cfg(unix)]
    #[tokio::test]
    async fn no_rule_covers_a_link_a_folder_or_a_special_file() {
        for untyped in [false, true] {
            let (sftp, fx) = crate::sftp::testkit::serve().await;
            fx.knobs.lock().unwrap().untyped_modes = untyped;
            fx.write("/real", b"old");
            fx.symlink("real", "/link");
            fx.mkdir("/folder");
            assert!(std::process::Command::new("mkfifo")
                .arg(fx.path("/pipe"))
                .status()
                .unwrap()
                .success());
            // Newer than everything, and of another size. Then the opposite.
            for source in [size_time(1, i64::MAX), size_time(3, 1)] {
                for rule in RULES {
                    let refused = |path: &'static str| {
                        let sftp = &sftp;
                        let to = fx.path(path);
                        async move {
                            let up = upload_judged(sftp, path, b"new", rule, source).await;
                            let down = download_judged(&to, b"new", rule, source).await;
                            [up.unwrap_err(), down.unwrap_err()]
                        }
                    };
                    let [up, down] = refused("/link").await;
                    assert_eq!(up, link_exists_error("/link", Some("/real")));
                    assert!(down.contains("already exists and is a link to "), "{down}");
                    for why in refused("/folder").await {
                        assert!(why.contains("is a folder on "), "{why}");
                    }
                    // (Without the file types a server's pipe is a file.)
                    if !untyped {
                        for why in refused("/pipe").await {
                            assert!(why.contains("is not a regular file"), "{why}");
                        }
                    }
                }
            }
            assert_eq!(fx.read("/real"), b"old");
            assert!(fx.path("/link").is_symlink());
            assert!(!fx.ops().iter().any(|op| op.starts_with("remove")));
        }
    }

    /// The rule judged the file that was there at the start. One that changed
    /// since is not covered: it stays, and so does what was transferred. A plain
    /// "Overwrite" replaces it, as before.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_file_that_changes_during_the_transfer_is_not_covered_by_a_rule() {
        let dir = scratch();
        for rule in RULES {
            // The same size at another time, and another size at the same time.
            for (theirs, secs) in [("OLD", 150), ("longer", 100)] {
                let (sftp, fx) = crate::sftp::testkit::serve().await;
                let remote = fx.path("/a");
                let local = dir.join("a");
                let set = |path: &std::path::Path, bytes: &str, secs| {
                    std::fs::write(path, bytes).unwrap();
                    set_local_mtime(path, secs).unwrap();
                };
                set(&remote, "old", 100);
                set(&local, "old", 100);
                let source = size_time(4, 200);
                let up = remote_target(&sftp, "/a", rule, source).await;
                let up = up.unwrap().unwrap();
                let down = local_target(local.to_str().unwrap(), rule, source);
                let down = down.unwrap().unwrap();
                let part = part_path(local.to_str().unwrap());
                fx.write(&part_path("/a"), b"sent");
                std::fs::write(&part, b"sent").unwrap();
                set(&remote, theirs, secs);
                set(&local, theirs, secs);

                let words = rule.rule().unwrap();
                let why = |path: &str| {
                    format!("{NOT_REPLACED}{path} changed during the transfer ({words}).")
                };
                let err = put_remote_in_place(&sftp, &part_path("/a"), &up, Some(4)).await;
                assert_eq!(err.unwrap_err().to_string(), why("/a"));
                let err = put_local_in_place(std::path::Path::new(&part), 4, &down);
                assert_eq!(err.unwrap_err().to_string(), why(local.to_str().unwrap()));

                assert_eq!(std::fs::read(&remote).unwrap(), theirs.as_bytes());
                assert_eq!(std::fs::read(&local).unwrap(), theirs.as_bytes());
                assert_eq!(fx.read(&part_path("/a")), b"sent");
                assert_eq!(std::fs::read(&part).unwrap(), b"sent");
                assert!(!fx.ops().iter().any(|op| op.starts_with("remove")));
            }
        }
        // Whatever the file is called, it is held back and not tried again.
        assert_eq!(
            classify_error(&target_changed_error("/timeout.txt", "overwrite if newer")),
            ErrorClass::Terminal
        );

        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/a", b"old");
        let dest = remote_target(&sftp, "/a", OnExists::Overwrite, SizeTime::default()).await;
        let dest = dest.unwrap().unwrap();
        fx.write(&part_path("/a"), b"sent");
        fx.write("/a", b"longer");
        put_remote_in_place(&sftp, &part_path("/a"), &dest, Some(4))
            .await
            .unwrap();
        assert_eq!(fx.read("/a"), b"sent");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// "Send to": the source is the file on the first server, and the second one
    /// is asked before anything is read from the first.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_copy_between_servers_is_judged_by_the_file_on_the_first_one() {
        use OnExists::{Newer, NewerOrSize, SizeDiffers};
        let (from, a) = crate::sftp::testkit::serve().await;
        let (to, b) = crate::sftp::testkit::serve().await;
        a.write("/real", b"longer");
        set_local_mtime(&a.path("/real"), 200).unwrap();
        // The transfer reads through the link, so the rule looks through it.
        a.symlink("real", "/source");
        b.write("/a", b"old");
        for (secs, rule, replaces) in [
            (100, Newer, true),
            (200, Newer, false),
            (200, SizeDiffers, true),
            (200, NewerOrSize, true),
        ] {
            set_local_mtime(&b.path("/a"), secs).unwrap();
            let source = SizeTime::of_remote(&from.metadata("/source").await.unwrap());
            assert_eq!(source, size_time(6, 200));
            let dest = remote_target(&to, "/a", rule, source).await.unwrap();
            assert_eq!(dest.is_some(), replaces, "{rule:?} {secs}");
        }
        assert_eq!(a.knobs.lock().unwrap().bytes_read, 0);
        assert_eq!(b.ops(), Vec::<String>::new());
    }

    /// A rule survives a restart as a word of its own, and every attempt judges
    /// with fresh values: a file that was held back or changed is looked at
    /// again on a plain Retry, and one that became newer while the transfer was
    /// paused stays. What the paused attempt had sent goes.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_rule_judges_again_after_a_pause_a_retry_and_a_restart() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        let dir = scratch();
        let local = dir.join("a");
        std::fs::write(&local, b"new").unwrap();
        set_local_mtime(&local, 200).unwrap();
        fx.write("/remote/a", b"old");
        let live = [live("s1", "server-1", 1)];
        let there = |secs| set_local_mtime(&fx.path("/remote/a"), secs).unwrap();
        let mut job = test_job(1, JobState::Active);
        job.on_exists = OnExists::Newer;

        // The server does not know the time: held back, also after a restart.
        there(0);
        let err = upload_file(&sftp, &local, "/remote/a", job.on_exists)
            .await
            .unwrap_err();
        job.state = JobState::Failed;
        job.exists = err.starts_with(NOT_REPLACED);
        assert!(job.exists, "{err}");
        job.error = Some(err.clone());
        let mut job = job_from_row(job.to_row()).unwrap();
        assert_eq!((job.exists, &job.error), (true, &Some(err)));
        // Now it does, and Retry is enough.
        there(100);
        retry_failed(&mut job, &live, None);
        assert_eq!((job.state, job.exists), (JobState::Queued, false));
        assert_eq!(job.on_exists, OnExists::Newer);
        let note = upload_file(&sftp, &local, "/remote/a", job.on_exists).await;
        assert_eq!(note, Ok(None));
        assert_eq!(fx.read("/remote/a"), b"new");

        // Paused half way, and theirs became newer meanwhile.
        there(100);
        fx.write("/remote/a.sshspan-part", b"n");
        job.state = JobState::Active;
        let mut job = job_from_row(job.to_row()).unwrap();
        assert_eq!(job.state, JobState::Paused);
        fx.write("/remote/a", b"theirs");
        there(300);
        resume_paused(&mut job, &live);
        let note = upload_file(&sftp, &local, "/remote/a", job.on_exists).await;
        assert!(note.unwrap().is_some_and(|n| n.contains("not newer")));
        assert_eq!(fx.read("/remote/a"), b"theirs");
        assert!(!fx.exists("/remote/a.sshspan-part"));

        // "Replace the existing file" is an answer of its own.
        job.state = JobState::Failed;
        job.exists = true;
        retry_failed(&mut job, &live, Some(OnExists::Overwrite));
        assert_eq!(job.on_exists, OnExists::Overwrite);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Timestamps are preserved on a download that replaces a read-only file,
    /// and the file stays read-only.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_finished_download_keeps_the_remote_time_and_the_old_mode() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let (sftp, _fx) = crate::sftp::testkit::serve().await;
        let dir = scratch();
        let to = dir.join("a");
        std::fs::write(&to, b"old").unwrap();
        set_mode(&to, 0o444);
        let dest = local_target(
            to.to_str().unwrap(),
            OnExists::Overwrite,
            SizeTime::default(),
        )
        .unwrap()
        .unwrap();
        let part = part_path(&dest.path);
        let file = crate::sftp::create_transfer_file(std::path::Path::new(&part))
            .await
            .unwrap();
        let (time, cancel) = (Some(1_600_000_000), Arc::default());
        let file = &mut Some(file);
        finish_download(
            &sftp,
            "/unused",
            file,
            (part, 0),
            dest,
            time,
            false,
            &cancel,
            || (),
        )
        .await
        .unwrap();
        let md = std::fs::metadata(&to).unwrap();
        assert_eq!(md.permissions().mode() & 0o7777, 0o444);
        assert_eq!((md.len(), md.mtime()), (0, 1_600_000_000));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Two jobs that write one file do not run at the same time; the others are
    /// not held up, and the limit holds.
    #[test]
    fn jobs_that_write_one_file_run_one_after_the_other() {
        let now = std::time::SystemTime::now();
        let to = |id, path: &str, state| TransferJob {
            remote_path: path.into(),
            ..test_job(id, state)
        };
        let q = JobState::Queued;
        let mut jobs = vec![
            to(1, "/a", q),
            to(2, "/a", q),
            to(3, "/b", q),
            to(4, "/c", q),
        ];
        assert_eq!(next_jobs(&jobs, 2, now), [0, 2]);
        jobs[0].state = JobState::Active;
        assert_eq!(next_jobs(&jobs, 4, now), [2, 3], "/a is being written");
        assert_eq!(next_jobs(&jobs, 1, now), Vec::<usize>::new());
        jobs[0].state = JobState::Done;
        assert_eq!(next_jobs(&jobs, 1, now), [1], "then its turn comes");
    }

    #[test]
    fn jobs_with_one_destination_are_told_apart_from_the_rest() {
        let a = test_job(1, JobState::Active);
        let mut b = test_job(2, JobState::Queued);
        b.local_path = "/other/a".into();
        assert_eq!(a.writes(), b.writes(), "same server, same remote file");
        b.server_id = Some("server-2".into());
        assert_ne!(a.writes(), b.writes(), "another server");
        let mut copy = test_job(3, JobState::Queued);
        copy.kind = JobKind::ServerCopy;
        copy.target_server_id = Some("server-1".into());
        copy.target_remote_path = Some("/remote/a".into());
        assert_eq!(a.writes(), copy.writes(), "a copy to that file");
        let mut down = [test_job(4, JobState::Queued), test_job(5, JobState::Queued)];
        down[0].kind = JobKind::Download;
        down[1].kind = JobKind::Download;
        down[1].local_path = "/LOCAL/A".into();
        assert_eq!(down[0].writes(), down[1].writes(), "case may not count");
        let mut other_case = test_job(7, JobState::Queued);
        other_case.remote_path = "/remote/A".into();
        assert_eq!(a.writes(), other_case.writes(), "nor on a server");
        copy.target_remote_path = Some("/Remote/a".into());
        assert_eq!(a.writes(), copy.writes(), "nor for a copy to one");
        for path in ["//remote/a", "/remote/./a", "/x/../remote/a"] {
            other_case.remote_path = path.into();
            assert_eq!(a.writes(), other_case.writes(), "{path}");
        }
        assert_ne!(a.writes(), down[0].writes());
        // The `.part` of one is the destination of the other.
        let mut beside = test_job(6, JobState::Queued);
        beside.remote_path = part_path("/remote/a");
        assert!(next_jobs(&[a, beside], 4, std::time::SystemTime::now()).is_empty());
    }

    /// A link planted at `<remote>.sshspan-part`: Resume used to STAT it - following
    /// the link - and append the upload to the link's TARGET, and the rename
    /// then put the link in place of the upload. The link is never written
    /// through, in either mode; the upload starts over.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix1_a_planted_part_link_is_never_written_through() {
        for resume in [ResumeMode::Resume, ResumeMode::Overwrite] {
            let (sftp, fx) = crate::sftp::testkit::serve().await;
            // Long enough to be continued, and with the start of the upload.
            let payload = noise(1, AT_WORST + 200);
            let victim = &payload[..AT_WORST + 100];
            fx.write("/victim", victim);
            fx.mkdir("/up");
            fx.symlink("../victim", "/up/f.bin.sshspan-part");

            let offset = upload_via_part(&sftp, "/up/f.bin", &payload, resume)
                .await
                .unwrap_or_else(|e| panic!("{resume:?}: {e}"));

            assert_eq!(offset, 0, "{resume:?}: a link is never resumed");
            assert!(fx.read("/victim") == victim, "{resume:?}");
            assert!(fx.read("/up/f.bin") == payload, "{resume:?}");
            assert!(
                !std::fs::symlink_metadata(fx.path("/up/f.bin"))
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "{resume:?}: the upload must be a regular file"
            );
        }
    }

    /// On a server that leaves the type bits out, a `.part` that is a link is
    /// told apart by READLINK and not resumed; a real one still is.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix1_an_untyped_part_is_resumed_only_when_it_is_not_a_link() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        let begun = noise(1, AT_WORST + 4);
        fx.write("/d/real.bin.sshspan-part", &begun);
        fx.write("/victim", &begun);
        fx.symlink("../victim", "/d/link.bin.sshspan-part");
        fx.knobs.lock().unwrap().untyped_modes = true;
        let offset = async |path| {
            let resume = Some(ResumeMode::Resume);
            let begun = prepare_upload(&sftp, path, AT_WORST as u64 + 10, resume).await;
            begun.unwrap().1
        };

        assert_eq!(offset("/d/real.bin").await, 4, "a regular .part goes on");
        assert_eq!(offset("/d/link.bin").await, 0, "a link does not");
        assert!(fx.read("/victim") == begun);
    }

    /// `rename_over` checked `from` with STAT - which follows a link - before it
    /// deleted the target: a `.part` swapped for a link replaced the user's file
    /// with that link. `from` must be the regular file that was written.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix1_rename_over_never_puts_a_link_in_place_of_the_target() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/d/final.bin", b"precious");
        fx.write("/elsewhere", b"attacker");
        fx.symlink("../elsewhere", "/d/final.bin.sshspan-part");

        let err = rename_over(&sftp, "/d/final.bin.sshspan-part", "/d/final.bin", None)
            .await
            .expect_err("a link is not renamed into place");

        assert!(err.contains("not a regular file"), "{err}");
        assert_eq!(fx.read("/d/final.bin"), b"precious");
        assert!(!std::fs::symlink_metadata(fx.path("/d/final.bin"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(
            !fx.ops().iter().any(|op| op == "remove /d/final.bin"),
            "{:?}",
            fx.ops()
        );
    }

    // ── Uploads to servers without type bits, and `.part` files ─────────────

    /// On a server that leaves the type bits out and answers "list
    /// this folder" on a file with "permission denied", the `.part` could not
    /// be proven to be a file: every upload failed (it worked before the
    /// rename checked for a regular file), and the unknown `.part` then
    /// blocked the next upload - the pre-clean left it and the exclusive
    /// create failed. A `.part` that is not a link and holds exactly the
    /// bytes just written is accepted, and a stale one of unknown type is
    /// removed.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix2_uploads_work_when_the_folder_probe_on_a_file_is_refused() {
        use russh_sftp::protocol::StatusCode;
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        {
            let mut knobs = fx.knobs.lock().unwrap();
            knobs.untyped_modes = true;
            knobs.opendir_file_status = Some(StatusCode::PermissionDenied);
        }
        fx.write("/d/f.bin", b"old");

        let first = upload_via_part(&sftp, "/d/f.bin", b"new content", ResumeMode::Overwrite).await;
        assert!(first.is_ok(), "{first:?}");
        assert_eq!(fx.read("/d/f.bin"), b"new content");

        fx.write("/d/f.bin.sshspan-part", b"stale");
        let second = upload_via_part(&sftp, "/d/f.bin", b"newer", ResumeMode::Overwrite).await;
        assert!(second.is_ok(), "{second:?}");
        assert_eq!(fx.read("/d/f.bin"), b"newer");
        assert!(!fx.exists("/d/f.bin.sshspan-part"));
    }

    /// A resumed `.part` was protected only by its size,
    /// which whoever planted it controls - a regular `.part` the size of a
    /// victim file, swapped for a link to the victim between our LSTAT and
    /// our OPEN, had the upload appended to the victim. The bytes before the
    /// resume point are read back through the opened handle and compared
    /// with the source first; on a mismatch the `.part` goes and the upload
    /// starts over, exclusively.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix2_a_resumed_part_swapped_for_a_link_is_not_appended_to() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        let source = noise(1, AT_WORST + 20);
        let victim = noise(2, AT_WORST + 10);
        fx.write("/d/victim", &victim);
        fx.write("/d/f.bin.sshspan-part", &source[..AT_WORST + 10]);
        fx.knobs.lock().unwrap().swap_for_link_on_open =
            Some(("/d/f.bin.sshspan-part".into(), "victim".into()));

        let offset = upload_via_part(&sftp, "/d/f.bin", &source, ResumeMode::Resume).await;

        assert!(fx.read("/d/victim") == victim, "{offset:?}");
        assert_eq!(offset, Ok(0));
        assert!(fx.read("/d/f.bin") == source);
    }

    /// A `.part` whose bytes are not the start of this source (the
    /// local file changed since, or the `.part` is someone else's) was
    /// continued anyway - a corrupt file that passes the size check. It is
    /// started over now; a genuine partial upload is still continued.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_fix2_a_part_that_is_not_this_upload_is_started_over() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        let source = noise(1, AT_WORST + 20);
        for (seed, goes_on_at) in [(2, 0), (1, 10)] {
            fx.write("/d/f.bin.sshspan-part", &noise(seed, AT_WORST + 10));
            let offset = upload_via_part(&sftp, "/d/f.bin", &source, ResumeMode::Resume).await;
            assert_eq!(offset, Ok(goes_on_at));
            assert!(fx.read("/d/f.bin") == source);
        }
    }

    /// On a server whose attributes carry no file type, every
    /// existing folder looked like "exists but is not a directory", so the
    /// walk gave up at the first level and the upload of a nested file failed
    /// with "No such file". An entry of unknown type is walked through; the
    /// open that follows reports a real obstacle.
    #[cfg(unix)]
    #[tokio::test]
    async fn ru6a_ensure_remote_dir_walks_through_folders_of_an_untyped_server() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.mkdir("/srv/up");
        fx.write("/srv/blocker", b"x");
        fx.knobs.lock().unwrap().untyped_modes = true;

        ensure_remote_dir(&sftp, "/srv/up/a/b/file.txt").await;

        assert!(fx.path("/srv/up/a/b").is_dir(), "{:?}", fx.ops());
        // A file in the way still stops it, without a panic.
        ensure_remote_dir(&sftp, "/srv/blocker/deeper/f.txt").await;
        assert!(!fx.exists("/srv/blocker/deeper"));
    }

    /// `enqueue` stamps every job with
    /// the saved server of its session - and a server copy with its target's
    /// too - and the row it persists keeps them.
    #[test]
    fn ru6a_queued_jobs_carry_the_saved_server_of_each_endpoint() {
        let download = QueuedItem::simple(
            JobKind::Download,
            "s1".into(),
            "Alpha".into(),
            "/local/a".into(),
            "/remote/a".into(),
            1,
        );
        let mut copy = QueuedItem::simple(
            JobKind::ServerCopy,
            "s1".into(),
            "Alpha".into(),
            String::new(),
            "/remote/b".into(),
            2,
        );
        copy.target = Some(ServerCopyTarget {
            session_id: "s2".into(),
            server_name: "Beta".into(),
            remote_path: "/dest/b".into(),
        });
        let orphan = QueuedItem::simple(
            JobKind::Upload,
            "gone".into(),
            "Gamma".into(),
            "/local/c".into(),
            "/remote/c".into(),
            3,
        );
        let items = vec![download, copy, orphan];
        let lookup = |session: &str| match session {
            "s1" => Some("srv-a".to_string()),
            "s2" => Some("srv-b".to_string()),
            _ => None,
        };

        let ids = endpoint_server_ids(&items, lookup);
        assert_eq!(
            ids,
            vec![
                (Some("srv-a".to_string()), None),
                (Some("srv-a".to_string()), Some("srv-b".to_string())),
                (None, None),
            ]
        );
        let jobs: Vec<TransferJob> = items
            .into_iter()
            .zip(ids)
            .enumerate()
            .map(|(i, (item, (server, target)))| new_job(i as u64, item, server, target, true))
            .collect();
        assert_eq!(jobs[1].server_id.as_deref(), Some("srv-a"));
        assert_eq!(jobs[1].target_server_id.as_deref(), Some("srv-b"));
        assert_eq!(jobs[1].target_session_id.as_deref(), Some("s2"));
        assert!(jobs
            .iter()
            .all(|j| j.state == JobState::Queued && j.verify == Some(true)));
        let row = jobs[1].to_row();
        assert_eq!(
            (row.server_id.as_deref(), row.target_server_id.as_deref()),
            (Some("srv-a"), Some("srv-b"))
        );
        assert_eq!(jobs[2].to_row().server_id, None);
    }

    /// The levels `ensure_remote_dir` has to create before an upload can open
    /// `<dir>/<file>.sshspan-part`: every directory above the file, outermost first.
    #[test]
    fn remote_parent_chain_lists_every_level_outermost_first() {
        assert_eq!(
            remote_parent_chain("/srv/up/a/b/file.txt"),
            vec!["/srv", "/srv/up", "/srv/up/a", "/srv/up/a/b"]
        );
        // A file directly under the root has nothing to create.
        assert!(remote_parent_chain("/file.txt").is_empty());
        assert!(remote_parent_chain("/").is_empty());
        assert!(remote_parent_chain("").is_empty());
        assert!(remote_parent_chain("file.txt").is_empty());
        // Empty segments from doubled slashes collapse.
        assert_eq!(remote_parent_chain("//srv//x/f"), vec!["/srv", "/srv/x"]);
    }

    /// Relative remote paths resolve against the session's start directory, so
    /// the chain must stay relative: the old walk prefixed `/` and would have
    /// created `/a/b` instead of `a/b`.
    #[test]
    fn remote_parent_chain_keeps_relative_paths_relative() {
        assert_eq!(remote_parent_chain("a/b/f"), vec!["a", "a/b"]);
        assert_eq!(remote_parent_chain("a/f"), vec!["a"]);
    }

    // ── preserve timestamps on downloads (A7-36) ─────────────────────────────

    #[test]
    fn preservable_mtime_ignores_missing_and_zero() {
        assert_eq!(preservable_mtime(Some(1_600_000_000)), Some(1_600_000_000));
        assert_eq!(preservable_mtime(None), None);
        assert_eq!(preservable_mtime(Some(0)), None);
    }

    #[test]
    fn set_local_mtime_stamps_a_finished_file() {
        let dir = std::env::temp_dir().join(format!("sshspan-mtime-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("f.bin");
        std::fs::write(&file, b"payload").unwrap();

        set_local_mtime(&file, 1_600_000_000).expect("set mtime");

        let modified = std::fs::metadata(&file).unwrap().modified().unwrap();
        assert_eq!(
            modified
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            1_600_000_000
        );
        // Only the timestamp changed.
        assert_eq!(std::fs::read(&file).unwrap(), b"payload");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn set_local_mtime_reports_a_missing_file() {
        let missing = std::env::temp_dir().join(format!("sshspan-nope-{}", uuid::Uuid::new_v4()));
        assert!(set_local_mtime(&missing, 1_600_000_000).is_err());
    }

    // ── copy loop: short-copy detection (A7-18) ──────────────────────────────

    /// Drive `copy_chunks` over an in-memory source with no progress sink and
    /// no throttle, returning the result and what reached the writer.
    async fn run_copy(
        source: Vec<u8>,
        max_read: Option<u64>,
        cancel: bool,
        pause: bool,
    ) -> (Result<u64, String>, Vec<u8>) {
        let mut reader = std::io::Cursor::new(source);
        let mut sink: Vec<u8> = Vec::new();
        let result = copy_chunks(
            &mut reader,
            &mut sink,
            &AtomicBool::new(cancel),
            &AtomicBool::new(pause),
            max_read,
            0,
            |_, _| {},
            |_| async {},
        )
        .await;
        (result, sink)
    }

    #[tokio::test]
    async fn copy_chunks_copies_a_complete_source() {
        let data: Vec<u8> = (0..=255u8).cycle().take(600 * 1024).collect(); // > 2 chunks
        let (result, sink) = run_copy(data.clone(), Some(data.len() as u64), false, false).await;
        assert_eq!(result, Ok(data.len() as u64));
        assert_eq!(sink, data);
    }

    /// The bytes after the last report used to go unsaid: a file that was checked
    /// afterwards looked as if it was still copied. Now the last report has them all.
    #[tokio::test]
    async fn the_last_report_of_a_copy_is_the_whole_file() {
        let size = 600 * 1024_u64; // three reads
        let first = AtomicBool::new(true);
        let mut reports = Vec::new();
        let copied = copy_chunks(
            &mut std::io::Cursor::new(vec![7u8; size as usize]),
            &mut Vec::new(),
            &AtomicBool::new(false),
            &AtomicBool::new(false),
            Some(size),
            1000,
            |position, _| reports.push(position),
            // Slow until the first report is due, then too quick for another one.
            |_| {
                let wait = if first.swap(false, Ordering::SeqCst) {
                    210
                } else {
                    0
                };
                tokio::time::sleep(std::time::Duration::from_millis(wait))
            },
        )
        .await;
        assert_eq!(copied, Ok(size));
        assert_eq!(reports.first(), Some(&(1000 + 256 * 1024)));
        assert_eq!(reports.last(), Some(&(1000 + size)));
    }

    /// Reads are clamped to the expected size (the EOF-crossing-read defence):
    /// a source LONGER than expected is not an error, the surplus is simply not
    /// requested.
    #[tokio::test]
    async fn copy_chunks_clamps_reads_to_the_expected_size() {
        let (result, sink) = run_copy(vec![9u8; 100], Some(40), false, false).await;
        assert_eq!(result, Ok(40));
        assert_eq!(sink.len(), 40);
    }

    /// A7-18: the source hit EOF before the expected number of bytes - a remote
    /// file truncated/rotated mid-download, a server answering early EOF, a
    /// local file that shrank during an upload. That used to return `Ok` and
    /// the job finished as Done with a short destination and no warning.
    #[tokio::test]
    async fn copy_chunks_reports_an_early_eof_as_incomplete() {
        let (result, sink) = run_copy(vec![7u8; 10], Some(100), false, false).await;
        let err = result.expect_err("a short copy must not look like success");
        assert!(
            err.starts_with("incomplete transfer"),
            "unexpected message: {err}"
        );
        assert!(err.contains("10 of 100"), "unexpected message: {err}");
        // What did arrive is still flushed, so a Resume can continue from it.
        assert_eq!(sink.len(), 10);
    }

    /// A source that ended EARLY is not a read-blocked channel: the Send-to
    /// leg must not respond by re-reading the whole file over the interactive
    /// channel (which would just end early again). The decision is made on the
    /// REAL error `copy_chunks` produces, so a rewording cannot silently break it.
    #[tokio::test]
    async fn an_early_eof_is_not_retried_on_the_interactive_channel() {
        let (result, _) = run_copy(vec![7u8; 10], Some(100), false, false).await;
        let err = result.expect_err("a short copy");

        assert!(is_incomplete_transfer(&err), "{err}");
        assert!(
            !leg1_retries_on_interactive_channel(&err),
            "an early EOF must stop the leg, not trigger a full re-read: {err}"
        );
    }

    /// What the fallback is FOR keeps working: a rejected read (the server
    /// failing a read on the fresh channel) is retried on the browse channel;
    /// a user's pause/cancel never is.
    #[test]
    fn read_failures_still_retry_on_the_interactive_channel() {
        for msg in [
            "SFTP server returned Failure (code 4) with no further detail (at offset 0, len 262144)",
            "Permission denied (code 3): no (at offset 4096, len 262144)",
        ] {
            assert!(leg1_retries_on_interactive_channel(msg), "{msg}");
        }
        assert!(!leg1_retries_on_interactive_channel(CANCELLED_SENTINEL));
        assert!(!leg1_retries_on_interactive_channel(PAUSED_SENTINEL));
    }

    /// `u64::MAX` is the "remote size unknown" sentinel: reading until a real
    /// EOF is the only option there, so a short source is not an error.
    #[tokio::test]
    async fn copy_chunks_does_not_check_an_unknown_size() {
        let (result, sink) = run_copy(vec![1u8; 10], Some(u64::MAX), false, false).await;
        assert_eq!(result, Ok(10));
        assert_eq!(sink.len(), 10);
    }

    /// The pause/cancel sentinels still win over everything else (the
    /// completeness check must not turn a user-requested stop into a failure).
    #[tokio::test]
    async fn copy_chunks_honours_cancel_and_pause() {
        let (result, sink) = run_copy(vec![1u8; 10], Some(10), true, false).await;
        assert_eq!(result, Err(CANCELLED_SENTINEL.to_string()));
        assert!(sink.is_empty());
        let (result, sink) = run_copy(vec![1u8; 10], Some(10), false, true).await;
        assert_eq!(result, Err(PAUSED_SENTINEL.to_string()));
        assert!(sink.is_empty());
    }

    /// Minimal `TransferJob` for tests that only care about a couple of
    /// fields (state/retry_at) - every field still needs a value since this
    /// struct is never constructed outside `sftp::queue` (see `QueuedItem`'s
    /// doc comment), so there's no `Default` impl to lean on elsewhere.
    fn test_job(id: u64, state: JobState) -> TransferJob {
        TransferJob {
            id,
            kind: JobKind::Upload,
            session_id: "s1".into(),
            server_name: "srv".into(),
            server_id: Some("server-1".into()),
            local_path: "/local/a".into(),
            remote_path: "/remote/a".into(),
            size: 100,
            bytes_done: 0,
            state,
            error: None,
            cancel: None,
            pause: None,
            remove: false,
            waits: false,
            finishing: false,
            placed: false,
            source: None,
            started_at: None,
            ended_at: None,
            target_session_id: None,
            target_server_name: None,
            target_server_id: None,
            target_remote_path: None,
            resume: None,
            on_exists: OnExists::Ask,
            exists: false,
            preserve_ts: None,
            attempts: 0,
            retry_at: None,
            verify: None,
            last_persist_at: None,
        }
    }

    // ── a lost connection ────────────────────────────────────────────────────

    /// The jobs as the page sees them. "waits": paused until its server is connected.
    fn listed(q: &TransferQueue) -> Vec<String> {
        let state = |j: &serde_json::Value| match j["waits"] == true {
            true => "waits".to_string(),
            false => j["state"].as_str().unwrap().to_string(),
        };
        let jobs = q.list_event().jobs;
        jobs.iter()
            .map(|j| format!("{} {}", j["id"], state(j)))
            .collect()
    }

    /// Jobs 1 and 2 run and 3 waits on session "s1"; the user has paused 4, and 5
    /// while it runs. 6 and 7 are on another server, 8 has failed.
    fn busy_queue() -> TransferQueue {
        use JobState::*;
        let states = [
            Active, Active, Queued, Paused, Active, Active, Queued, Failed,
        ];
        let mut jobs: Vec<_> = (1..).zip(states).map(|(id, s)| test_job(id, s)).collect();
        for job in &mut jobs {
            if job.state == Active {
                job.cancel = Some(Arc::default());
                job.pause = Some(Arc::new(AtomicBool::new(job.id == 5)));
                job.resume = Some(ResumeMode::Overwrite);
            }
            if job.id == 6 || job.id == 7 {
                job.session_id = "s2".into();
                job.server_id = Some("server-2".into());
            }
        }
        jobs[2].attempts = 2;
        jobs[2].retry_at = Some(std::time::SystemTime::now());
        jobs[2].error = Some("Timeout - retrying (2/3)".into());
        let q = TransferQueue::new();
        q.add(jobs, 0, |_| true, |_| ()).unwrap();
        q
    }

    /// What `finish_job` does when the workers have seen their flags.
    fn workers_stop(q: &TransferQueue) {
        q.change(None, |j| {
            if j.must_stop() {
                j.settle(j.end_state(JobState::Paused));
            }
            remove_stopped(j)
        });
    }

    /// A session has ended, as [`session_ended`] tells the jobs.
    fn ended(q: &TransferQueue, session: &str, lost: bool) -> bool {
        stop_jobs(&mut q.jobs.lock().unwrap(), session, lost)
    }

    /// [`dispatch`] looks for the jobs that can go on over these sessions.
    fn connected(q: &TransferQueue, live: &[LiveSession]) -> bool {
        go_on(&mut q.jobs.lock().unwrap(), live)
    }

    /// The jobs of a lost connection pause, and none fails. A new connection to the same
    /// saved server resumes exactly these: what the user paused stays paused.
    #[test]
    fn a_reconnect_resumes_what_the_lost_connection_stopped() {
        let q = busy_queue();
        assert!(ended(&q, "s1", true));
        workers_stop(&q);
        let lost = [
            "1 waits", "2 waits", "3 waits", "4 paused", "5 paused", "6 active", "7 queued",
            "8 failed",
        ];
        assert_eq!(listed(&q), lost);
        assert!(!ended(&q, "s1", true), "nothing is left to pause");

        assert!(!connected(&q, &[live("s2", "server-2", 1)]));
        assert_eq!(listed(&q), lost);

        let both = [live("s2", "server-2", 1), live("s9", "server-1", 9)];
        assert!(connected(&q, &both));
        assert_eq!(listed(&q)[..3], ["1 queued", "2 queued", "3 queued"]);
        assert_eq!(listed(&q)[3..], lost[3..]);
        let jobs = q.jobs.lock().unwrap();
        assert_eq!(jobs[0].session_id, "s9");
        assert_eq!(jobs[0].resume, Some(ResumeMode::Resume));
        assert_eq!((jobs[2].resume, jobs[2].attempts), (None, 0));
        assert_eq!((&jobs[2].error, jobs[2].retry_at), (&None, None));
    }

    /// After a lock that stops the files, "Pause all", Pause on one file and every end of a
    /// session that is not a loss nothing goes on by itself, whether it comes before the
    /// drop, after it or while the workers still stop.
    #[test]
    fn a_pause_after_a_lost_connection_is_for_good() {
        let back = [live("s9", "server-1", 9), live("s8", "server-2", 9)];
        let paused =
            |ids: &[u64]| -> Vec<_> { ids.iter().map(|i| format!("{i} paused")).collect() };
        for workers_first in [true, false] {
            let q = busy_queue();
            ended(&q, "s1", true);
            if workers_first {
                workers_stop(&q);
            }
            let changed = q.change(None, pause);
            workers_stop(&q);
            if workers_first {
                assert_eq!(changed, [1, 2, 3, 7], "their rows say it too");
            }
            assert!(!connected(&q, &back));
            assert_eq!(listed(&q)[..7], paused(&[1, 2, 3, 4, 5, 6, 7]));
        }
        // A drop that is noticed only after the lock marks nothing.
        let q = busy_queue();
        q.change(None, pause);
        assert!(!ended(&q, "s1", true));
        workers_stop(&q);
        assert!(!connected(&q, &back));

        // Disconnect, and the dead tab that is closed.
        for dropped_first in [false, true] {
            let q = busy_queue();
            if dropped_first {
                ended(&q, "s1", true);
                workers_stop(&q);
            }
            assert!(ended(&q, "s1", false));
            workers_stop(&q);
            assert!(!connected(&q, &back));
            assert_eq!(listed(&q)[..5], paused(&[1, 2, 3, 4, 5]));
        }
    }

    /// Rows that are selected together can be of every kind. Pause, Cancel and Remove take
    /// those that wait for their connection, and they do not come back after that. Resume
    /// and Retry do not start them: their server is not there.
    #[test]
    fn a_selection_can_have_files_that_wait() {
        let run = |change: &dyn Fn(&mut TransferJob) -> Change| {
            let q = busy_queue();
            ended(&q, "s1", true);
            workers_stop(&q);
            let changed = q.change(Some(&[1, 3, 4, 7, 8]), change);
            let after = listed(&q);
            connected(&q, &[live("s9", "server-1", 9)]);
            (changed, after, listed(&q))
        };
        let other = [live("s2", "server-2", 1)];

        let (changed, after, back) = run(&pause);
        assert_eq!(changed, [1, 3, 7]);
        assert_eq!(after[..4], ["1 paused", "2 waits", "3 paused", "4 paused"]);
        assert_eq!(back[..4], ["1 paused", "2 queued", "3 paused", "4 paused"]);

        let (changed, after, back) = run(&|j| cancel(j, false));
        assert_eq!(changed, [1, 3, 4, 7]);
        assert_eq!(after[..3], ["1 cancelled", "2 waits", "3 cancelled"]);
        assert_eq!(back[..3], ["1 cancelled", "2 queued", "3 cancelled"]);

        let (changed, _, back) = run(&|j| cancel(j, true));
        assert_eq!(changed, [1, 3, 4, 7]);
        assert_eq!(back, ["2 queued", "5 paused", "6 active", "8 failed"]);

        let (_, after, back) = run(&|j| resume(j, &other));
        assert_eq!(after[..4], ["1 waits", "2 waits", "3 waits", "4 paused"]);
        assert_eq!(back[..3], ["1 queued", "2 queued", "3 queued"]);

        let (changed, after, _) = run(&|j| retry(j, &other, None));
        assert_eq!(changed, [8]);
        assert_eq!(after[..3], ["1 waits", "2 waits", "3 waits"]);
    }

    /// The mark is about one pause. It must not turn up again after Cancel and Retry.
    #[test]
    fn a_cancelled_job_does_not_wait_for_its_connection() {
        let q = busy_queue();
        ended(&q, "s1", true);
        workers_stop(&q);
        let mut jobs = q.jobs.lock().unwrap();
        jobs[0].settle(JobState::Cancelled);
        retry_failed(&mut jobs[0], &[live("s9", "server-1", 9)], None);
        assert_eq!((jobs[0].state, jobs[0].waits), (JobState::Queued, false));
    }

    /// A "Send to" waits for the server that was lost, whichever of the two it is, and
    /// goes on when both are connected. When the user ends the other one, it is his.
    #[test]
    fn a_send_to_waits_for_both_servers() {
        for (lost, other) in [("s1", "s2"), ("s2", "s1")] {
            let copy = || {
                let mut copy = test_job(1, JobState::Queued);
                copy.kind = JobKind::ServerCopy;
                copy.target_session_id = Some("s2".into());
                copy.target_server_id = Some("server-2".into());
                let q = TransferQueue::new();
                q.add(vec![copy], 0, |_| true, |_| ()).unwrap();
                q
            };
            let both = [live("s9", "server-1", 9), live("s8", "server-2", 9)];
            let q = copy();
            assert!(ended(&q, lost, true));
            for one in &both {
                connected(&q, std::slice::from_ref(one));
                assert_eq!(listed(&q), ["1 waits"], "without the other server");
            }
            assert!(connected(&q, &both));
            assert_eq!(listed(&q), ["1 queued"]);

            // One is back and is ended again, by the user.
            for back in &both {
                let q = copy();
                ended(&q, "s1", true);
                ended(&q, "s2", true);
                assert!(
                    connected(&q, std::slice::from_ref(back)),
                    "the page is told"
                );
                assert_eq!(listed(&q), ["1 waits"]);
                assert!(ended(&q, &back.session_id, false));
                assert!(!connected(
                    &q,
                    &[live("s7", "server-1", 7), live("s6", "server-2", 6)]
                ));
                assert_eq!(listed(&q), ["1 paused"]);
            }

            let q = copy();
            ended(&q, lost, true);
            assert!(ended(&q, other, false));
            assert!(!connected(&q, &both));
            assert_eq!(listed(&q), ["1 paused"]);
        }
    }

    /// The last step can replace a file, so it goes to its end. An upload cannot end it
    /// without its connection.
    #[test]
    fn a_worker_is_not_stopped_in_its_last_step() {
        for (kind, stopped_by_a_loss) in [
            (JobKind::Upload, true),
            (JobKind::Download, false),
            (JobKind::ServerCopy, false),
        ] {
            let q = busy_queue();
            let must_stop = || q.jobs.lock().unwrap()[0].must_stop();
            q.jobs.lock().unwrap()[0].kind = kind;
            assert!(!must_stop());
            cancel(&mut q.jobs.lock().unwrap()[0], false);
            assert!(must_stop());
            q.finishing(1);
            ended(&q, "s1", false);
            assert!(!must_stop());
            q.part_complete(1); // the step has failed, and the worker only looks
            assert!(must_stop());

            let q = busy_queue();
            let must_stop = || q.jobs.lock().unwrap()[0].must_stop();
            q.jobs.lock().unwrap()[0].kind = kind;
            q.finishing(1);
            ended(&q, "s1", true);
            assert_eq!(must_stop(), stopped_by_a_loss, "{kind:?}");
        }
        let source = include_str!("queue.rs");
        let code = source.split("\nmod tests {").next().unwrap();
        // Every attempt begins without it.
        assert!(body(code, "pub fn dispatch<").contains("j.finishing = false;"));
        // A block that a download wrote can still be on its way to the disk. An attempt
        // that begins before it is there would have it twice.
        let job = body(code, "async fn run_job<");
        let at = |text| job.find(text).expect(text);
        assert!(at("= stopped(&app, job_id)") < at("file.flush().await"));
        assert!(at("file.flush().await") < at("match result {"));
    }

    // ── the queue as it runs in the app ──────────────────────────────────────

    /// The queue with its workers and a server that is a folder: sessions are real
    /// entries of the registry, and every transfer gets its own channel.
    #[cfg(unix)]
    struct Rig {
        app: tauri::App<tauri::test::MockRuntime>,
        fx: Arc<crate::sftp::testkit::Fixture>,
        dir: std::path::PathBuf,
        /// The sessions whose connection broke, before their task has seen it.
        lost: Arc<Mutex<HashSet<String>>>,
        /// A session that gives no channels: its shell has just ended.
        deaf: AtomicBool,
    }

    #[cfg(unix)]
    impl Rig {
        async fn new() -> Self {
            let dir = scratch();
            let (_, fx) = crate::sftp::testkit::serve().await;
            Rig {
                app: Self::start(&dir),
                fx: Arc::new(fx),
                dir,
                lost: Arc::default(),
                deaf: AtomicBool::default(),
            }
        }

        /// The app with the database in `dir`.
        fn start(dir: &std::path::Path) -> tauri::App<tauri::test::MockRuntime> {
            let db = crate::db::Database::open_at(dir.join("app.db")).unwrap();
            let app = tauri::test::mock_app();
            app.manage(crate::AppState { db });
            app.manage(Arc::new(SessionRegistry::new()));
            app.manage(crate::sftp::SftpRegistry::new());
            app.manage(TransferQueue::new());
            app.manage(crate::quick_connect::EphemeralRegistry::new());
            app.manage(crate::commands::VaultPasswordStore::new());
            app.state::<crate::commands::VaultPasswordStore>()
                .set("password".into());
            app
        }

        /// The app as it is after a restart, with the same server.
        fn started_again(&self) -> Self {
            Rig {
                app: Self::start(&self.dir),
                fx: self.fx.clone(),
                dir: scratch(),
                lost: Arc::default(),
                deaf: AtomicBool::default(),
            }
        }

        /// A session as `start_interactive` registers it.
        fn register(&self, session: &str) {
            self.register_on(session, "server-1");
        }

        fn register_on(&self, session: &str, server: &str) {
            let (input_tx, _) = tokio::sync::mpsc::unbounded_channel();
            let (resize_tx, _) = tokio::sync::mpsc::unbounded_channel();
            let (sftp_tx, mut requests) = tokio::sync::mpsc::unbounded_channel();
            let (fx, deaf) = (self.fx.clone(), self.deaf.load(Ordering::SeqCst));
            tokio::spawn(async move {
                while let Some(reply) = requests.recv().await {
                    let reply: tokio::sync::oneshot::Sender<_> = reply;
                    if deaf {
                        continue;
                    }
                    let _ = reply.send(Ok(crate::sftp::testkit::connect(&fx).await));
                }
            });
            let (lost, id) = (self.lost.clone(), session.to_string());
            self.registry().insert(crate::ssh_client::SessionHandle {
                session_id: session.into(),
                connection: crate::ssh_client::Connection {
                    server_id: server.into(),
                    server_name: "shop".into(),
                    started_at_ms: 0,
                    sftp_tx,
                    is_lost: Box::new(move || lost.lock().unwrap().contains(&id)),
                },
                host: "127.0.0.1".into(),
                port: 22,
                input_tx,
                resize_tx,
                taken: false,
            });
        }

        /// A session that the page has, as `terminal_resize` says.
        fn connect(&self, session: &str) {
            self.connect_to(session, "server-1");
        }

        fn connect_to(&self, session: &str, server: &str) {
            self.register_on(session, server);
            assert!(self.registry().take(session));
            dispatch(self.app.handle());
        }

        fn registry(&self) -> Arc<SessionRegistry> {
            self.app.state::<Arc<SessionRegistry>>().inner().clone()
        }

        /// The network goes, and the task of the session sees it.
        fn drop_line(&self, session: &str) {
            self.lost.lock().unwrap().insert(session.into());
            self.fx.cut();
            self.end(session, true);
        }

        /// What the task of a session does at its end, and Disconnect.
        fn end(&self, session: &str, lost: bool) {
            session_ended(self.app.handle(), session, lost);
        }

        /// [`Rig::connect`], with `meanwhile` on another thread. That one can take the
        /// session away.
        fn connect_during(
            &self,
            session: &str,
            meanwhile: impl FnOnce(tauri::AppHandle<tauri::test::MockRuntime>) + Send,
        ) {
            self.register(session);
            let app = self.app.handle().clone();
            std::thread::scope(|s| {
                s.spawn(move || meanwhile(app));
                if self.registry().take(session) {
                    dispatch(self.app.handle());
                }
            });
        }

        /// Upload `n` files of `size` bytes over a session.
        fn upload(&self, session: &str, n: u32, size: usize) {
            self.send(session, n, size, OnExists::Ask);
        }

        fn send(&self, session: &str, n: u32, size: usize, on_exists: OnExists) {
            self.send_files(session, 0..n, size, on_exists);
        }

        fn send_files(
            &self,
            session: &str,
            ids: impl IntoIterator<Item = u32>,
            size: usize,
            on_exists: OnExists,
        ) {
            let items = ids.into_iter().map(|i| {
                let local = self.dir.join(format!("f{i}"));
                std::fs::write(&local, noise(i, size)).unwrap();
                let mut item = QueuedItem::simple(
                    JobKind::Upload,
                    session.into(),
                    "shop".into(),
                    local.display().to_string(),
                    format!("/f{i}"),
                    size as u64,
                );
                item.on_exists = on_exists;
                item
            });
            enqueue(self.app.handle(), items.collect()).unwrap();
        }

        /// Upload `source` to "/to", or send it there from "/from".
        fn send_one(&self, kind: JobKind, source: &[u8], on_exists: OnExists, verify: bool) {
            let upload = kind == JobKind::Upload;
            let local = self.dir.join("from");
            let from = if upload {
                &local
            } else {
                &self.fx.path("/from")
            };
            std::fs::write(from, source).unwrap();
            set_local_mtime(from, 1_600_000_000).unwrap();
            let verified = if verify { "true" } else { "false" };
            let db = &self.app.state::<crate::AppState>().db;
            db.set_config("setting.sftpVerifyTransfers", verified)
                .unwrap();
            let mut item = QueuedItem::simple(
                kind,
                "s1".into(),
                "shop".into(),
                local.display().to_string(),
                if upload { "/to" } else { "/from" }.into(),
                source.len() as u64,
            );
            item.on_exists = on_exists;
            item.preserve_ts = Some(true);
            item.target = (!upload).then(|| ServerCopyTarget {
                session_id: "s1".into(),
                server_name: "shop".into(),
                remote_path: "/to".into(),
            });
            enqueue(self.app.handle(), vec![item]).unwrap();
        }

        /// [`Rig::send_one`] with a server that hangs in the last step, so the connection is
        /// lost. The next attempt has opened its `.part` and waits (`stall`) when the old
        /// request gives that the name. It runs in the session "s2".
        async fn late_rename(
            &self,
            kind: JobKind,
            source: &[u8],
            on_exists: OnExists,
            verify: bool,
        ) {
            let request = last_step(on_exists);
            if request == "posix-rename" {
                self.fx.write("/to", b"old");
                set_local_mtime(&self.fx.path("/to"), 1_000_000_000).unwrap();
            }
            let ever = std::time::Duration::from_secs(60);
            let knobs = &self.fx.knobs;
            knobs.lock().unwrap().late = vec![(request, ever)];
            knobs.lock().unwrap().patience = Some(1);
            self.connect("s1");
            self.send_one(kind, source, on_exists, verify);
            self.until_job(|_| knobs.lock().unwrap().late.is_empty())
                .await;
            self.drop_line("s1");
            self.until_count("1 waits").await;
            knobs.lock().unwrap().patience = None;
            self.stall(true);
            self.connect("s2");
            self.until_job(|j| !j.placed).await; // it has opened the `.part`
            knobs.lock().unwrap().hurry = true;
            self.until_job(|_| !self.fx.exists("/to.sshspan-part"))
                .await;
            assert!(self.fx.exists("/to"));
        }

        /// Until `seen` is true of the only job.
        async fn until_job(&self, seen: impl Fn(&TransferJob) -> bool) {
            let start = std::time::Instant::now();
            while !seen(&self.app.state::<TransferQueue>().jobs.lock().unwrap()[0]) {
                assert!(start.elapsed().as_secs() < 20, "{}", self.reasons());
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        }

        /// The files `ids` are on the server as [`Rig::upload`] made them.
        fn assert_sent(&self, ids: impl IntoIterator<Item = u32>, size: usize) {
            for i in ids {
                assert!(
                    self.fx.read(&format!("/f{i}")) == noise(i, size),
                    "f{i} differs"
                );
            }
        }

        /// Until the server has fallen silent (see `Knobs::silent_from`) and has carried
        /// out what still reached it. Later clients get answers again.
        async fn until_silent(&self) {
            let start = std::time::Instant::now();
            while !self.fx.knobs.lock().unwrap().silent {
                assert!(start.elapsed().as_secs() < 20, "{}", self.reasons());
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }

        fn stall(&self, on: bool) {
            self.fx.knobs.lock().unwrap().writes_stall = on;
        }

        fn listed(&self) -> Vec<String> {
            listed(&self.app.state::<TransferQueue>())
        }

        async fn until(&self, want: &[&str]) {
            let start = std::time::Instant::now();
            while self.listed() != want {
                assert!(start.elapsed().as_secs() < 20, "{}", self.reasons());
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        }

        /// How many jobs are in each state: "4 active, 6 queued".
        fn count(&self) -> String {
            let listed = self.listed();
            ["active", "queued", "waits", "paused", "done", "failed"]
                .into_iter()
                .map(|state| (listed.iter().filter(|j| j.ends_with(state)).count(), state))
                .filter(|(n, _)| *n > 0)
                .map(|(n, state)| format!("{n} {state}"))
                .collect::<Vec<_>>()
                .join(", ")
        }

        /// All jobs with their notes, for a wait that has failed.
        fn reasons(&self) -> String {
            let jobs = self.app.state::<TransferQueue>().list_event().jobs;
            let note = |j: &serde_json::Value| format!("{} {} {}", j["id"], j["state"], j["error"]);
            jobs.iter().map(note).collect::<Vec<_>>().join(", ")
        }

        async fn until_count(&self, want: &str) {
            let start = std::time::Instant::now();
            while self.count() != want {
                assert!(start.elapsed().as_secs() < 20, "{}", self.reasons());
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        }

        /// Nothing changes for longer than a worker needs to see its flags.
        async fn stays(&self, want: &str) {
            for _ in 0..30 {
                assert_eq!(self.count(), want);
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }

        /// Until the table has so many rows, whatever they say.
        async fn until_saved(&self, rows: i64) {
            let db = &self.app.state::<crate::AppState>().db;
            let ended = ["done", "failed", "cancelled"];
            let start = std::time::Instant::now();
            loop {
                let ended = ended.map(|state| db.count_queue_jobs_in(state));
                let have = unfinished(db).len() as i64 + ended.iter().sum::<i64>();
                if have == rows {
                    return;
                }
                assert!(start.elapsed().as_secs() < 20, "{have} rows");
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        }
    }

    #[cfg(unix)]
    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// What the lock of the vault does with sessions and transfers (`lock_vault`), when
    /// they do not go on.
    #[cfg(unix)]
    fn lock(app: &tauri::AppHandle<tauri::test::MockRuntime>) {
        lock_vault(app, false);
    }

    #[cfg(unix)]
    fn lock_vault(app: &tauri::AppHandle<tauri::test::MockRuntime>, go_on: bool) -> String {
        app.state::<crate::quick_connect::EphemeralRegistry>()
            .clear();
        end_sessions(app);
        app.state::<crate::commands::VaultPasswordStore>().clear();
        vault_locked(app, go_on)
    }

    /// Transfers and a lock of the vault that does not stop them.
    #[cfg(unix)]
    impl Rig {
        /// What the audit log says of the lock.
        fn lock(&self) -> String {
            lock_vault(self.app.handle(), true)
        }

        fn unlock(&self) {
            self.app
                .state::<crate::commands::VaultPasswordStore>()
                .set("password".into());
        }

        /// A server of Quick connect that was not saved: its id.
        fn unsaved_server(&self) -> String {
            use crate::quick_connect::{EphemeralRegistry, EphemeralServer};
            let now = chrono::Utc::now();
            let server = EphemeralServer {
                record: crate::db::ServerRecord {
                    id: String::new(),
                    name: "shop".into(),
                    host: "127.0.0.1".into(),
                    port: 22,
                    username: "me".into(),
                    key_id: None,
                    pem_path: None,
                    auth_method: "password".into(),
                    saved_password: None,
                    category_id: None,
                    color: None,
                    last_connected_at: None,
                    created_at: now,
                    updated_at: now,
                    bitwarden_id: None,
                    bitwarden_revision_ts: None,
                    bitwarden_updated_at: None,
                },
                password: None,
                proposal: None,
            };
            let unsaved = self.app.state::<EphemeralRegistry>();
            unsaved.insert(server).unwrap()
        }

        /// What the task of a session asks once a second after a lock.
        fn needed(&self, session: &str) -> bool {
            still_needed(self.app.handle(), session)
        }

        /// Until no file needs a session that a lock has kept. Then nothing knows it any more.
        async fn until_over(&self, session: &str) {
            let start = std::time::Instant::now();
            while self.needed(session) {
                assert!(start.elapsed().as_secs() < 20, "{}", self.reasons());
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            assert_eq!(self.registry().is_lost(session), None);
        }

        /// The locked screen: how many files are left, and how many wait for a connection.
        fn numbers(&self) -> (usize, usize) {
            let q = self.app.state::<TransferQueue>();
            (q.left(), q.waiting())
        }

        /// Put jobs in the list that no worker has begun.
        fn list(&self, jobs: Vec<TransferJob>) {
            let q = self.app.state::<TransferQueue>();
            q.jobs.lock().unwrap().extend(jobs);
        }

        /// A job of session "s1" that sends `file` to the server of session "s2".
        fn send_to(&self, file: &str) {
            let mut item = QueuedItem::simple(
                JobKind::ServerCopy,
                "s1".into(),
                "shop".into(),
                String::new(),
                file.into(),
                0,
            );
            item.target = Some(ServerCopyTarget {
                session_id: "s2".into(),
                server_name: "store".into(),
                remote_path: format!("{file}.copy"),
            });
            enqueue(self.app.handle(), vec![item]).unwrap();
        }
    }

    /// More bytes than are on their way at once: a worker whose writes get no answer still
    /// has some to send.
    #[cfg(unix)]
    const HALF_WAY: usize = 3_000_000;

    /// Four files run and two wait. One that runs and one that waits are removed, and
    /// one that runs is cancelled with its X.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_job_that_is_removed_stops_its_worker_and_leaves() {
        let rig = Rig::new().await;
        rig.connect("s1");
        rig.stall(true);
        rig.upload("s1", 6, HALF_WAY);
        cancel_jobs(rig.app.handle(), &[0, 4], true);
        cancel_jobs(rig.app.handle(), &[1], false);
        assert!(!rig.listed().iter().any(|job| job.starts_with('4')));
        rig.stall(false);
        rig.until(&["1 cancelled", "2 done", "3 done", "5 done"])
            .await;
        rig.assert_sent([2, 3, 5], HALF_WAY);
        for i in [0, 1, 4] {
            assert!(!rig.fx.exists(&format!("/f{i}")), "f{i} was not sent");
        }
        rig.until_saved(4).await;
    }

    /// "Cancel all" while "Send to" still reads the folder: the files that it has found
    /// stop and leave, those that it finds later do not come, and the user is told.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn cancel_all_ends_a_send_to_that_still_reads_its_folder() {
        let rig = Rig::new().await;
        for file in ["one/a", "one/b", "two/a", "two/b"] {
            rig.fx.write(&format!("/shop/{file}"), &noise(1, HALF_WAY));
        }
        rig.connect("s1");
        rig.connect("s2");
        rig.stall(true);
        // The folder itself and the first one in it.
        rig.fx.knobs.lock().unwrap().listings_left = Some(2);
        let send = tokio::spawn(crate::commands::sftp::server_copy(
            rig.app.handle().clone(),
            "s1".into(),
            "/shop".into(),
            "s2".into(),
            "/backup".into(),
            None,
            None,
        ));
        rig.until(&["0 active", "1 active"]).await;
        cancel_all(rig.app.handle());
        rig.fx.knobs.lock().unwrap().listings_left = None;
        assert_eq!(
            send.await.unwrap().unwrap_err().0,
            "The rest of /shop is not sent. Cancel all removed these files too, while they \
             were looked up."
        );
        rig.stall(false);
        rig.until(&[]).await;
        rig.until_saved(0).await;
        for file in ["one/a", "one/b", "two/a", "two/b"] {
            assert!(!rig.fx.exists(&format!("/backup/shop/{file}")), "{file}");
        }
    }

    /// Resume beside a lock of the vault. When the lock comes first, the session has ended
    /// and nothing is queued. When it comes last, the session stays for the files, or they
    /// are paused again. None fails.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn resume_and_lock_do_not_cross() {
        let rig = Rig::new().await;
        rig.connect("s1");
        rig.list(vec![test_job(1, JobState::Paused)]);
        rig.lock();
        resume_jobs(rig.app.handle(), None);
        assert_eq!(rig.count(), "1 paused");
        assert!(rig.reasons().contains("Reconnect to"), "{}", rig.reasons());

        for round in 0..60 {
            let go_on = round % 3 > 0;
            let rig = Rig::new().await;
            rig.connect("s1");
            rig.stall(true);
            rig.upload("s1", 6, 1000);
            pause_all(rig.app.handle());
            rig.until_count("6 paused").await;
            let app = rig.app.handle();
            std::thread::scope(|s| {
                s.spawn(|| resume_jobs(app, None));
                s.spawn(|| lock_vault(app, go_on));
            });
            // Nothing is done yet, because the server is stalled.
            let lock_was_first = rig.count() == "6 paused";
            rig.stall(false);
            let start = std::time::Instant::now();
            let ended = loop {
                let now = rig.count();
                if !now.contains("active") && !now.contains("queued") {
                    break now;
                }
                assert!(start.elapsed().as_secs() < 20, "{}", rig.reasons());
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            };
            if go_on {
                let want = if lock_was_first { "6 paused" } else { "6 done" };
                assert_eq!(ended, want, "{}", rig.reasons());
            }
            assert!(!ended.contains("failed") && !ended.contains("waits"));
            assert!(!rig.needed("s1"));
        }
    }

    /// A quit while "Cancel all" is still being saved: the next start lists nothing.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_quit_during_the_save_brings_nothing_back() {
        let rig = Rig::new().await;
        let q = rig.app.state::<TransferQueue>();
        let jobs = (0..3000).map(|id| test_job(id, JobState::Paused)).collect();
        let db = &rig.app.state::<crate::AppState>().db;
        q.add(jobs, 0, |_| true, |rows| write_rows(db, rows, &[]))
            .unwrap();
        assert_eq!(unfinished(db).len(), 3000);
        let app = rig.app.handle().clone();
        let cancel = std::thread::spawn(move || cancel_all(&app));
        // A save that is over already is no fault.
        while q.saving.try_lock().is_ok() && !cancel.is_finished() {
            std::thread::yield_now();
        }
        // As `exit_teardown` does. Then the process ends, and the next one finds the
        // files as they are now. Opened in place they would show no fault, because that
        // waits for a save that runs.
        q.finish_save();
        let left = scratch();
        for file in std::fs::read_dir(&rig.dir).unwrap().flatten() {
            std::fs::copy(file.path(), left.join(file.file_name())).unwrap();
        }
        let next = Rig::start(&left);
        assert_eq!(restore_pending(next.handle()), 0);
        cancel.join().unwrap();
        let _ = std::fs::remove_dir_all(left);
    }

    /// 4 running and 50 waiting files, and one that the user has paused. The server does
    /// not even answer when the connection breaks.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_drop_fails_no_transfer_and_a_reconnect_ends_them() {
        let rig = Rig::new().await;
        rig.connect("s1");
        rig.stall(true);
        rig.upload("s1", 55, HALF_WAY);
        pause_jobs(rig.app.handle(), Some(&[54]));
        rig.until_count("4 active, 50 queued, 1 paused").await;
        rig.end("s1", true);
        rig.until_count("54 waits, 1 paused").await;

        rig.stall(false);
        rig.connect("s2");
        rig.until_count("1 paused, 54 done").await;
        rig.assert_sent(0..54, HALF_WAY);
    }

    /// A transfer can fail with its connection before the session's task has seen the end.
    /// It waits for that, and then for the connection, and goes on from where it was.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_transfer_that_fails_with_its_connection_waits_for_it() {
        let rig = Rig::new().await;
        rig.connect("s1");
        // Between two blocks nothing is on its way: the next write is an error at once.
        set_rate_limit(rig.app.handle(), 4_000_000);
        rig.upload("s1", 1, 2 * HALF_WAY);
        let part = rig.fx.path("/f0.sshspan-part");
        let sent = || std::fs::metadata(&part).map_or(0, |md| md.len());
        while sent() <= UNCONFIRMED {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        rig.lost.lock().unwrap().insert("s1".into());
        rig.fx.cut();
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        rig.stays("1 active").await;
        rig.end("s1", true);
        rig.until_count("1 waits").await;

        set_rate_limit(rig.app.handle(), 0);
        rig.connect("s2");
        rig.until_count("1 done").await;
        rig.assert_sent([0], 2 * HALF_WAY);
        let open = |flags: OpenFlags| format!("open /f0.sshspan-part {flags:?}");
        assert_eq!(
            rig.fx.ops(),
            [
                open(OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE),
                open(OpenFlags::READ | OpenFlags::WRITE),
                "rename /f0.sshspan-part /f0".into(),
            ]
        );
    }

    /// An automatic retry goes on from the partial file. After a wrong checksum there is
    /// none any more, and not even a restart takes the bytes for a sign of one.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_automatic_retry_goes_on() {
        let rig = Rig::new().await;
        let q = rig.app.state::<TransferQueue>();
        let checksum = CHECKSUM_MISMATCH.to_string();
        for (id, error, state, next) in [
            (
                1,
                "write failed: Timeout".to_string(),
                JobState::Queued,
                Some(ResumeMode::Resume),
            ),
            (2, checksum, JobState::Failed, None),
        ] {
            let mut job = test_job(id, JobState::Active);
            job.resume = Some(ResumeMode::Overwrite);
            job.bytes_done = 50;
            q.add(vec![job], 0, |_| true, |_| ()).unwrap();
            handle_job_failure(rig.app.handle(), id, Stop::Error(error));
            let jobs = q.jobs.lock().unwrap();
            let job = jobs.last().unwrap();
            assert_eq!((job.state, job.resume), (state, next));
            let restored = job_from_row(job.to_row()).unwrap();
            assert_eq!(restored.resume, next);
        }
    }

    /// Four ends after which a connect starts nothing: a Disconnect or `exit`, a lock that
    /// stops the files, such a lock after a drop, and a dead tab that the user closes. And
    /// the user has a hung file back at once, also with Pause alone.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn after_every_other_end_a_connect_starts_nothing() {
        for how in ["disconnect", "lock", "drop, lock", "drop, close", "pause"] {
            let rig = Rig::new().await;
            rig.connect("s1");
            rig.stall(true);
            rig.upload("s1", 10, HALF_WAY);
            rig.until_count("4 active, 6 queued").await;
            if how.starts_with("drop") {
                rig.end("s1", true);
                rig.until_count("10 waits").await;
            }
            if how == "pause" {
                pause_all(rig.app.handle());
            } else if how.ends_with("lock") {
                lock(rig.app.handle());
            } else {
                rig.end("s1", false);
            }
            rig.until_count("10 paused").await;
            rig.connect("s2");
            rig.stays("10 paused").await;
        }
    }

    /// The vault locks while a reconnect brings the files back, and they are not to go on
    /// then. Whichever comes first, nothing runs after that.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_lock_during_the_reconnect_leaves_nothing_running() {
        for _ in 0..20 {
            let rig = Rig::new().await;
            rig.connect("s1");
            rig.stall(true);
            rig.upload("s1", 6, HALF_WAY);
            rig.end("s1", true);
            rig.until_count("6 waits").await;
            rig.connect_during("s2", |app| lock(&app));
            rig.until_count("6 paused").await;
            dispatch(rig.app.handle());
            assert_eq!(rig.count(), "6 paused");
        }
    }

    /// The vault locks with 4 running and 50 waiting files, and one that the user has paused.
    /// Nobody can use the session any more, but the files go on in their order. Only when the
    /// last one is done, the connection ends.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_lock_lets_the_files_of_connected_servers_go_on() {
        let rig = Rig::new().await;
        rig.connect("s1");
        rig.connect_to("s2", "server-2");
        rig.stall(true);
        rig.upload("s1", 55, 100_000);
        pause_jobs(rig.app.handle(), Some(&[54]));
        rig.until_count("4 active, 50 queued, 1 paused").await;
        assert_eq!(rig.lock(), "1 connection stays open for 54 files");
        assert_eq!(rig.registry().list(), [], "no command finds it");
        assert_eq!(rig.registry().is_lost("s2"), None, "no file needs it");
        rig.stays("4 active, 50 queued, 1 paused").await;
        assert!(rig.needed("s1"));
        assert_eq!(rig.numbers(), (54, 0));
        // The vault is locked again, by the tray and then the page.
        rig.lock();
        rig.stall(false);
        rig.until_over("s1").await;
        assert_eq!(rig.count(), "1 paused, 54 done");
        assert_eq!(rig.numbers(), (0, 0));
        rig.assert_sent(0..54, 100_000);
    }

    /// A lock at any moment, with files of every kind on two servers: none fails, none is
    /// lost, and each connection ends by itself.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_lock_harms_no_file_at_any_moment() {
        const SIZE: usize = 400_000;
        for round in 0..40 {
            let rig = Rig::new().await;
            let db = &rig.app.state::<crate::AppState>().db;
            let verify = if round % 2 == 0 { "true" } else { "false" };
            db.set_config("setting.sftpVerifyTransfers", verify)
                .unwrap();
            rig.connect("s1");
            rig.connect_to("s2", "server-2");
            for i in 0..3 {
                rig.fx.write(&format!("/f{i}"), b"old");
                rig.fx.write(&format!("/c{i}"), &noise(90 + i, SIZE));
            }
            rig.send_files("s1", 0..6, SIZE, OnExists::Overwrite);
            rig.send_files("s2", 6..9, SIZE, OnExists::Ask);
            for i in 0..3 {
                rig.send_to(&format!("/c{i}"));
            }
            tokio::time::sleep(std::time::Duration::from_micros(700 * round)).await;
            rig.lock();
            tokio::join!(rig.until_over("s1"), rig.until_over("s2"));
            assert_eq!(rig.count(), "12 done", "{round}: {}", rig.reasons());
            rig.assert_sent(0..9, SIZE);
            for i in 0..3 {
                assert!(rig.fx.read(&format!("/c{i}.copy")) == noise(90 + i, SIZE));
            }
        }
    }

    /// However the last file of a server ends, its connection goes, and that of another
    /// server stays. Also when its files only wait, because the other one has all places.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_connection_ends_with_its_last_file() {
        type App = tauri::AppHandle<tauri::test::MockRuntime>;
        let ends: [fn(&App); 4] = [
            |app| pause_jobs(app, Some(&[4, 5])),
            |app| cancel_jobs(app, &[4, 5], false),
            |app| cancel_jobs(app, &[4, 5], true),
            pause_all,
        ];
        for (i, end) in ends.into_iter().enumerate() {
            let rig = Rig::new().await;
            rig.connect("s1");
            rig.connect_to("s2", "server-2");
            rig.stall(true);
            rig.send_files("s2", 0..4, HALF_WAY, OnExists::Ask);
            rig.send_files("s1", 4..6, 1000, OnExists::Ask);
            rig.until_count("4 active, 2 queued").await;
            assert_eq!(rig.lock(), "2 connections stay open for 6 files");
            assert!(rig.needed("s1") && rig.needed("s2"));
            end(rig.app.handle());
            assert!(!rig.needed("s1"), "{i}");
            assert_eq!(rig.registry().is_lost("s1"), None);
            if i < 3 {
                assert!(rig.needed("s2"), "{i}");
                rig.stall(false);
            }
            rig.until_over("s2").await;
        }

        // Done, failed, and held back because the name is taken.
        let rig = Rig::new().await;
        rig.connect("s1");
        rig.stall(true);
        rig.upload("s1", 6, 1000);
        rig.until_count("4 active, 2 queued").await;
        rig.fx.write("/f4", b"other");
        std::fs::remove_file(rig.dir.join("f5")).unwrap();
        rig.lock();
        rig.stall(false);
        rig.until_over("s1").await;
        assert_eq!(rig.count(), "4 done, 2 failed");
        assert_eq!(rig.fx.read("/f4"), b"other");

        // Not while a file waits for its next try, and a "Send to" needs both.
        for (job, sessions) in [(0, &["s1"] as &[&str]), (1, &["s1", "s2"])] {
            let rig = Rig::new().await;
            rig.connect("s1");
            rig.connect_to("s2", "server-2");
            let mut late = test_job(1, JobState::Queued);
            let hour = std::time::Duration::from_secs(3600);
            late.retry_at = Some(std::time::SystemTime::now() + hour);
            late.target_session_id = (job == 1).then(|| "s2".into());
            rig.list(vec![late]);
            rig.lock();
            assert_eq!([rig.needed("s1"), rig.needed("s2")], [true, job == 1]);
            cancel_jobs(rig.app.handle(), &[1], false);
            for session in sessions {
                assert!(!rig.needed(session));
            }
        }
    }

    /// A session with its shell can ask too, when that has ended. It stays in the registry:
    /// its end has yet to say what becomes of its files.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_question_from_a_normal_session_changes_nothing() {
        let rig = Rig::new().await;
        rig.connect("s1");
        rig.stall(true);
        rig.upload("s1", 6, HALF_WAY);
        rig.until_count("4 active, 2 queued").await;
        assert!(!rig.needed("s1"));
        assert_eq!(rig.registry().is_lost("s1"), Some(false));
        rig.end("s1", false);
        rig.until_count("6 paused").await;
    }

    /// A connection that breaks behind the lock is not opened again, and its files wait, as
    /// do those of one that broke before. The page closes its tabs after the lock: that
    /// leaves them all as they are, also when it is late. After the unlock a connect to
    /// their server starts them.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_connection_lost_behind_the_lock_waits() {
        let rig = Rig::new().await;
        rig.connect_to("s2", "server-2");
        rig.connect("s1");
        rig.stall(true);
        rig.send_files("s2", 6..8, HALF_WAY, OnExists::Ask);
        rig.until_count("2 active").await;
        rig.end("s2", true);
        rig.until_count("2 waits").await;
        rig.upload("s1", 6, HALF_WAY);
        rig.until_count("4 active, 2 queued, 2 waits").await;
        assert_eq!(rig.lock(), "1 connection stays open for 6 files");
        let app = rig.app.handle();
        tab_closed(app, "s1", None);
        tab_closed(app, "s2", None);
        rig.stays("4 active, 2 queued, 2 waits").await;
        assert_eq!(rig.numbers(), (6, 2));
        rig.end("s1", true);
        rig.until_count("8 waits").await;
        tab_closed(app, "s1", None);
        rig.stays("8 waits").await;
        assert_eq!(rig.numbers(), (0, 8));

        rig.unlock();
        rig.stall(false);
        rig.connect("s3");
        rig.until_count("2 waits, 6 done").await;
        rig.connect_to("s4", "server-2");
        rig.until_count("8 done").await;
        rig.assert_sent(0..8, HALF_WAY);
        // Now the user closes tabs. A dead one ends the waiting.
        rig.stall(true);
        rig.send_files("s3", 8..10, HALF_WAY, OnExists::Ask);
        rig.end("s3", true);
        rig.until_count("2 waits, 8 done").await;
        tab_closed(app, "s3", Some("server-1"));
        rig.until_count("2 paused, 8 done").await;
    }

    /// A server that was not saved is forgotten at the lock. While its connection is there,
    /// its files go on. Without it they can never go on, and they say so.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn files_of_an_unsaved_server_fail_with_a_reason() {
        for (lock, lost_first, want) in [
            (Some(true), true, "2 failed"),
            (Some(true), false, "2 failed"),
            (Some(false), true, "2 paused"),
            (None, true, "2 waits"),
        ] {
            let rig = Rig::new().await;
            let app = rig.app.handle();
            rig.connect_to("s1", &rig.unsaved_server());
            rig.stall(true);
            rig.upload("s1", 2, HALF_WAY);
            rig.until_count("2 active").await;
            if lost_first {
                rig.end("s1", true);
                rig.until_count("2 waits").await;
                rig.stays("2 waits").await;
            }
            if let Some(go_on) = lock {
                lock_vault(app, go_on);
            }
            if !lost_first {
                rig.stays("2 active").await;
                rig.end("s1", true);
            }
            rig.until_count(want).await;
            dispatch(app);
            rig.stays(want).await;
            if want == "2 failed" {
                assert!(rig.reasons().contains(NOT_SAVED), "{}", rig.reasons());
                app.state::<TransferQueue>().finish_save();
                let db = &app.state::<crate::AppState>().db;
                assert_eq!(unfinished(db), [], "a restart does not bring them back");
            }
        }

        // A "Send to" from there waits for the other server. As long as the unsaved one is
        // connected, that can still end well.
        let rig = Rig::new().await;
        let server = rig.unsaved_server();
        rig.connect_to("s1", &server);
        rig.connect_to("s2", "server-2");
        rig.fx.write("/c", &noise(1, HALF_WAY));
        rig.stall(true);
        rig.send_to("/c");
        rig.until_count("1 active").await;
        rig.end("s2", true);
        rig.until_count("1 waits").await;
        let app = rig.app.handle();
        app.state::<crate::quick_connect::EphemeralRegistry>()
            .remove(&server);
        dispatch(app);
        rig.stays("1 waits").await;
        rig.stall(false);
        rig.connect_to("s3", "server-2");
        rig.until_count("1 done").await;
    }

    /// Files of a folder that is still being read at the lock go on too. Until they are in
    /// the list, the folder counts as one file. An empty one holds the connection no longer.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn files_that_are_being_collected_go_on() {
        for found in [3, 0] {
            let rig = Rig::new().await;
            rig.connect("s1");
            rig.connect_to("s2", "server-2");
            let reading = collecting(rig.app.handle(), vec!["s1".into(), "s2".into()]);
            assert_eq!(rig.lock(), "2 connections stay open for 1 file");
            assert_eq!(rig.numbers(), (1, 0));
            assert!(rig.needed("s1") && rig.needed("s2"));
            rig.upload("s1", found, 1000);
            drop(reading);
            assert!(!rig.needed("s2"));
            rig.until_over("s1").await;
            assert_eq!(rig.listed().len(), found as usize);
            rig.assert_sent(0..found, 1000);
            assert_eq!(rig.numbers(), (0, 0));
        }
    }

    /// The vault locks while "Send to" still reads the folder. What it finds after that is
    /// sent as well.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_lock_does_not_cut_a_send_to_that_still_reads_its_folder() {
        let rig = Rig::new().await;
        let files = ["one/a", "one/b", "two/a", "two/b"];
        for file in files {
            rig.fx.write(&format!("/shop/{file}"), &noise(1, 1000));
        }
        rig.connect("s1");
        rig.connect_to("s2", "server-2");
        // Only the folder itself: no file is in the list yet.
        rig.fx.knobs.lock().unwrap().listings_left = Some(1);
        let send = tokio::spawn(crate::commands::sftp::server_copy(
            rig.app.handle().clone(),
            "s1".into(),
            "/shop".into(),
            "s2".into(),
            "/backup".into(),
            None,
            None,
        ));
        let start = std::time::Instant::now();
        while rig.fx.knobs.lock().unwrap().listings_left != Some(0) {
            assert!(start.elapsed().as_secs() < 20);
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        rig.lock();
        assert!(rig.needed("s1") && rig.needed("s2"));
        rig.fx.knobs.lock().unwrap().listings_left = None;
        send.await.unwrap().unwrap();
        tokio::join!(rig.until_over("s1"), rig.until_over("s2"));
        assert_eq!(rig.count(), "4 done");
        for file in files {
            assert_eq!(rig.fx.read(&format!("/backup/shop/{file}")), noise(1, 1000));
        }
    }

    /// After the unlock the user has no tab for what a lock has left on a server. The end of
    /// the last tab that he has there pauses those files too. They go on when there is another
    /// tab, when it is one of another server or one that the page never had, when its
    /// connection was lost, and when the vault is locked. A tab that has lost its connection
    /// is the last one until the user closes it.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_last_tab_of_a_server_ends_what_a_lock_left() {
        for (case, paused) in [
            ("last tab", true),
            ("dead tab", true),
            ("dead tab, two tabs", false),
            ("two tabs", false),
            ("another server", false),
            ("cancelled connect", false),
            ("lost", false),
            ("locked", false),
        ] {
            let rig = Rig::new().await;
            let app = rig.app.handle();
            rig.connect("s1");
            rig.stall(true);
            rig.upload("s1", 6, HALF_WAY);
            rig.until_count("4 active, 2 queued").await;
            rig.lock();
            if case != "locked" {
                rig.unlock();
            }
            match case {
                "another server" => rig.connect_to("s2", "server-2"),
                "cancelled connect" => rig.register("s2"),
                _ => rig.connect("s2"),
            }
            if case.ends_with("two tabs") {
                rig.connect("s3");
            }
            if case == "lost" || case.starts_with("dead tab") {
                rig.end("s2", true);
                assert_eq!(rig.count(), "4 active, 2 queued");
            }
            if case != "lost" {
                let server = (case == "another server").then_some("server-2");
                tab_closed(app, "s2", server.or(Some("server-1")));
            }
            assert_eq!(rig.registry().is_lost("s2"), None, "{case}");
            if paused {
                rig.until_count("6 paused").await;
                assert!(!rig.needed("s1"));
                rig.connect("s4");
                rig.stays("6 paused").await;
            } else {
                rig.stays("4 active, 2 queued").await;
                assert!(rig.needed("s1"), "{case}");
                rig.stall(false);
                rig.until_count("6 done").await;
            }
        }
    }

    /// The page closes its tabs after the lock, and in that moment the connection breaks that
    /// the lock has left. Its files wait: nobody has ended it.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_tab_that_closes_beside_a_loss_leaves_the_files_waiting() {
        let rig = Rig::new().await;
        let app = rig.app.handle();
        let q = app.state::<TransferQueue>();
        for round in 0..1000 {
            rig.unlock();
            rig.connect("s1");
            let mut job = test_job(round, JobState::Queued);
            job.server_id = Some("server-1".into());
            let hour = std::time::Duration::from_secs(3600);
            job.retry_at = Some(std::time::SystemTime::now() + hour);
            *q.jobs.lock().unwrap() = vec![job];
            rig.lock();
            let both = std::sync::Barrier::new(2);
            std::thread::scope(|s| {
                s.spawn(|| {
                    both.wait();
                    tab_closed(app, "s1", None);
                });
                both.wait();
                rig.end("s1", true);
            });
            assert_eq!(rig.numbers(), (0, 1), "round {round}");
        }
    }

    /// The connection breaks while the rows of new files are saved, which takes a moment for
    /// thousands of them. They are refused like files that come after it: nothing would tell
    /// them later that they wait. Their rows go.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn files_whose_connection_ends_while_they_are_saved_are_refused() {
        let rig = Rig::new().await;
        let app = rig.app.handle();
        rig.connect("s1");
        rig.connect_to("s2", "server-2");
        for lost in ["s1", "s2"] {
            let mut job = test_job(1, JobState::Queued);
            job.target_session_id = Some("s2".into());
            let registry = rig.registry();
            let open = |session: &str| registry.is_lost(session) == Some(false);
            let q = app.state::<TransferQueue>();
            assert_eq!(q.add(vec![job.clone()], 0, open, |_| ()), Ok(()));
            q.jobs.lock().unwrap().clear();
            let added = q.add(vec![job], 0, open, |_| rig.end(lost, true));
            assert_eq!(added, Err(HAS_ENDED), "{lost}");
            assert_eq!(rig.count(), "");
            rig.connect("s1");
        }
        // The same for a file that the page sends, with its row.
        let (send, db) = (app.clone(), &app.state::<crate::AppState>().db);
        let local = rig.dir.join("f");
        std::fs::write(&local, b"x").unwrap();
        let item = |i| {
            let (session, name) = ("s1".into(), "shop".into());
            let local = local.display().to_string();
            QueuedItem::simple(JobKind::Upload, session, name, local, format!("/f{i}"), 1)
        };
        rig.stall(true);
        let items = (0..3000).map(item).collect();
        let sends = tokio::task::spawn_blocking(move || enqueue(&send, items));
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        rig.end("s1", true);
        if sends.await.unwrap().is_err() {
            assert_eq!((rig.count().as_str(), unfinished(db).len()), ("", 0));
        } else {
            rig.until_count("3000 waits").await; // the save was over
        }
        // The task of the session has yet to see the loss: behind a lock it looks once a
        // second.
        let listed = rig.listed();
        rig.connect("s1");
        rig.lost.lock().unwrap().insert("s1".into());
        assert_eq!(enqueue(app, vec![item(3000)]), Err(HAS_ENDED.into()));
        assert_eq!(rig.listed().len(), listed.len());
    }

    /// The page asks right after a lock, and maybe right after a connection was lost. A file
    /// whose worker has yet to stop is not left, and it waits already. It still needs its
    /// connection: the worker can be in its last step.
    #[test]
    fn a_file_that_has_to_stop_is_not_left() {
        let running = |pause, cancel, waits| TransferJob {
            pause: Some(Arc::new(AtomicBool::new(pause))),
            cancel: Some(Arc::new(AtomicBool::new(cancel))),
            waits,
            ..test_job(1, JobState::Active)
        };
        let q = TransferQueue::new();
        for (job, numbers) in [
            (running(false, false, false), (1, 0)),
            (test_job(1, JobState::Queued), (1, 0)),
            (running(true, false, false), (0, 0)),
            (running(false, true, false), (0, 0)),
            (running(true, false, true), (0, 1)),
        ] {
            *q.jobs.lock().unwrap() = vec![job];
            assert_eq!((q.left(), q.waiting()), numbers);
            assert!(q.needs(&q.jobs.lock().unwrap(), "s1"));
        }
    }

    /// Events name paths and servers. None is sent to a locked page, whatever happens to the
    /// files there. After the unlock the page asks for the list, and that is complete.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_page_hears_nothing_while_locked() {
        for go_on in [true, false] {
            let rig = Rig::new().await;
            let app = rig.app.handle();
            rig.connect("s1");
            rig.stall(true);
            rig.upload("s1", 6, HALF_WAY);
            rig.until_count("4 active, 2 queued").await;
            lock_vault(app, go_on);
            let heard = Arc::new(Mutex::new(Vec::new()));
            let page = heard.clone();
            tauri::Listener::listen(app, "sftp-queue", move |event| {
                page.lock().unwrap().push(event.payload().to_string());
            });
            emit_queue(app);
            rig.stall(false);
            let end = if go_on { "6 done" } else { "6 paused" };
            rig.until_count(end).await;
            rig.stays(end).await;
            assert_eq!(*heard.lock().unwrap(), [""; 0]);
            rig.unlock();
            emit_queue(app);
            let heard = heard.lock().unwrap();
            let list: serde_json::Value = serde_json::from_str(&heard[0]).unwrap();
            let state = if go_on { "done" } else { "paused" };
            let jobs = list["jobs"].as_array().unwrap();
            assert_eq!((heard.len(), jobs.len()), (1, 6));
            assert!(jobs.iter().all(|j| j["state"] == state), "{list}");
        }
    }

    /// The exit ends the files behind a lock too, and waits a moment for the workers: the
    /// copy of a "Send to" in the temp folder goes with its worker. One that hangs does not
    /// hold the exit.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_exit_waits_for_the_copies_of_send_to() {
        let rig = Rig::new().await;
        let file = format!("exit{}", uuid::Uuid::new_v4().simple());
        rig.fx.write(&format!("/{file}"), &noise(1, HALF_WAY));
        rig.connect("s1");
        rig.connect_to("s2", "server-2");
        rig.stall(true);
        rig.send_to(&format!("/{file}"));
        let copies = || {
            let files = std::fs::read_dir(crate::sftp::edit_temp_dir()).unwrap();
            let names = files.map(|f| f.unwrap().file_name().into_string().unwrap());
            names.filter(|name| name.contains(&file)).count()
        };
        while !rig.fx.exists(&format!("/{file}.copy.sshspan-part")) {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(copies(), 1);
        rig.lock();
        lock(rig.app.handle());
        let q = rig.app.state::<TransferQueue>();
        let wait = |ms| {
            let began = std::time::Instant::now();
            let most = std::time::Duration::from_millis(ms);
            tokio::task::block_in_place(|| q.finish_workers(most));
            began.elapsed().as_millis()
        };
        assert!(wait(10_000) < 10_000);
        assert_eq!((copies(), rig.count().as_str()), (0, "1 paused"));

        rig.list(vec![test_job(9, JobState::Active)]);
        assert!((500..4000).contains(&wait(500)));
    }

    /// The user removes files that wait while the reconnect queues them again. They are
    /// gone, whichever comes first, and the others go on.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_waiting_file_can_be_removed_while_the_reconnect_queues_it() {
        for _ in 0..20 {
            let rig = Rig::new().await;
            rig.connect("s1");
            rig.stall(true);
            rig.upload("s1", 6, HALF_WAY);
            rig.end("s1", true);
            rig.until_count("6 waits").await;
            rig.connect_during("s2", |app| cancel_jobs(&app, &[0, 5], true));
            // One that had begun again leaves when its worker has stopped.
            rig.until(&["1 active", "2 active", "3 active", "4 active"])
                .await;
            rig.stall(false);
            rig.until_count("4 done").await;
            rig.assert_sent(1..5, HALF_WAY);
            assert!(!rig.fx.exists("/f0") && !rig.fx.exists("/f5"));
            rig.until_saved(4).await;
        }
    }

    /// "Cancel all" just after the connection broke, while the workers still stop: no file
    /// comes back with the connection, or after a restart.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn cancel_all_during_a_drop_leaves_nothing_waiting() {
        for workers_first in [false, true] {
            let rig = Rig::new().await;
            rig.connect("s1");
            rig.stall(true);
            rig.upload("s1", 6, HALF_WAY);
            rig.until_count("4 active, 2 queued").await;
            rig.end("s1", true);
            if workers_first {
                rig.until_count("6 waits").await;
            }
            cancel_all(rig.app.handle());
            rig.stall(false);
            rig.connect("s2");
            rig.until(&[]).await;
            rig.until_saved(0).await;
            for i in 0..6 {
                assert!(!rig.fx.exists(&format!("/f{i}")), "f{i}");
            }
        }
    }

    /// A quit while files wait for their connection. The next start lists all of them, and
    /// none goes on before the user says so.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn after_a_restart_nothing_waits_for_its_connection() {
        let rig = Rig::new().await;
        rig.connect("s1");
        rig.stall(true);
        rig.upload("s1", 6, HALF_WAY);
        rig.until_count("4 active, 2 queued").await;
        rig.end("s1", true);
        rig.until_count("6 waits").await;
        rig.app.state::<TransferQueue>().finish_save();
        let next = rig.started_again();
        assert_eq!(restore_pending(next.app.handle()), 6);
        next.connect("s2");
        next.stays("6 paused").await;
        rig.stall(false);
        resume_jobs(next.app.handle(), None);
        next.until_count("6 done").await;
        next.assert_sent(0..6, HALF_WAY);
    }

    /// Without posix-rename the old file goes first. Between the two steps nothing may stop
    /// the worker while it still has its connection.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_end_of_the_session_leaves_no_replaced_file_missing() {
        let rig = Rig::new().await;
        rig.fx.write("/f0", b"old");
        rig.fx.knobs.lock().unwrap().remove_delay = Some(3 * LOOK_AGAIN);
        rig.fx.knobs.lock().unwrap().posix_rename = false;
        rig.connect("s1");
        rig.send("s1", 1, 1000, OnExists::Overwrite);
        while !rig.fx.ops().contains(&"remove /f0".to_string()) {
            tokio::task::yield_now().await;
        }
        rig.end("s1", false);
        rig.until_count("1 done").await;
        rig.assert_sent([0], 1000);
    }

    /// While the user has not got the new session, nothing goes on over it. When he has
    /// cancelled the connect, the page ends it, and the files wait for the next one.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_cancelled_reconnect_keeps_the_files_waiting() {
        let rig = Rig::new().await;
        rig.connect("s1");
        rig.stall(true);
        rig.upload("s1", 6, HALF_WAY);
        rig.end("s1", true);
        rig.until_count("6 waits").await;
        rig.stall(false);
        rig.register("s2");
        dispatch(rig.app.handle());
        rig.stays("6 waits").await;
        rig.end("s2", false);
        rig.stays("6 waits").await;
        rig.connect("s3");
        rig.until_count("6 done").await;
    }

    /// The user can be quicker than the app and have a new tab on the server before the
    /// old connection is given up. The files go on there.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn files_go_on_over_another_tab_of_the_server() {
        let rig = Rig::new().await;
        rig.connect("s1");
        rig.stall(true);
        rig.upload("s1", 6, HALF_WAY);
        rig.connect("s2");
        rig.stays("4 active, 2 queued").await;
        rig.end("s1", true);
        rig.stall(false);
        rig.until_count("6 done").await;

        // Also when none of them ran: this one waits for its next try, and then finds no
        // file to send.
        let mut late = test_job(90, JobState::Queued);
        late.session_id = "s2".into();
        late.retry_at = Some(std::time::SystemTime::now() + std::time::Duration::from_secs(3600));
        let q = rig.app.state::<TransferQueue>();
        q.add(vec![late], 0, |_| true, |_| ()).unwrap();
        rig.connect("s3");
        rig.stays("1 queued, 6 done").await;
        rig.end("s2", true);
        rig.until_count("6 done, 1 failed").await;
    }

    /// Files that are queued when their connection is gone could never go on.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn nothing_is_queued_on_a_connection_that_is_gone() {
        let rig = Rig::new().await;
        rig.connect("s1");
        let item = |session: &str, target: &str| QueuedItem {
            target: Some(ServerCopyTarget {
                session_id: target.into(),
                server_name: "shop".into(),
                remote_path: "/b".into(),
            }),
            ..QueuedItem::simple(
                JobKind::ServerCopy,
                session.into(),
                "shop".into(),
                String::new(),
                "/a".into(),
                0,
            )
        };
        for (session, target) in [("s1", "gone"), ("gone", "s1")] {
            assert_eq!(
                enqueue(rig.app.handle(), vec![item(session, target)]).unwrap_err(),
                "The connection has ended."
            );
        }
        rig.until(&[]).await;
        rig.until_saved(0).await;
    }

    /// Eight writes are on their way at once. When the server refuses one and takes the
    /// next, the partial file has a hole that its length and its end do not show. The next
    /// attempt goes on before it, also when nobody has heard of the refusal, because the
    /// connection was lost in that moment.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_refused_write_leaves_no_hole() {
        for heard in [true, false] {
            let rig = Rig::new().await;
            rig.connect("s1");
            let at = 12 * CHUNK as u64;
            {
                let mut knobs = rig.fx.knobs.lock().unwrap();
                knobs.write_refused_once_at = Some(at);
                knobs.silent_from = (!heard).then_some(("write", at));
            }
            rig.upload("s1", 1, 2 * HALF_WAY);
            if heard {
                rig.until_count("1 failed").await;
                retry_jobs(rig.app.handle(), &[0], None);
            } else {
                rig.until_silent().await;
                let part = std::fs::metadata(rig.fx.path("/f0.sshspan-part")).unwrap();
                assert!(part.len() > at + CHUNK as u64, "later writes were taken");
                rig.drop_line("s1");
                rig.until_count("1 waits").await;
                rig.fx.knobs.lock().unwrap().silent = false;
                rig.connect("s2");
            }
            rig.until_count("1 done").await;
            rig.assert_sent([0], 2 * HALF_WAY);
            let goes_on = format!(
                "open /f0.sshspan-part {:?}",
                OpenFlags::READ | OpenFlags::WRITE
            );
            assert!(rig.fx.ops().contains(&goes_on), "it does not start over");
        }
    }

    /// A file can be saved again while its transfer waits for the connection. What is
    /// there of the old version is not joined to the new one, whatever they share. The
    /// app notes the version with the partial file: an attempt that ends before it has made
    /// a new one changes nothing.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_source_that_changed_meanwhile_is_sent_from_the_start() {
        use JobKind::{Download, ServerCopy, Upload};
        const SIZE: usize = 3 * HALF_WAY;
        for kind in [Upload, Download, ServerCopy] {
            let rig = Rig::new().await;
            rig.connect("s1");
            let local = rig.dir.join("local");
            let (source, target) = match kind {
                Upload => (local.clone(), rig.fx.path("/remote")),
                Download => (rig.fx.path("/remote"), local.clone()),
                ServerCopy => (rig.fx.path("/remote"), rig.fx.path("/copy")),
            };
            let mut version = noise(1, SIZE);
            std::fs::write(&source, &version).unwrap();
            set_local_mtime(&source, 1_600_000_000).unwrap();
            let request = if kind == Download { "read" } else { "write" };
            rig.fx.knobs.lock().unwrap().silent_from = Some((request, 5_000_000));
            let mut item = QueuedItem::simple(
                kind,
                "s1".into(),
                "shop".into(),
                local.display().to_string(),
                "/remote".into(),
                SIZE as u64,
            );
            item.target = (kind == ServerCopy).then(|| ServerCopyTarget {
                session_id: "s1".into(),
                server_name: "shop".into(),
                remote_path: "/copy".into(),
            });
            enqueue(rig.app.handle(), vec![item]).unwrap();
            rig.until_silent().await;
            rig.drop_line("s1");
            rig.until_count("1 waits").await;
            // Only the start and the end are new, and the time.
            version[..1000].fill(7);
            version[SIZE - 1000..].fill(7);
            std::fs::write(&source, &version).unwrap();
            set_local_mtime(&source, 1_600_000_001).unwrap();
            // It is still silent: this attempt gets no answer to anything.
            rig.connect("s2");
            rig.until_count("1 active").await;
            rig.drop_line("s2");
            rig.until_count("1 waits").await;
            rig.fx.knobs.lock().unwrap().silent = false;
            rig.connect("s3");
            rig.until_count("1 done").await;
            assert!(std::fs::read(&target).unwrap() == version, "{kind:?}");
        }
    }

    /// Which version a job's partial file was begun from, and whether the file can be in
    /// its place.
    #[test]
    fn a_job_knows_the_source_of_its_partial_file() {
        use ResumeMode::{Overwrite, Resume};
        let version = |secs| Version {
            size: Some(9),
            time: Some(std::time::UNIX_EPOCH + std::time::Duration::from_millis(secs)),
        };
        let q = TransferQueue::new();
        q.jobs.lock().unwrap().push(test_job(1, JobState::Active));
        let begin = |version, resume| q.begin(1, version, resume);
        // After a restart nobody knows: the block before the end decides.
        assert_eq!(begin(version(2), Some(Resume)), (Some(Resume), false));
        q.part_opened(1, version(1));
        assert_eq!(begin(version(1), Some(Resume)), (Some(Resume), false));
        q.part_complete(1);
        assert_eq!(begin(version(1), Some(Resume)), (Some(Resume), true));
        // Less than a second later. It stays so until there is another partial file.
        for _ in 0..2 {
            assert_eq!(begin(version(2), Some(Resume)), (Some(Overwrite), false));
        }
        assert_eq!(begin(version(2), None), (None, false), "it opened none");
        q.part_opened(1, version(2));
        assert_eq!(begin(version(2), Some(Resume)), (Some(Resume), false));
    }

    /// Another transfer to the same name takes the partial file of a paused one away and
    /// puts its own file there. With the same size and the same end, as two versions of a
    /// disk image have, the paused one was listed as done.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_file_of_another_transfer_is_not_taken_for_our_own() {
        let rig = Rig::new().await;
        rig.connect("s1");
        rig.stall(true);
        rig.upload("s1", 1, HALF_WAY);
        while !rig.fx.exists("/f0.sshspan-part") {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        pause_jobs(rig.app.handle(), Some(&[0]));
        rig.until(&["0 paused"]).await;
        rig.stall(false);
        let mut other = noise(0, HALF_WAY);
        other[..1000].fill(7);
        let local = rig.dir.join("other");
        std::fs::write(&local, &other).unwrap();
        let item = QueuedItem::simple(
            JobKind::Upload,
            "s1".into(),
            "shop".into(),
            local.display().to_string(),
            "/f0".into(),
            HALF_WAY as u64,
        );
        enqueue(rig.app.handle(), vec![item]).unwrap();
        rig.until(&["0 paused", "1 done"]).await;
        resume_jobs(rig.app.handle(), None);
        rig.until(&["0 failed", "1 done"]).await;
        assert!(
            rig.reasons().contains("already exists"),
            "{}",
            rig.reasons()
        );
        assert!(rig.fx.read("/f0") == other);
    }

    /// Two versions of a file, as those of a disk image: only the first MiB differs.
    #[cfg(unix)]
    fn two_versions() -> [Vec<u8>; 2] {
        let a = noise(0, 6_000_000);
        let mut b = a.clone();
        b[..1 << 20].copy_from_slice(&noise(9, 1 << 20));
        [a, b]
    }

    #[cfg(unix)]
    impl Rig {
        /// Queue a transfer of `file`, named `name`, to the one destination "shared".
        fn share(&self, kind: JobKind, session: &str, name: &str, file: &[u8]) {
            let local = match kind {
                JobKind::Download => self.dir.join("shared"),
                _ => self.dir.join(name),
            };
            let remote = match kind {
                JobKind::Upload => "/shared".into(),
                _ => format!("/{name}"),
            };
            match kind {
                JobKind::Upload => std::fs::write(&local, file).unwrap(),
                _ => self.fx.write(&remote, file),
            }
            let mut item = QueuedItem::simple(
                kind,
                session.into(),
                "shop".into(),
                local.display().to_string(),
                remote,
                file.len() as u64,
            );
            item.target = (kind == JobKind::ServerCopy).then(|| ServerCopyTarget {
                session_id: session.into(),
                server_name: "shop".into(),
                remote_path: "/shared".into(),
            });
            enqueue(self.app.handle(), vec![item]).unwrap();
        }

        /// What [`Rig::share`] has made.
        fn shared(&self, kind: JobKind) -> Vec<u8> {
            match kind {
                JobKind::Download => std::fs::read(self.dir.join("shared")).unwrap(),
                _ => self.fx.read("/shared"),
            }
        }

        /// The server fails each transfer after 4 MiB, or none.
        fn fail(&self, on: bool) {
            let at = on.then_some(16 * CHUNK as u64);
            let mut knobs = self.fx.knobs.lock().unwrap();
            (knobs.write_fail_at, knobs.read_fail_at) = (at, at);
        }

        /// Queue a transfer as [`Rig::share`] and pause it when most of it is there.
        async fn share_and_pause(&self, id: u64, name: &str, file: &[u8]) {
            self.fx.knobs.lock().unwrap().silent_from = Some(("write", 5_000_000));
            self.share(JobKind::Upload, "s1", name, file);
            self.until_silent().await;
            pause_jobs(self.app.handle(), Some(&[id]));
            let paused = format!("{id} paused");
            while !self.listed().contains(&paused) {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            self.fx.knobs.lock().unwrap().silent = false;
        }
    }

    /// Two transfers to one name fail, the second one in another tab of the server. It has
    /// removed the partial file of the first one and made its own. Retry of the first one
    /// went on from that, and it was listed as done with the start of the other file.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn retry_does_not_go_on_from_the_partial_file_of_another_transfer() {
        let [a, b] = two_versions();
        let mut wrong = Vec::new();
        for kind in [JobKind::Upload, JobKind::Download, JobKind::ServerCopy] {
            let rig = Rig::new().await;
            rig.connect("s1");
            rig.connect("s2");
            rig.fail(true);
            // Both files of a "Send to" are read in full before it writes.
            if kind == JobKind::ServerCopy {
                rig.fx.knobs.lock().unwrap().read_fail_at = None;
            }
            rig.share(kind, "s1", "a", &a);
            rig.until(&["0 failed"]).await;
            rig.share(kind, "s2", "b", &b);
            rig.until(&["0 failed", "1 failed"]).await;
            rig.fail(false);
            retry_jobs(rig.app.handle(), &[0], None);
            rig.until(&["0 done", "1 failed"]).await;
            if rig.shared(kind) != a {
                wrong.push(kind);
            }
        }
        assert_eq!(wrong, []);
    }

    /// The first one waits for its next try when the second one begins, and then both wait
    /// for the same lost connection. They go on in their order.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn after_a_reconnect_no_transfer_goes_on_from_the_partial_file_of_another() {
        let [a, b] = two_versions();
        let rig = Rig::new().await;
        rig.connect("s1");
        rig.fail(true);
        rig.share(JobKind::Upload, "s1", "a", &a);
        rig.until(&["0 failed"]).await;
        rig.fail(false);
        {
            // As after a timeout.
            let q = rig.app.state::<TransferQueue>();
            let first = &mut q.jobs.lock().unwrap()[0];
            first.settle(JobState::Queued);
            first.continue_part();
            let hour = std::time::Duration::from_secs(3600);
            first.retry_at = Some(std::time::SystemTime::now() + hour);
        }
        rig.fx.knobs.lock().unwrap().silent_from = Some(("write", 5_000_000));
        rig.share(JobKind::Upload, "s1", "b", &b);
        rig.until_silent().await;
        rig.drop_line("s1");
        rig.until(&["0 waits", "1 waits"]).await;
        rig.fx.knobs.lock().unwrap().silent = false;
        rig.connect("s2");
        rig.until(&["0 done", "1 failed"]).await;
        assert!(rig.shared(JobKind::Upload) == a, "the two files were mixed");
        assert!(
            rig.reasons().contains("already exists"),
            "{}",
            rig.reasons()
        );
    }

    /// The same after a restart. Then the app does not know any more from which version of
    /// its source a partial file was made.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn after_a_restart_no_transfer_goes_on_from_the_partial_file_of_another() {
        let [a, b] = two_versions();
        let rig = Rig::new().await;
        rig.connect("s1");
        rig.share_and_pause(0, "a", &a).await;
        rig.share_and_pause(1, "b", &b).await;
        rig.app.state::<TransferQueue>().finish_save();
        let next = rig.started_again();
        assert_eq!(restore_pending(next.app.handle()), 2);
        next.connect("s2");
        resume_jobs(next.app.handle(), Some(&[0]));
        next.until(&["0 done", "1 paused"]).await;
        assert!(
            next.shared(JobKind::Upload) == a,
            "the two files were mixed"
        );
    }

    /// Who loses its partial file when another transfer opens one, and that this is saved.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_new_partial_file_is_only_of_the_transfer_that_opened_it() {
        use JobState::*;
        let version = Version {
            size: Some(100),
            time: Some(std::time::UNIX_EPOCH),
        };
        let job = |id, state, change: fn(&mut TransferJob)| {
            let mut job = test_job(id, state);
            job.resume = Some(ResumeMode::Overwrite);
            job.bytes_done = 50;
            job.source = Some(version);
            job.placed = true;
            change(&mut job);
            job
        };
        let rig = Rig::new().await;
        let app = rig.app.handle();
        let q = app.state::<TransferQueue>();
        q.jobs.lock().unwrap().extend([
            job(1, Active, |j| j.placed = false),
            job(2, Failed, |_| ()),
            job(3, Paused, |j| j.remote_path = "/Remote//A".into()),
            job(4, Cancelled, |j| {
                j.kind = JobKind::ServerCopy;
                j.remote_path = "/elsewhere".into();
                j.server_id = Some("server-2".into());
                j.target_server_id = Some("server-1".into());
                j.target_remote_path = Some("/remote/a".into());
            }),
            job(5, Done, |_| ()),
            job(6, Paused, |j| j.server_id = Some("server-2".into())),
            job(7, Paused, |j| j.remote_path = "/remote/b".into()),
            job(8, Paused, |j| {
                j.kind = JobKind::Download;
                j.local_path = "/remote/a".into();
            }),
        ]);
        let without = || {
            let jobs = q.jobs.lock().unwrap();
            let lost = |j: &&TransferJob| {
                let has = (j.resume.is_some(), j.source.is_some(), j.bytes_done > 0);
                assert!(has == (true, true, true) || has == (false, false, false));
                !has.0 && !j.placed
            };
            jobs.iter().filter(lost).map(|j| j.id).collect::<Vec<_>>()
        };
        persist_jobs(app, &[1, 2, 3, 4, 5, 6, 7, 8]);
        let events = Arc::new(Mutex::new(Vec::new()));
        let page = events.clone();
        tauri::Listener::listen(app, "sftp-queue", move |event| {
            let event: serde_json::Value = serde_json::from_str(event.payload()).unwrap();
            let jobs = event["jobs"].as_array().unwrap();
            let ids: Vec<_> = jobs.iter().map(|j| j["id"].as_u64().unwrap()).collect();
            page.lock().unwrap().push((event["all"] == true, ids));
        });
        part_opened(app, 1, version);
        assert_eq!(without(), [2, 3, 4]);
        // Told about those only: every file that starts can do this, and a list with
        // 10,000 jobs has 5 MB.
        assert_eq!(*events.lock().unwrap(), [(false, vec![2, 3, 4])]);
        part_opened(app, 1, version);
        assert_eq!(events.lock().unwrap().len(), 1, "nothing was taken");
        local_part_taken(app, "/remote/a");
        assert_eq!(without(), [2, 3, 4, 8]);

        let next = rig.started_again();
        restore_pending(next.app.handle());
        let q = next.app.state::<TransferQueue>();
        let jobs = q.jobs.lock().unwrap();
        let has: Vec<_> = jobs.iter().map(|j| (j.id, j.resume.is_some())).collect();
        assert_eq!(
            has,
            [(1, true), (3, false), (6, true), (7, true), (8, false)]
        );
    }

    /// "Download as..." is no job. It takes the partial file of one with the same
    /// destination, but only when it replaces it: when it fails before that, the job still
    /// goes on from there.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_download_as_takes_a_partial_file_only_when_it_replaces_it() {
        let [a, _] = two_versions();
        for (remote, taken) in [("/none", false), ("/a", true)] {
            let rig = Rig::new().await;
            rig.connect("s1");
            rig.fail(true);
            rig.share(JobKind::Download, "s1", "a", &a);
            rig.until(&["0 failed"]).await;
            let local = rig.dir.join("shared").display().to_string();
            let part = std::path::PathBuf::from(part_path(&local));
            let begun = std::fs::read(&part).unwrap();
            assert!(begun == a[..begun.len()] && !begun.is_empty());
            let sftp = crate::sftp::testkit::connect(&rig.fx).await;
            // As `sftp_download` does it. Before the first byte is written, the job knows.
            let begins = || {
                assert!(std::fs::read(&part).unwrap() == begun);
                local_part_taken(rig.app.handle(), &local);
            };
            let ended = crate::commands::sftp::download_to(&sftp, remote, &local, begins).await;
            assert!(ended.is_err(), "{remote}");
            assert_eq!(part.exists(), !taken, "{remote}");
            rig.fail(false);
            rig.fx.knobs.lock().unwrap().bytes_read = 0;
            retry_jobs(rig.app.handle(), &[0], None);
            rig.until(&["0 done"]).await;
            assert!(rig.shared(JobKind::Download) == a);
            let read = rig.fx.knobs.lock().unwrap().bytes_read;
            let went_on = read < a.len() as u64;
            assert_eq!(went_on, !taken, "{remote}: read {read}");
        }
        let code = include_str!("../commands/sftp.rs");
        let command = body(code, "pub async fn sftp_download(");
        assert!(command.contains("|| tfq::local_part_taken(&app, &local);"));
        assert!(command.contains("download_to(&sftp, &remote, &local, begins)"));
    }

    /// A "Send to" counts its bytes from the first leg on, when it has no partial file yet,
    /// and its source can have grown since it was queued. Its row looked like one of an
    /// older version whose job had a partial file. After a restart it went on from the one
    /// that another transfer had left there.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn after_a_restart_a_job_without_a_partial_file_has_none() {
        let [a, b] = two_versions();
        let rig = Rig::new().await;
        rig.connect("s1");
        rig.fx.write("/a", &a);
        rig.fx.write("/b", &b);
        let send = |from: &str, size| {
            let (kind, session) = (JobKind::ServerCopy, String::from("s1"));
            let mut item = QueuedItem::simple(
                kind,
                session.clone(),
                "shop".into(),
                String::new(),
                from.into(),
                size,
            );
            item.target = Some(ServerCopyTarget {
                session_id: session,
                server_name: "shop".into(),
                remote_path: "/shared".into(),
            });
            enqueue(rig.app.handle(), vec![item]).unwrap();
        };
        rig.fx.knobs.lock().unwrap().write_fail_at = Some(5_000_000);
        send("/b", 6_000_000);
        rig.until(&["0 failed"]).await;
        remove_jobs(rig.app.handle(), &[0]);
        rig.fail(false);
        assert!(rig.fx.exists("/shared.sshspan-part"));

        set_rate_limit(rig.app.handle(), 8_000_000);
        send("/a", 1000);
        let q = rig.app.state::<TransferQueue>();
        let start = std::time::Instant::now();
        while q.jobs.lock().unwrap()[0].bytes_done <= 1000 {
            assert!(start.elapsed().as_secs() < 20, "{}", rig.reasons());
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        pause_jobs(rig.app.handle(), Some(&[1]));
        rig.until(&["1 paused"]).await;
        q.finish_save();
        {
            let job = &q.jobs.lock().unwrap()[0];
            assert!(job.resume.is_none() && job.bytes_done > job.size);
        }
        let next = rig.started_again();
        restore_pending(next.app.handle());
        next.connect("s2");
        resume_jobs(next.app.handle(), Some(&[1]));
        next.until(&["1 done"]).await;
        assert!(rig.fx.read("/shared") == a, "the two files were mixed");
    }

    /// The same for a job that has lost its partial file while it runs: its next progress
    /// writes bytes again.
    #[test]
    fn a_row_has_bytes_only_with_a_partial_file() {
        let mut job = test_job(1, JobState::Active);
        job.resume = Some(ResumeMode::Overwrite);
        job.bytes_done = 40;
        assert_eq!(job.to_row().bytes_done, 40);
        let taken = [job.writes()[1].clone()];
        assert!(job.part_taken(&taken) == Change::Made);
        job.bytes_done = 50;
        let row = job.to_row();
        assert_eq!(row.bytes_done, 0);
        assert_eq!(job_from_row(row).unwrap().resume, None);
    }

    /// The rows of two jobs name one partial file. It is not known whose it is.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_restored_jobs_do_not_share_a_partial_file() {
        let rig = Rig::new().await;
        let rows = [(1, "/a"), (2, "/A"), (3, "/b")].map(|(id, path)| {
            let mut job = test_job(id, JobState::Paused);
            job.remote_path = path.into();
            job.resume = Some(ResumeMode::Resume);
            job.bytes_done = 50;
            job.to_row()
        });
        let app = rig.app.handle();
        write_rows(&app.state::<crate::AppState>().db, &rows, &[]);
        restore_pending(app);
        let jobs = app.state::<TransferQueue>().jobs.lock().unwrap().clone();
        let has: Vec<_> = jobs
            .iter()
            .map(|j| (j.id, j.resume, j.bytes_done))
            .collect();
        let resume = Some(ResumeMode::Resume);
        assert_eq!(has, [(1, None, 0), (2, None, 0), (3, resume, 50)]);
    }

    #[cfg(unix)]
    fn is_over(job: &TransferJob) -> bool {
        matches!(job.state, JobState::Done | JobState::Failed)
    }

    /// The request that puts a file in its place: over another one, or at a free name.
    #[cfg(unix)]
    fn last_step(on_exists: OnExists) -> &'static str {
        match on_exists {
            OnExists::Ask | OnExists::Skip => "rename",
            _ => "posix-rename",
        }
    }

    /// The server put the file in its place, and the answer was lost with the connection.
    /// The next attempt finds its own file there. A rule must not judge that one, and it
    /// gets its time all the same.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_upload_that_nobody_heard_of_is_done() {
        for (on_exists, verify) in [
            (OnExists::Ask, false),
            (OnExists::Overwrite, false),
            (OnExists::Newer, false),
            (OnExists::Newer, true),
        ] {
            let rig = Rig::new().await;
            rig.connect("s1");
            if on_exists != OnExists::Ask {
                rig.fx.write("/f0", b"old");
                set_local_mtime(&rig.fx.path("/f0"), 1_000_000_000).unwrap();
            }
            let local = rig.dir.join("f0");
            std::fs::write(&local, noise(0, 1000)).unwrap();
            set_local_mtime(&local, 1_600_000_000).unwrap();
            let mut item = QueuedItem::simple(
                JobKind::Upload,
                "s1".into(),
                "shop".into(),
                local.display().to_string(),
                "/f0".into(),
                1000,
            );
            item.on_exists = on_exists;
            item.preserve_ts = Some(true);
            let verified = if verify { "true" } else { "false" };
            let db = &rig.app.state::<crate::AppState>().db;
            db.set_config("setting.sftpVerifyTransfers", verified)
                .unwrap();
            let step = last_step(on_exists);
            rig.fx.knobs.lock().unwrap().silent_from = Some((step, 0));
            enqueue(rig.app.handle(), vec![item]).unwrap();
            rig.until_silent().await;
            let sent = rig.fx.ops().len();
            rig.drop_line("s1");
            rig.until_count("1 waits").await;
            rig.fx.knobs.lock().unwrap().silent = false;
            rig.connect("s2");
            rig.until_count("1 done").await;
            assert_eq!(rig.reasons(), "0 \"done\" null", "{on_exists:?}");
            let last = rig.fx.ops().split_off(sent);
            let read = format!("open /f0 {:?}", OpenFlags::READ);
            let reads = 1 + usize::from(verify);
            assert_eq!(last[..reads], vec![read; reads], "{on_exists:?}");
            assert_eq!(last[reads..], ["setstat /f0"], "{on_exists:?}");
            rig.assert_sent([0], 1000);
            let time = std::fs::metadata(rig.fx.path("/f0")).unwrap().modified();
            let time = time.unwrap().duration_since(std::time::UNIX_EPOCH).unwrap();
            assert_eq!(time.as_secs(), 1_600_000_000, "{on_exists:?}");
        }
    }

    /// The same for a "Send to". It said that the file already existed, at every Retry too,
    /// or sent it again. A file that is not the one it sent is not taken for it.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_send_to_that_nobody_heard_of_is_done() {
        let ours = noise(0, 1000);
        let mut other = ours.clone();
        other[0] ^= 1;
        for (on_exists, verify, there) in [
            (OnExists::Ask, false, &ours),
            (OnExists::Ask, true, &ours),
            (OnExists::Overwrite, false, &ours),
            (OnExists::Newer, false, &ours),
            (OnExists::Ask, false, &other),
        ] {
            let case = format!("{on_exists:?}, verify {verify}, ours {}", *there == ours);
            let rig = Rig::new().await;
            rig.connect("s1");
            rig.fx.write("/f0", &ours);
            set_local_mtime(&rig.fx.path("/f0"), 1_600_000_000).unwrap();
            if on_exists != OnExists::Ask {
                rig.fx.write("/copy", b"old");
                set_local_mtime(&rig.fx.path("/copy"), 1_000_000_000).unwrap();
            }
            let mut item = QueuedItem::simple(
                JobKind::ServerCopy,
                "s1".into(),
                "shop".into(),
                String::new(),
                "/f0".into(),
                1000,
            );
            item.on_exists = on_exists;
            item.target = Some(ServerCopyTarget {
                session_id: "s1".into(),
                server_name: "shop".into(),
                remote_path: "/copy".into(),
            });
            let verified = if verify { "true" } else { "false" };
            let db = &rig.app.state::<crate::AppState>().db;
            db.set_config("setting.sftpVerifyTransfers", verified)
                .unwrap();
            let step = last_step(on_exists);
            rig.fx.knobs.lock().unwrap().silent_from = Some((step, 0));
            enqueue(rig.app.handle(), vec![item]).unwrap();
            rig.until_silent().await;
            rig.drop_line("s1");
            rig.until_count("1 waits").await;
            assert!(rig.fx.read("/copy") == ours, "{case}");
            rig.fx.write("/copy", there);
            let sent = rig.fx.ops().len();
            rig.fx.knobs.lock().unwrap().silent = false;
            rig.connect("s2");
            if *there == ours {
                rig.until_count("1 done").await;
                assert_eq!(rig.reasons(), "0 \"done\" null", "{case}");
            } else {
                rig.until_count("1 failed").await;
                assert!(rig.reasons().contains("already exists"), "{case}");
            }
            // It only looks.
            let looks = rig.fx.ops().split_off(sent);
            let read = format!("{:?}", OpenFlags::READ);
            assert!(looks.iter().all(|op| op.ends_with(&read)), "{looks:?}");
            assert!(rig.fx.read("/copy") == *there, "{case}");
        }
    }

    /// The server hangs in the last step, and the connection is lost. While the next attempt
    /// writes the `.part` again, the old request gives it its name. The file is complete in
    /// the end, but the job was listed as failed: its `.part` was gone.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_file_that_a_late_rename_put_in_its_place_is_done() {
        for (on_exists, verify, size) in [
            (OnExists::Ask, false, 1000),
            (OnExists::Overwrite, false, 1000),
            (OnExists::Overwrite, true, AT_WORST + 200_000),
            (OnExists::Newer, true, 1000),
            (OnExists::Newer, false, AT_WORST + 200_000),
        ] {
            for kind in [JobKind::Upload, JobKind::ServerCopy] {
                let case = format!("{kind:?}, {on_exists:?}, verify {verify}, {size}");
                let source = noise(0, size);
                let rig = Rig::new().await;
                rig.late_rename(kind, &source, on_exists, verify).await;
                rig.stall(false);
                rig.until_job(is_over).await;
                assert_eq!(rig.reasons(), "0 \"done\" null", "{case}");
                assert!(rig.fx.read("/to") == source, "{case}");
                let ops = rig.fx.ops();
                // It gets its time, as after a last step that succeeds.
                assert_eq!(ops.last().unwrap(), "setstat /to", "{case}");
                let renames = ops.iter().filter(|op| op.contains("rename"));
                assert_eq!(renames.count(), 1, "{case}");
            }
        }
    }

    /// The next attempt ends too, before it has written all: by its time the unfinished file
    /// at the name is the newer one, and a skip would have said that all is well.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_unfinished_file_that_a_late_rename_put_there_is_not_left_alone() {
        let newer = "changed during the transfer (overwrite if newer).";
        for (on_exists, why) in [
            (OnExists::Newer, newer),
            (OnExists::Skip, "already exists."),
        ] {
            for kind in [JobKind::Upload, JobKind::ServerCopy] {
                let source = noise(0, 1000);
                let rig = Rig::new().await;
                rig.late_rename(kind, &source, on_exists, false).await;
                rig.drop_line("s2");
                rig.until_count("1 waits").await;
                rig.stall(false);
                rig.connect("s3");
                rig.until_job(is_over).await;
                let want = format!("0 \"failed\" \"Not replaced: /to {why}\"");
                assert_eq!(rig.reasons(), want, "{kind:?}");
                // The row offers to replace it, and that sends the file again.
                retry_jobs(rig.app.handle(), &[0], Some(OnExists::Overwrite));
                rig.until_count("1 done").await;
                assert!(rig.fx.read("/to") == source, "{kind:?} {on_exists:?}");
            }
        }
    }

    /// A pause stops the attempt while the hash is made, and in the look after the last step.
    /// The next one must look first, or its own file is one that must not be replaced.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_file_that_a_late_rename_put_in_its_place_is_looked_for_again() {
        for (on_exists, verify) in [
            (OnExists::Ask, true),
            (OnExists::Newer, true),
            (OnExists::Ask, false),
        ] {
            for kind in [JobKind::Upload, JobKind::ServerCopy] {
                let source = noise(0, 1000);
                let rig = Rig::new().await;
                rig.late_rename(kind, &source, on_exists, verify).await;
                // From the first read on, which is one of these two.
                rig.fx.knobs.lock().unwrap().silent_from = Some(("read", 0));
                rig.stall(false);
                rig.until_silent().await;
                pause_jobs(rig.app.handle(), None);
                let paused = rig.until_count("1 paused");
                let soon = std::time::Duration::from_secs(5);
                let paused = tokio::time::timeout(soon, paused).await;
                paused.expect("it waits for the server");
                rig.fx.knobs.lock().unwrap().silent = false;
                resume_jobs(rig.app.handle(), None);
                rig.until_job(is_over).await;
                assert_eq!(rig.reasons(), "0 \"done\" null", "{kind:?} {on_exists:?}");
                assert!(rig.fx.read("/to") == source, "{kind:?} {on_exists:?}");
            }
        }
    }

    /// Without its `.part` a transfer fails when the file at the name is not the one it
    /// sent, also when only its start differs.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_transfer_without_its_part_takes_no_other_file_for_its_own() {
        let ours = noise(0, 100_000);
        let other = noise(1, 100_000);
        let mut same_end = ours.clone();
        same_end[0] ^= 1;
        let (other, same_end) = (Some(&other), Some(&same_end));
        // What is there before, and what comes meanwhile.
        for (case, old, new) in [
            ("nothing is there", None, None),
            ("the old file is gone", other, None),
            ("the old file with a new time", same_end, same_end),
            ("another file", same_end, other),
            ("another file with the same end", other, same_end),
            ("one with the same end at a free name", None, same_end),
        ] {
            for (kind, verify) in [
                (JobKind::Upload, false),
                (JobKind::Upload, true),
                (JobKind::ServerCopy, false),
                (JobKind::ServerCopy, true),
            ] {
                let rig = Rig::new().await;
                let write = |bytes: &Vec<u8>, time| {
                    rig.fx.write("/to", bytes);
                    set_local_mtime(&rig.fx.path("/to"), time).unwrap();
                };
                if let Some(bytes) = old {
                    write(bytes, 1_000_000_000);
                }
                rig.connect("s1");
                rig.stall(true);
                rig.send_one(kind, &ours, OnExists::Overwrite, verify);
                rig.until_job(|j| j.resume.is_some()).await; // it has opened the `.part`
                std::fs::remove_file(rig.fx.path("/to.sshspan-part")).unwrap();
                if case == "the old file is gone" {
                    std::fs::remove_file(rig.fx.path("/to")).unwrap();
                }
                if let Some(bytes) = new {
                    write(bytes, 1_700_000_000);
                }
                let there = std::fs::read(rig.fx.path("/to")).ok();
                rig.stall(false);
                rig.until_job(is_over).await;
                let case = format!("{kind:?}, verify {verify}: {case}");
                assert_eq!(rig.count(), "1 failed", "{case}");
                let why = rig.reasons();
                assert!(why.contains("No such file"), "{case}: {why}");
                let now = std::fs::read(rig.fx.path("/to")).ok();
                assert!(now == there, "{case}");
            }
        }
    }

    /// The server can take longer for a request than the app waits for an answer. Before
    /// that is over no other attempt begins: a REMOVE that is carried out late would take
    /// its file.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_late_answer_is_waited_for_before_a_file_is_given_up() {
        let ms = std::time::Duration::from_millis;
        let try_it = async |late: &'static str, old: bool, refused: bool| {
            let (sftp, fx) = crate::sftp::testkit::serve().await;
            sftp.set_timeout(1);
            fx.write("/a.sshspan-part", b"new");
            if old {
                fx.write("/a", b"old");
            }
            let on_exists = OnExists::Overwrite;
            let dest = remote_target(&sftp, "/a", on_exists, SizeTime::default()).await;
            let dest = dest.unwrap().unwrap();
            {
                let mut knobs = fx.knobs.lock().unwrap();
                knobs.posix_rename = late == "posix-rename";
                knobs.late = vec![(late, ms(1500))];
                knobs.remove_refused = refused.then(|| "/a".into()).into_iter().collect();
            }
            let put = put_remote_in_place(&sftp, "/a.sshspan-part", &dest, Some(3)).await;
            (put, fx)
        };
        for (late, old) in [
            ("rename", false),
            ("rename", true),
            ("remove", true),
            ("posix-rename", true),
        ] {
            let (put, fx) = try_it(late, old, false).await;
            assert_eq!(put, Ok(()), "{late} {old}");
            assert_eq!(fx.read("/a"), b"new", "{late} {old}");
        }
        // Our file is gone, but not to its new name: somebody took it away.
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        sftp.set_timeout(1);
        fx.write("/a.sshspan-part", b"new");
        let dest = remote_target(&sftp, "/a", OnExists::Ask, SizeTime::default()).await;
        let dest = dest.unwrap().unwrap();
        fx.knobs.lock().unwrap().late = vec![("rename", ms(1500))];
        let taken = async {
            tokio::time::sleep(ms(500)).await;
            std::fs::remove_file(fx.path("/a.sshspan-part")).unwrap();
        };
        let put = put_remote_in_place(&sftp, "/a.sshspan-part", &dest, Some(3));
        let (put, ()) = tokio::join!(put, taken);
        assert!(put.is_err());
        // It was refused, late. Another attempt can do no harm.
        let (put, fx) = try_it("remove", true, true).await;
        let why = put.unwrap_err().to_string();
        assert_eq!(classify_error(&why), ErrorClass::Retryable);
        assert_eq!(fx.read("/a"), b"old");
        // Refused late in one step: the other way is tried, and that says why not.
        let (put, fx) = try_it("posix-rename", true, true).await;
        assert!(put.unwrap_err().to_string().contains("ermission denied"));
        assert_eq!(fx.read("/a"), b"old");
    }

    /// Without any answer the request can still be carried out later, so no attempt begins
    /// by itself, whatever the file is called, and nothing more is asked of the server.
    /// When the channel has ended, nothing is waited for.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_file_is_not_replaced_again_while_the_server_is_silent() {
        for (late, closed) in [
            ("remove", false),
            ("remove", true),
            ("rename", false),
            ("rename", true),
            ("posix-rename", false),
            ("posix-rename", true),
        ] {
            let (sftp, fx) = crate::sftp::testkit::serve().await;
            fx.knobs.lock().unwrap().posix_rename = late == "posix-rename";
            fx.write("/timeout", b"old");
            fx.write("/timeout.sshspan-part", b"new");
            let on_exists = OnExists::Overwrite;
            let dest = remote_target(&sftp, "/timeout", on_exists, SizeTime::default()).await;
            let dest = dest.unwrap().unwrap();
            let long = std::time::Duration::from_millis(2500);
            fx.knobs.lock().unwrap().late = vec![(late, long)];
            sftp.set_timeout(1);
            let put = put_remote_in_place(&sftp, "/timeout.sshspan-part", &dest, Some(3));
            let meanwhile = async {
                while !fx.knobs.lock().unwrap().late.is_empty() {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
                if closed {
                    fx.cut();
                } else {
                    sftp.set_timeout(0); // the three minutes pass at once
                }
            };
            let start = std::time::Instant::now();
            let (put, ()) = tokio::join!(put, meanwhile);
            let err = put.unwrap_err().to_string();
            assert!(start.elapsed() < long, "{late}: {err}");
            assert_eq!(err.contains(NO_ANSWER), !closed, "{late}: {err}");
            if !closed {
                assert_eq!(classify_error(&err), ErrorClass::Terminal, "{err}");
            }
            // What was asked is carried out all the same, and it was the last.
            sftp.set_timeout(5);
            tokio::time::sleep(long).await;
            if late == "posix-rename" {
                assert_eq!(fx.read("/timeout"), b"new");
                assert_eq!(fx.ops().len(), 1, "{:?}", fx.ops());
                continue;
            }
            assert_eq!(fx.exists("/timeout"), late == "rename", "{late}");
            assert_eq!(fx.read("/timeout.sshspan-part"), b"new");
            let removes = fx.ops().into_iter().filter(|op| op.starts_with("remove"));
            assert_eq!(removes.count(), usize::from(late == "remove"));
        }
    }

    /// The same with a worker, on a connection that lives: the job runs until it knows.
    /// The file used to be done and gone a moment later.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_replaced_file_is_not_taken_by_a_late_remove() {
        let rig = Rig::new().await;
        rig.fx.write("/f0", b"old");
        {
            let mut knobs = rig.fx.knobs.lock().unwrap();
            knobs.patience = Some(1);
            knobs.posix_rename = false;
            knobs.late = vec![("remove", std::time::Duration::from_millis(4500))];
        }
        rig.connect("s1");
        rig.send("s1", 1, 1000, OnExists::Overwrite);
        let start = std::time::Instant::now();
        rig.until_count("1 done").await;
        assert!(start.elapsed().as_millis() > 4500);
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        rig.assert_sent([0], 1000);
        let removes = rig.fx.ops().into_iter().filter(|op| op == "remove /f0");
        assert_eq!(removes.count(), 1);
    }

    /// The shell can end while a file opens its channel. Its session is still listed for a
    /// moment then, and its connection lives.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_file_that_opens_its_channel_when_the_shell_ends_does_not_fail() {
        let rig = Rig::new().await;
        rig.deaf.store(true, Ordering::SeqCst);
        rig.connect("s1");
        rig.upload("s1", 2, 1000);
        rig.stays("2 active").await;
        rig.end("s1", false);
        rig.until_count("2 paused").await;
    }

    /// The connection can go between the final rename and its answer. The next attempt
    /// then finds the file at the free name, and must not take it for somebody else's.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_upload_whose_last_answer_was_lost_has_arrived() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        let source = noise(1, 100_000);
        let mut local = std::io::Cursor::new(source.clone());
        let mut there = async |bytes: &[u8]| {
            fx.write("/a", bytes);
            arrived(&sftp, "/a", &mut local, 100_000).await
        };
        assert!(there(&source).await);
        assert!(!there(&source[1..]).await, "another size");
        assert!(!there(&noise(2, 100_000)).await, "another content");
        fx.write("/a.sshspan-part", b"half");
        assert!(!there(&source).await, "ours is still there");
        std::fs::remove_file(fx.path("/a.sshspan-part")).unwrap();
        fx.symlink("a", "/link");
        assert!(!arrived(&sftp, "/link", &mut local, 100_000).await);
        assert!(!arrived(&sftp, "/none", &mut local, 100_000).await);
        // An empty file is known by its size alone.
        fx.write("/empty", b"");
        assert!(arrived(&sftp, "/empty", &mut local, 0).await);

        // Only a verified transfer looks at all of it.
        let file = scratch().join("a");
        std::fs::write(&file, &source).unwrap();
        let cancel = AtomicBool::default();
        let mut other = source.clone();
        other[0] ^= 1;
        for (there, same) in [(&source, true), (&other, false)] {
            fx.write("/a", there);
            assert!(arrived(&sftp, "/a", &mut local, 100_000).await);
            let hash = local_sha256(&file, Arc::default());
            assert_eq!(same_content(&sftp, "/a", hash, &cancel).await, same);
        }
        let _ = std::fs::remove_dir_all(file.parent().unwrap());
    }

    /// When the server does not answer in time, nobody knows how much of the file is there.
    /// The partial file used to be deleted, and the upload started at zero.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_upload_without_an_answer_keeps_its_partial_file() {
        let late = std::time::Duration::from_millis(1500);
        let source = noise(1, AT_WORST + 200_000);
        for begun in [AT_WORST + 100_000, source.len()] {
            let (sftp, fx) = crate::sftp::testkit::serve().await;
            fx.write("/a.sshspan-part", &source[..begun]);
            sftp.set_timeout(1);
            for request in ["lstat", "read"] {
                match request {
                    "read" => fx.knobs.lock().unwrap().read_delay = Some(late),
                    _ => fx.knobs.lock().unwrap().late = vec![(request, late)],
                }
                let sent = upload_via_part(&sftp, "/a", &source, ResumeMode::Resume).await;
                let class = classify_error(&sent.unwrap_err());
                assert_eq!(class, ErrorClass::Retryable, "{request}");
                assert!(fx.read("/a.sshspan-part") == source[..begun], "{request}");
            }
            // The next attempt goes on.
            let next = upload_via_part(&sftp, "/a", &source, ResumeMode::Resume).await;
            assert_eq!(next, Ok((begun - AT_WORST) as u64));
            assert!(fx.read("/a") == source);
        }
    }

    /// What was on its way when the connection was lost can reach the server while the next
    /// attempt writes, or later. It must not get into the file a second time.
    #[cfg(unix)]
    #[tokio::test]
    async fn late_data_of_a_lost_connection_does_no_harm() {
        use tokio::io::AsyncWriteExt;
        let (old, fx) = crate::sftp::testkit::serve().await;
        let new = crate::sftp::testkit::connect(&fx).await;
        let source = noise(1, 200_000);
        let part = "/a.sshspan-part";
        fx.write(part, &source[..100_000]);
        let open = async |sftp| {
            let mut local = std::io::Cursor::new(source.clone());
            let opened = open_upload_part(sftp, part, 100_000, &mut local, None).await;
            opened.unwrap().0
        };
        let (mut first, mut second) = (open(&old).await, open(&new).await);
        first.write_all(&source[100_000..130_000]).await.unwrap();
        first.flush().await.unwrap();
        second.write_all(&source[100_000..]).await.unwrap();
        second.flush().await.unwrap();
        first.write_all(&source[130_000..150_000]).await.unwrap();
        first.flush().await.unwrap();
        assert!(fx.read(part) == source);
    }

    /// A partial file that is made only after the next attempt has looked for one, because
    /// its connection was lost meanwhile, is replaced too. A link never leads anywhere.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_partial_file_that_turns_up_late_is_replaced() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        fx.write("/victim", b"victim data");
        fx.knobs.lock().unwrap().swap_for_link_on_open =
            Some(("/a.sshspan-part".into(), "victim".into()));
        let sent = upload_via_part(&sftp, "/a", b"new", ResumeMode::Overwrite).await;
        assert_eq!(sent, Ok(0));
        assert_eq!(fx.read("/a"), b"new");
        assert_eq!(fx.read("/victim"), b"victim data");
        // What cannot be cleaned away is not written to.
        fx.mkdir("/b.sshspan-part");
        let sent = upload_via_part(&sftp, "/b", b"new", ResumeMode::Overwrite).await;
        assert_eq!(sent, Err(part_in_the_way("/b.sshspan-part")));
    }

    /// The connection can go after the partial file has got the permissions of the
    /// read-only file that it replaces. The server does not open it for writing then, and
    /// every later attempt would fail.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_partial_file_that_cannot_be_opened_is_made_anew() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        let source = noise(1, AT_WORST + 1000);
        fx.write("/a.sshspan-part", &source);
        fx.knobs.lock().unwrap().open_refused_once = Some("/a.sshspan-part".into());
        let sent = upload_via_part(&sftp, "/a", &source, ResumeMode::Resume).await;
        assert_eq!(sent, Ok(0));
        assert!(fx.read("/a") == source);
    }

    // ── rebinding to reconnected sessions (A7-17) ────────────────────────────

    fn live(session: &str, server: &str, started_at_ms: i64) -> LiveSession {
        LiveSession {
            session_id: session.into(),
            server_id: server.into(),
            started_at_ms,
        }
    }

    /// A restored job must come back with the saved-server ids it was queued
    /// with: they are the ONLY thing that outlives the dead session ids, so a
    /// row that lost them would make "reconnect and resume" impossible.
    #[test]
    fn restored_jobs_keep_their_server_ids_and_come_back_paused() {
        let mut job = test_job(7, JobState::Active);
        job.kind = JobKind::ServerCopy;
        job.target_session_id = Some("t1".into());
        job.target_server_name = Some("tgt".into());
        job.target_server_id = Some("server-2".into());
        job.target_remote_path = Some("/dest".into());

        let restored = job_from_row(job.to_row()).expect("restorable row");

        assert_eq!(restored.id, 7);
        assert_eq!(restored.state, JobState::Paused, "never auto-started");
        assert_eq!(restored.server_id.as_deref(), Some("server-1"));
        assert_eq!(restored.target_server_id.as_deref(), Some("server-2"));
        assert!(restored
            .error
            .as_deref()
            .is_some_and(|e| e.contains("reconnect to \"srv\"")));
    }

    #[test]
    fn unknown_row_kinds_are_not_restored() {
        let mut row = test_job(1, JobState::Queued).to_row();
        row.kind = "mystery".into();
        assert!(job_from_row(row).is_err());
    }

    #[test]
    fn rebind_keeps_a_session_that_is_still_live() {
        let mut job = test_job(1, JobState::Paused);
        let live = [live("s1", "server-1", 10), live("s9", "server-1", 99)];
        assert_eq!(rebind_job(&mut job, &live), Rebind::Ready);
        // Two tabs to one server: the job stays on ITS session, not the newer.
        assert_eq!(job.session_id, "s1");
    }

    #[test]
    fn rebind_moves_a_dead_session_to_the_newest_live_one_of_the_same_server() {
        let mut job = test_job(1, JobState::Paused);
        job.session_id = "dead".into();
        let live = [
            live("old", "server-1", 10),
            live("new", "server-1", 20),
            live("elsewhere", "server-2", 30),
        ];
        assert_eq!(rebind_job(&mut job, &live), Rebind::Ready);
        assert_eq!(job.session_id, "new");
    }

    /// A transfer must never silently move to a different host.
    #[test]
    fn rebind_never_crosses_servers() {
        let mut job = test_job(1, JobState::Paused);
        job.session_id = "dead".into();
        let live = [live("other", "server-2", 10)];
        assert_eq!(rebind_job(&mut job, &live), Rebind::NeedsReconnect);
        assert_eq!(job.session_id, "dead", "a failed rebind changes nothing");
    }

    /// Jobs persisted before `server_id` existed cannot be matched to anything
    /// but their own (long dead) session.
    #[test]
    fn rebind_needs_a_server_id_to_match_on() {
        let mut job = test_job(1, JobState::Paused);
        job.session_id = "dead".into();
        job.server_id = None;
        let live = [live("s2", "server-1", 10)];
        assert_eq!(rebind_job(&mut job, &live), Rebind::NeedsReconnect);
        assert_eq!(rebind_job(&mut job, &[]), Rebind::NeedsReconnect);
    }

    /// A server-to-server copy has two endpoints and needs BOTH, matched
    /// independently by their own server ids.
    #[test]
    fn rebind_covers_both_ends_of_a_server_copy() {
        let mut job = test_job(1, JobState::Paused);
        job.kind = JobKind::ServerCopy;
        job.session_id = "src-dead".into();
        job.target_session_id = Some("tgt-dead".into());
        job.target_server_id = Some("server-2".into());

        // Only the source server is back: that end moves, and the note names the other.
        job.target_server_name = Some("backup".into());
        let only_source = [live("src-new", "server-1", 10)];
        let note = |job: &mut TransferJob, live: &[LiveSession]| {
            assert_eq!(rebind_job(job, live), Rebind::NeedsReconnect);
            reconnect_note(job, live, "resume")
        };
        let both_away = "Reconnect to \"srv\" and \"backup\" to resume.";
        assert_eq!(note(&mut job, &[]), both_away);
        let target_away = "Reconnect to \"backup\" to resume.";
        assert_eq!(note(&mut job, &only_source), target_away);
        assert_eq!(job.session_id, "src-new");
        assert_eq!(job.target_session_id.as_deref(), Some("tgt-dead"));

        // Both are back: both ends move.
        let both = [
            live("src-new", "server-1", 10),
            live("tgt-new", "server-2", 11),
        ];
        assert_eq!(rebind_job(&mut job, &both), Rebind::Ready);
        assert_eq!(job.session_id, "src-new");
        assert_eq!(job.target_session_id.as_deref(), Some("tgt-new"));
    }

    /// The end-to-end behaviour A7-17 is about: pause → connection drops →
    /// reconnect → Resume must continue the transfer on the NEW session.
    #[test]
    fn resume_continues_a_paused_job_on_the_reconnected_session() {
        let mut job = test_job(1, JobState::Paused);
        job.session_id = "dead".into();
        job.resume = Some(ResumeMode::Overwrite);
        job.error = Some("Session closed before restart - reconnect.".into());

        resume_paused(&mut job, &[live("fresh", "server-1", 5)]);

        assert_eq!(job.state, JobState::Queued);
        assert_eq!(job.session_id, "fresh");
        assert_eq!(
            job.resume,
            Some(ResumeMode::Resume),
            "continue the .sshspan-part"
        );
        assert_eq!(job.error, None);
    }

    /// With nothing to reconnect to, Resume must NOT start the job (it could
    /// only fail with "Session closed.", losing the helpful note) - it stays
    /// Paused and says what to do. This also makes "Resume all" safe to call
    /// without first working out which servers are connected.
    #[test]
    fn resume_leaves_a_job_paused_while_its_server_is_not_connected() {
        let mut job = test_job(1, JobState::Paused);
        job.session_id = "dead".into();

        resume_paused(&mut job, &[live("other", "server-2", 5)]);

        assert_eq!(job.state, JobState::Paused);
        assert_eq!(job.session_id, "dead");
        assert_eq!(
            job.error.as_deref(),
            Some("Reconnect to \"srv\" to resume.")
        );
    }

    /// The note of a server-to-server copy names the server that is missing, or both.
    #[test]
    fn the_note_of_a_server_copy_names_the_server_that_is_missing() {
        let mut job = test_job(1, JobState::Paused);
        job.kind = JobKind::ServerCopy;
        job.session_id = "src-dead".into();
        job.target_session_id = Some("tgt-dead".into());
        job.target_server_id = Some("server-2".into());
        job.target_server_name = Some("tgt".into());
        let (source, target) = (live("a", "server-1", 5), live("b", "server-2", 5));

        for (sessions, missing) in [
            (vec![source], "\"tgt\""),
            (vec![target], "\"srv\""),
            (Vec::new(), "\"srv\" and \"tgt\""),
        ] {
            job.state = JobState::Paused;
            resume_paused(&mut job, &sessions);
            assert_eq!(
                job.error,
                Some(format!("Reconnect to {missing} to resume."))
            );
            job.state = JobState::Failed;
            retry_failed(&mut job, &sessions, None);
            assert_eq!(job.error, Some(format!("Reconnect to {missing} to retry.")));
        }
    }

    #[test]
    fn retry_rebinds_a_failed_job_after_a_reconnect() {
        let mut job = test_job(1, JobState::Failed);
        job.session_id = "dead".into();
        job.error = Some("Session closed.".into());
        job.attempts = 3;
        job.bytes_done = 50;

        retry_failed(&mut job, &[live("fresh", "server-1", 5)], None);

        assert_eq!(job.state, JobState::Queued);
        assert_eq!(job.session_id, "fresh");
        assert_eq!(
            (job.error.as_deref(), job.attempts, job.bytes_done),
            (None, 0, 0)
        );
    }

    #[test]
    fn retry_keeps_a_failed_job_failed_while_its_server_is_not_connected() {
        let mut job = test_job(1, JobState::Failed);
        job.session_id = "dead".into();
        job.error = Some("Session closed.".into());

        retry_failed(&mut job, &[], None);

        assert_eq!(job.state, JobState::Failed);
        assert_eq!(job.error.as_deref(), Some("Reconnect to \"srv\" to retry."));
    }

    /// A failure unrelated to the session (the server said no) on a session
    /// that is still alive retries exactly as before.
    #[test]
    fn retry_on_a_live_session_just_requeues() {
        let mut job = test_job(1, JobState::Failed);
        job.error = Some("Permission denied".into());

        retry_failed(&mut job, &[live("s1", "server-1", 5)], None);

        assert_eq!(job.state, JobState::Queued);
        assert_eq!(job.session_id, "s1");
    }

    #[test]
    fn classify_error_recognizes_retryable_phrases() {
        // The task's own examples, plus the shapes std::io::Error /
        // sftp_error_detail actually render for them.
        for msg in [
            "Connection reset by peer (os error 104)",
            "connection closed",
            "Broken pipe (os error 32)",
            "Operation timed out (os error 110)",
            "read for hashing failed: timeout",
            "temporary failure in name resolution",
            "unexpected EOF at 10 of 11 skipped bytes",
        ] {
            assert_eq!(
                classify_error(msg),
                ErrorClass::Retryable,
                "expected retryable: {msg:?}"
            );
        }
    }

    #[test]
    fn classify_error_recognizes_terminal_phrases() {
        for msg in [
            "Permission denied (code 3)",
            "SFTP server returned no such file",
            "disk full",
            "quota exceeded",
            "invalid handle",
            "unsupported operation",
            CHECKSUM_MISMATCH,
        ] {
            assert_eq!(
                classify_error(msg),
                ErrorClass::Terminal,
                "expected terminal: {msg:?}"
            );
        }
    }

    #[test]
    fn classify_error_defaults_unrecognized_to_terminal() {
        // Conservative by design: an error this function has never seen
        // before must not be auto-retried.
        assert_eq!(
            classify_error("some brand new SFTP extension error nobody has seen"),
            ErrorClass::Terminal
        );
    }

    #[test]
    fn classify_error_terminal_wins_when_both_match() {
        assert_eq!(
            classify_error("no such file (connection reset while retrying)"),
            ErrorClass::Terminal
        );
    }

    #[test]
    fn backoff_schedule_is_2_4_8_seconds() {
        assert_eq!(backoff_delay(1), std::time::Duration::from_secs(2));
        assert_eq!(backoff_delay(2), std::time::Duration::from_secs(4));
        assert_eq!(backoff_delay(3), std::time::Duration::from_secs(8));
    }

    #[test]
    fn rate_bucket_step_unlimited_never_waits() {
        let (after, wait) = rate_bucket_step(0.0, 10.0, 0, 10_000_000);
        assert_eq!(after, 0.0);
        assert!(wait.is_none());
    }

    #[test]
    fn rate_bucket_step_empty_bucket_waits_proportionally() {
        // 256 KiB at a 1,000,000 B/s cap from a freshly-created (empty)
        // bucket: no time has elapsed to refill, so the whole chunk is debt.
        let bytes = 256 * 1024u64;
        let (after, wait) = rate_bucket_step(0.0, 0.0, 1_000_000, bytes);
        assert!(after < 0.0);
        let wait = wait.expect("an empty bucket must wait for a nonzero chunk");
        let expected = bytes as f64 / 1_000_000.0;
        assert!(
            (wait.as_secs_f64() - expected).abs() < 1e-9,
            "expected ~{expected}s, got {:?}",
            wait
        );
    }

    #[test]
    fn rate_bucket_step_refill_lets_a_small_chunk_through_free() {
        // A full bucket (tokens == cap) can absorb a chunk smaller than the
        // cap with no wait at all.
        let (after, wait) = rate_bucket_step(1_000_000.0, 0.0, 1_000_000, 1_000);
        assert_eq!(after, 999_000.0);
        assert!(wait.is_none());
    }

    #[test]
    fn rate_bucket_step_refill_caps_at_one_second() {
        // A long idle gap (e.g. a paused job) must not bank an unbounded
        // burst credit - refill never exceeds one second's worth of the cap.
        let (after, wait) = rate_bucket_step(0.0, 1000.0, 1_000_000, 0);
        assert_eq!(after, 1_000_000.0);
        assert!(wait.is_none());
    }

    #[test]
    fn dispatch_skips_paused_and_pending_backoff_jobs() {
        let now = std::time::SystemTime::now();
        assert!(!is_dispatchable(&test_job(1, JobState::Paused), now));
        assert!(!is_dispatchable(&test_job(2, JobState::Active), now));
        assert!(!is_dispatchable(&test_job(3, JobState::Done), now));
        assert!(!is_dispatchable(&test_job(4, JobState::Failed), now));
        assert!(!is_dispatchable(&test_job(5, JobState::Cancelled), now));

        // A freshly enqueued Queued job (no retry_at) is eligible right away.
        assert!(is_dispatchable(&test_job(6, JobState::Queued), now));

        // A Queued job mid-backoff is skipped until its retry_at passes.
        let mut retrying = test_job(7, JobState::Queued);
        retrying.retry_at = Some(now + std::time::Duration::from_secs(2));
        assert!(!is_dispatchable(&retrying, now));
        assert!(is_dispatchable(
            &retrying,
            now + std::time::Duration::from_secs(3)
        ));
    }

    /// With transfer verification on, a copy from or to a
    /// server that reports no sizes was compared against the hash of an
    /// EMPTY remote file - a "checksum mismatch" for every good copy, which
    /// the verification then deleted. The queue's check now passes for a good
    /// copy.
    #[cfg(unix)]
    #[tokio::test]
    async fn rw_b6_a_good_copy_on_a_server_without_sizes_verifies() {
        let (sftp, fx) = crate::sftp::testkit::serve().await;
        let payload: Vec<u8> = (0..300_000u32).map(|i| (i * 7 % 256) as u8).collect();
        fx.write("/copy.bin", &payload);
        fx.knobs.lock().unwrap().strip_size_mtime = true;
        let local =
            std::env::temp_dir().join(format!("sshspan-rw-verify-{}", uuid::Uuid::new_v4()));
        std::fs::write(&local, &payload).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let local_hash = local_sha256(&local, cancel.clone()).await;
        let remote_hash = crate::commands::sftp::remote_sha256(&sftp, "/copy.bin", None)
            .await
            .map_err(|e| e.0);
        let _ = std::fs::remove_file(&local);
        assert_eq!(same_checksum(remote_hash, local_hash), Ok(true));
    }
}
