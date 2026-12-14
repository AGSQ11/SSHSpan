//! Embedded SSH client (PuTTY-style interactive terminal).
//!
//! Architecture:
//! - A `SessionRegistry` (Tauri-managed state) tracks live interactive sessions.
//! - Each session runs as a spawned tokio task that owns a russh client handle +
//!   a channel, reads keystrokes from an mpsc receiver, forwards channel data to a
//!   Tauri `ipc::Channel`, and handles resize/exit.
//! - Host keys are verified TOFU-style against the local `known_hosts` table.
//! - Private keys are decoded in-memory from the vault (never written to disk).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use base64ct::Encoding;
use russh::client::{self, Handle};
use russh::keys::*;
use russh::Pty;
use russh::*;
use tauri::ipc::Channel;
use tauri::AppHandle;
use zeroize::Zeroizing;

use crate::db::{Database, ServerRecord};

/// One live interactive session.
pub struct SessionHandle {
    pub session_id: String,
    /// Saved-server id this session was opened for. Session ids die with the
    /// connection; this is what the SFTP transfer queue matches a RECONNECTED
    /// session against so paused/restored transfers can resume (A7-17).
    pub server_id: String,
    pub server_name: String,
    pub host: String,
    pub port: u16,
    pub started_at_ms: i64,
    pub input_tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    pub resize_tx: tokio::sync::mpsc::UnboundedSender<(u32, u32)>,
    /// Requests an SFTP subsystem channel on the session's authenticated
    /// connection. The session task owns the russh `Handle` (it is not
    /// Clone), so SFTP open requests are sent to it over this channel and
    /// answered on a oneshot.
    pub sftp_tx: tokio::sync::mpsc::UnboundedSender<
        tokio::sync::oneshot::Sender<anyhow::Result<russh_sftp::client::SftpSession>>,
    >,
}

/// Registry of all live SSH sessions (Tauri-managed state).
#[derive(Default)]
pub struct SessionRegistry {
    sessions: Mutex<HashMap<String, SessionHandle>>,
}

impl SessionRegistry {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
        }
    }

    pub fn insert(&self, handle: SessionHandle) {
        self.sessions
            .lock()
            .unwrap()
            .insert(handle.session_id.clone(), handle);
    }

    pub fn get_input_tx(&self, id: &str) -> Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>> {
        self.sessions
            .lock()
            .unwrap()
            .get(id)
            .map(|s| s.input_tx.clone())
    }

    pub fn get_resize_tx(
        &self,
        id: &str,
    ) -> Option<tokio::sync::mpsc::UnboundedSender<(u32, u32)>> {
        self.sessions
            .lock()
            .unwrap()
            .get(id)
            .map(|s| s.resize_tx.clone())
    }

    pub fn get_sftp_tx(
        &self,
        id: &str,
    ) -> Option<
        tokio::sync::mpsc::UnboundedSender<
            tokio::sync::oneshot::Sender<anyhow::Result<russh_sftp::client::SftpSession>>,
        >,
    > {
        self.sessions
            .lock()
            .unwrap()
            .get(id)
            .map(|s| s.sftp_tx.clone())
    }

    pub fn remove(&self, id: &str) -> Option<SessionHandle> {
        self.sessions.lock().unwrap().remove(id)
    }

    /// Saved-server id a live session was opened for.
    pub fn server_id_of(&self, id: &str) -> Option<String> {
        self.sessions
            .lock()
            .unwrap()
            .get(id)
            .map(|s| s.server_id.clone())
    }

    /// `(session_id, server_id, started_at_ms)` of every live session - what
    /// the SFTP transfer queue matches paused jobs against after a reconnect.
    pub fn live_server_sessions(&self) -> Vec<(String, String, i64)> {
        self.sessions
            .lock()
            .unwrap()
            .values()
            .map(|s| (s.session_id.clone(), s.server_id.clone(), s.started_at_ms))
            .collect()
    }

    pub fn list(&self) -> Vec<(String, String, String, u16, i64)> {
        self.sessions
            .lock()
            .unwrap()
            .iter()
            .map(|(id, s)| {
                (
                    id.clone(),
                    s.server_name.clone(),
                    s.host.clone(),
                    s.port,
                    s.started_at_ms,
                )
            })
            .collect()
    }

    pub fn len(&self) -> usize {
        self.sessions.lock().unwrap().len()
    }

    /// Terminate every live session (used on vault lock / app quit).
    pub fn kill_all(&self) {
        let mut guard = self.sessions.lock().unwrap();
        // Dropping each input_tx makes the session task's recv() return None,
        // which the task treats as "disconnect requested".
        guard.clear();
    }
}

/// Key used for a host-key pin in the `known_hosts` table. Pins are scoped
/// to `host:port` so the same hostname on different ports cannot share or
/// clobber each other.
pub fn known_host_key(host: &str, port: u16) -> String {
    // An IPv6 literal is made of colons, so "{host}:{port}" would produce
    // "2001:db8::1:22" - ambiguous, and impossible to tell from a hostname
    // that happens to contain colons. Bracket it, matching the URL-authority
    // convention and the form `db::qualify_legacy_known_host` migrates old
    // rows into, so a pin written by either path is found by the other.
    if host.starts_with('[') || host.matches(':').count() < 2 {
        format!("{}:{}", host, port)
    } else {
        format!("[{}]:{}", host, port)
    }
}

/// Asks the user whether to trust a host key:
/// `(host, port, fingerprint, imported) -> trusted`. Production uses the
/// native dialog ([`native_host_trust_prompt`]); tests answer without a GUI.
/// Like the dialog, it blocks until there is an answer.
pub type HostTrustPrompt = Arc<dyn Fn(&str, u16, &str, bool) -> bool + Send + Sync>;

/// [`ask_host_trust_native`] as a [`HostTrustPrompt`].
pub fn native_host_trust_prompt(app: &AppHandle) -> HostTrustPrompt {
    let app = app.clone();
    Arc::new(move |host, port, fingerprint, imported| {
        ask_host_trust_native(&app, host, port, fingerprint, imported)
    })
}

/// Why the host-key check refused a connection (A7-14). russh turns every
/// refusal into the same `Error::UnknownKey` ("Unknown server key"), so the
/// handler records the reason for the code awaiting `connect` instead of
/// anyone guessing it from russh's Display text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyRefusal {
    /// The presented key differs from the one pinned for this host:port.
    Mismatch,
    /// The user refused (or closed) the trust dialog.
    Declined,
    /// The known-hosts store could not be read or updated, so nothing could
    /// be verified or recorded.
    StoreUnavailable,
    /// The host is not pinned yet and the key it presented is none of the
    /// keys PMXSpan proposed for it (spec 2.1). The message with both
    /// fingerprints is kept in the [`HandshakeWatch`].
    ProposalMismatch,
}

/// The start of the message a [`HostKeyRefusal::ProposalMismatch`] gives:
/// the renderer recognises it and offers the normal first-use check as an
/// explicit second step (a reconnect with the proposals set aside).
pub const PROPOSAL_MISMATCH_PREFIX: &str = "PMXSpan reported a different host key";

/// Host keys PMXSpan proposed for one host (a `connect` link or an imported
/// bundle row): never a pin by themselves. See [`verify_host_key`] for what
/// the check does with them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostKeyProposal {
    /// Canonical base64 SSH wire-format keys.
    pub keys: Vec<String>,
    /// Unix seconds: PMXSpan says a rebuild changed the key at this time.
    pub rotated_at: Option<i64>,
}

/// Asks whether to replace a pin after a rotation PMXSpan reported:
/// `(host, port, old fingerprint, new fingerprint, rotated at) -> replace`.
pub type RotationPrompt = Arc<dyn Fn(&str, u16, &str, &str, i64) -> bool + Send + Sync>;

/// What one connection brings to the host-key check besides the store:
/// proposals from PMXSpan, whether to set them aside (the explicit second
/// step after a [`HostKeyRefusal::ProposalMismatch`]), the rotation question,
/// and where the handler reports back that the key was verified against
/// PMXSpan and which key exchange the connection negotiated.
#[derive(Clone, Default)]
pub struct HostKeyPolicy {
    /// In-memory proposals (an unsaved Quick connect from a link). The
    /// proposals stored for the host (an import, a saved link) are read from
    /// the database at check time when this is `None`.
    pub proposal: Option<HostKeyProposal>,
    /// Ignore every proposal: the plain first-use / pinned-key policy.
    pub skip_proposals: bool,
    /// Without it no rotation question is asked: a claimed rotation is refused
    /// as declined (the pin is left as it was).
    pub rotation_prompt: Option<RotationPrompt>,
    /// Set when the presented key was pinned because it matched a proposal.
    pub verified: Arc<std::sync::atomic::AtomicBool>,
    /// The key exchange the connection negotiated, by russh's name for it:
    /// recorded after the handshake and again after every rekey (the latest
    /// is kept). `None` while no key exchange has completed with an accepted
    /// host key.
    pub negotiated_kex: Arc<Mutex<Option<String>>>,
}

impl HostKeyRefusal {
    /// The message the user sees for this refusal.
    pub fn message(self, host: &str, port: u16) -> String {
        let target = display_target(host, port);
        match self {
            Self::Mismatch => format!(
                "Host key mismatch for {target} - possible man-in-the-middle. If the server's key \
                 really changed, forget it under Settings > Known hosts and reconnect."
            ),
            Self::Declined => "Connection cancelled: host key not trusted.".to_string(),
            Self::StoreUnavailable => format!(
                "Could not check the host key for {target} against Known hosts, so the \
                 connection was refused. Try again."
            ),
            Self::ProposalMismatch => {
                format!("{PROPOSAL_MISMATCH_PREFIX} for {target}, so the connection was refused.")
            }
        }
    }
}

/// `host:port` for a message: IPv6 literals bracketed (the known-hosts form)
/// and the host spelled out ([`spell_out`] - the text can end up in the
/// terminal).
fn display_target(host: &str, port: u16) -> String {
    known_host_key(&spell_out(host), port)
}

/// A mutex lock that survives a panic elsewhere: the handshake state below
/// holds plain values that are never left half-updated.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What one handshake learned that `connect`'s error cannot carry: why the
/// host key was refused (A7-14) and how long the user spent in the trust
/// dialog, which the connect deadline must not count (A7-15). Shared by the
/// russh handler and the code awaiting `connect`.
#[derive(Default)]
struct HandshakeWatch {
    refusal: Mutex<Option<HostKeyRefusal>>,
    /// The full message of a refusal that carries more than its kind (the
    /// fingerprints of a [`HostKeyRefusal::ProposalMismatch`]).
    detail: Mutex<Option<String>>,
    dialog: Mutex<DialogClock>,
}

#[derive(Default)]
struct DialogClock {
    open_since: Option<Instant>,
    closed_total: Duration,
}

/// Marks the trust dialog as open until dropped (also on a panic).
struct DialogOpen<'a>(&'a HandshakeWatch);

impl Drop for DialogOpen<'_> {
    fn drop(&mut self) {
        let mut clock = lock(&self.0.dialog);
        if let Some(since) = clock.open_since.take() {
            clock.closed_total += since.elapsed();
        }
    }
}

impl HandshakeWatch {
    fn record_refusal(&self, why: HostKeyRefusal) {
        *lock(&self.refusal) = Some(why);
    }

    fn refusal(&self) -> Option<HostKeyRefusal> {
        *lock(&self.refusal)
    }

    fn record_detail(&self, message: String) {
        *lock(&self.detail) = Some(message);
    }

    /// The message for the refusal recorded, if any.
    fn refusal_message(&self, host: &str, port: u16) -> Option<String> {
        let why = self.refusal()?;
        Some(
            lock(&self.detail)
                .clone()
                .unwrap_or_else(|| why.message(host, port)),
        )
    }

    fn dialog_open(&self) -> DialogOpen<'_> {
        lock(&self.dialog).open_since = Some(Instant::now());
        DialogOpen(self)
    }

    /// Whether the dialog is open now, and the total time spent in it so far.
    fn user_time(&self) -> (bool, Duration) {
        let clock = lock(&self.dialog);
        match clock.open_since {
            Some(since) => (true, clock.closed_total + since.elapsed()),
            None => (false, clock.closed_total),
        }
    }
}

/// The russh client handler. It verifies the host key, records the key
/// exchange the connection negotiated and refuses channels the server opens;
/// the interactive I/O runs on the channel side in the spawned task.
///
/// Host-key policy:
/// - a pinned `host:port` learned from a real connection must match exactly,
///   else the connection is refused;
/// - an UNPINNED host is accepted only after the user accepts a NATIVE
///   backend dialog raised here, at the moment the key arrives, showing the
///   fingerprint BEFORE the decision. Consent never travels through the
///   renderer: a compromised webview cannot mint it, suppress it, or fake
///   it - the worst it can do is relay the same OS dialog the user sees;
/// - a pin imported from a backup restore is marked `imported` and is NOT
///   silently trusted even when the presented key matches: the same native
///   dialog re-confirms the fingerprint on first use, then the pin is
///   upgraded to `connection` (see `confirm_imported_known_host`).
///
/// A refusal is recorded in the shared [`HandshakeWatch`] with its reason,
/// so a changed key and a click on "Refuse" reach the user as different
/// messages (A7-14).
pub struct TerminalHandler {
    /// host used as the key in the known_hosts table
    host: String,
    /// port used as part of the known_hosts key
    port: u16,
    /// database handle for host-key lookups
    db: Database,
    /// Raises the trust dialog (the native one outside tests).
    prompt: HostTrustPrompt,
    /// PMXSpan's proposals and the rotation question.
    policy: HostKeyPolicy,
    watch: Arc<HandshakeWatch>,
}

impl client::Handler for TerminalHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let presented_b64: String = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                let bytes = key.to_bytes().map_err(russh::Error::from)?;
                base64ct::Base64::encode_string(&bytes)
            }
            PublicKeyOrCertificate::Certificate(cert) => {
                let bytes = cert.to_bytes().map_err(russh::Error::from)?;
                base64ct::Base64::encode_string(&bytes)
            }
        };
        let (host, port, prompt, watch) = (&self.host, self.port, &self.prompt, &self.watch);
        let rotation = self.policy.rotation_prompt.clone();
        let verdict = verify_host_key(
            &self.db,
            host,
            port,
            &presented_b64,
            &self.policy,
            |fingerprint, imported| {
                let _open = watch.dialog_open();
                prompt(host, port, fingerprint, imported)
            },
            |old, new, at| match &rotation {
                Some(ask) => {
                    let _open = watch.dialog_open();
                    ask(host, port, old, new, at)
                }
                None => false,
            },
        );
        match verdict {
            Ok(HostKeyVerdict::VerifiedByProposal) => {
                self.policy
                    .verified
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(true)
            }
            Ok(_) => Ok(true),
            Err((why, detail)) => {
                if let Some(detail) = detail {
                    watch.record_detail(detail);
                }
                watch.record_refusal(why);
                Ok(false)
            }
        }
    }

    // russh calls this when a key exchange completes: the first one only
    // after `check_server_key` accepted the host key, then every rekey. Only
    // the algorithm's name is kept, for the line the terminal shows; the
    // shared secret is neither kept nor logged, and an error here would end
    // the connection, so there is none.
    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &Names,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        *lock(&self.policy.negotiated_kex) = Some(names.kex.as_ref().to_string());
        Ok(())
    }

    // SSHSpan asks for no port forwarding, agent forwarding, X11 or reverse
    // session, so a channel the SERVER opens is always refused. russh's
    // defaults accept every one of them and keep it until the server closes
    // it: a hostile server could open channels without limit and fill the
    // memory of the one process that holds every session and the unlocked vault.
    async fn server_channel_open_session(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reject_server_channel(reply).await;
        Ok(())
    }

    async fn server_channel_open_direct_tcpip(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reject_server_channel(reply).await;
        Ok(())
    }

    async fn server_channel_open_direct_streamlocal(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        _socket_path: &str,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reject_server_channel(reply).await;
        Ok(())
    }

    async fn server_channel_open_x11(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reject_server_channel(reply).await;
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        _connected_address: &str,
        _connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reject_server_channel(reply).await;
        Ok(())
    }

    async fn server_channel_open_forwarded_streamlocal(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        _socket_path: &str,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reject_server_channel(reply).await;
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reject_server_channel(reply).await;
        Ok(())
    }
}

/// Refuse a channel the server opened ([`TerminalHandler`]).
async fn reject_server_channel(reply: client::ChannelOpenHandle) {
    reply
        .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
        .await;
}

/// How a presented host key was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyVerdict {
    /// It equals the confirmed pin.
    Pinned,
    /// The user trusted it in the dialog (first use, an imported pin
    /// confirmed, or a rotation PMXSpan reported).
    TrustedByUser,
    /// The host was not pinned and the key equals a key PMXSpan proposed:
    /// pinned with source [`crate::handoff::PIN_SOURCE_PMXSPAN`].
    VerifiedByProposal,
}

/// A refusal and, when it carries more than its kind, its full message.
type Refusal = (HostKeyRefusal, Option<String>);

/// The trust decision for one presented host key - the policy documented on
/// [`TerminalHandler`], plus PMXSpan's proposals (spec 2.1):
///
/// - host not pinned, live key equals a proposed key: pinned silently with
///   source `imported:pmxspan` ([`HostKeyVerdict::VerifiedByProposal`]);
/// - host not pinned, live key differs from every proposed key: refused
///   with both fingerprints ([`HostKeyRefusal::ProposalMismatch`]); the
///   normal first-use dialog is the explicit second step (a reconnect with
///   `skip_proposals`);
/// - host pinned, live key differs, PMXSpan claims a rotation and the live
///   key is one it proposed: the rotation question with the old and new
///   fingerprints and the time - "yes" replaces the pin;
/// - host pinned, live key differs and no rotation claimed (or the live
///   key is not a proposed one): the changed-key refusal, unchanged.
///
/// `ask(fingerprint, imported)` raises the trust dialog,
/// `ask_rotation(old, new, rotated_at)` the rotation question.
pub fn verify_host_key(
    db: &Database,
    host: &str,
    port: u16,
    presented_b64: &str,
    policy: &HostKeyPolicy,
    mut ask: impl FnMut(&str, bool) -> bool,
    mut ask_rotation: impl FnMut(&str, &str, i64) -> bool,
) -> Result<HostKeyVerdict, Refusal> {
    let host_key = known_host_key(host, port);
    let presented_fp = fingerprint_of_blob(presented_b64).unwrap_or_default();
    let shown_fp = hostkey_fingerprint_display(presented_b64);
    let proposal = if policy.skip_proposals {
        None
    } else {
        match &policy.proposal {
            Some(p) => Some(p.clone()),
            None => db.get_proposed_host_keys(&host_key).ok().flatten(),
        }
    }
    .filter(|p| !p.keys.is_empty());
    let proposed = |key: &str| {
        proposal
            .as_ref()
            .is_some_and(|p| p.keys.iter().any(|k| k == key))
    };

    match db.get_known_host(&host_key) {
        Ok(Some(known)) => {
            if known.host_key != presented_b64 {
                if let (Some(rotated_at), true) = (
                    proposal.as_ref().and_then(|p| p.rotated_at),
                    proposed(presented_b64),
                ) {
                    let old_fp = hostkey_fingerprint_display(&known.host_key);
                    if !ask_rotation(&old_fp, &shown_fp, rotated_at) {
                        let _ = db.add_audit(
                            "known_hosts.rotation_refused",
                            None,
                            &format!("{} ({} -> {})", &host_key, old_fp, shown_fp),
                        );
                        return Err((HostKeyRefusal::Declined, None));
                    }
                    if db
                        .replace_known_host(
                            &host_key,
                            &known.host_key,
                            presented_b64,
                            &presented_fp,
                            crate::handoff::PIN_SOURCE_PMXSPAN,
                        )
                        .unwrap_or(false)
                    {
                        let _ = db.delete_proposed_host_keys(&host_key);
                        let _ = db.add_audit(
                            "known_hosts.rotation_accepted",
                            None,
                            &format!("{} ({} -> {})", &host_key, old_fp, shown_fp),
                        );
                        return Ok(HostKeyVerdict::TrustedByUser);
                    }
                    return Err((HostKeyRefusal::StoreUnavailable, None));
                }
                // Mismatch is hard-failed - for a confirmed pin AND for an
                // imported one (a key that differs from any stored anchor is
                // an attack signal, never an upgrade). No dialog is offered.
                // Leave an audit trail so a silent MITM attempt is visible
                // after the fact.
                let _ = db.add_audit(
                    "known_hosts.mismatch_rejected",
                    None,
                    &format!(
                        "{} (expected {})",
                        &host_key,
                        hostkey_fingerprint_display(&known.host_key)
                    ),
                );
                return Err((HostKeyRefusal::Mismatch, None));
            }
            if known.source == "connection" || known.source == crate::handoff::PIN_SOURCE_PMXSPAN {
                if proposal.is_some() && policy.proposal.is_none() {
                    // The stored proposals are settled: the pin stands.
                    let _ = db.delete_proposed_host_keys(&host_key);
                }
                return Ok(HostKeyVerdict::Pinned);
            }
            // Exact match against an IMPORTED pin (backup restore, never used
            // against a live connection): not silently trusted. The user
            // confirms the fingerprint once in the dialog; the pin is then
            // upgraded to 'connection'. If the confirm fails (row gone,
            // already upgraded) refuse rather than trust something
            // unrecorded.
            if !ask(&shown_fp, true) {
                let _ = db.add_audit(
                    "known_hosts.imported_refused",
                    None,
                    &format!("{} ({})", &host_key, shown_fp),
                );
                return Err((HostKeyRefusal::Declined, None));
            }
            match db.confirm_imported_known_host(&host_key, presented_b64) {
                Ok(true) => {
                    let _ = db.add_audit(
                        "known_hosts.imported_confirmed",
                        None,
                        &format!("{} ({})", &host_key, shown_fp),
                    );
                    Ok(HostKeyVerdict::TrustedByUser)
                }
                _ => {
                    let _ = db.add_audit(
                        "known_hosts.imported_confirm_failed",
                        None,
                        &format!("{} ({})", &host_key, shown_fp),
                    );
                    Err((HostKeyRefusal::StoreUnavailable, None))
                }
            }
        }
        Ok(None) => {
            if let Some(p) = &proposal {
                if proposed(presented_b64) {
                    // Verified against what PMXSpan read from the guest:
                    // pinned without a dialog, marked as such.
                    return match db.add_known_host_from(
                        &host_key,
                        presented_b64,
                        &presented_fp,
                        crate::handoff::PIN_SOURCE_PMXSPAN,
                    ) {
                        Ok(true) => {
                            let _ = db.delete_proposed_host_keys(&host_key);
                            let _ = db.add_audit(
                                "known_hosts.verified_pmxspan",
                                None,
                                &format!("{} ({})", &host_key, shown_fp),
                            );
                            Ok(HostKeyVerdict::VerifiedByProposal)
                        }
                        _ => Err((HostKeyRefusal::StoreUnavailable, None)),
                    };
                }
                let proposed_fps: Vec<String> = p
                    .keys
                    .iter()
                    .map(|k| hostkey_fingerprint_display(k))
                    .collect();
                let _ = db.add_audit(
                    "known_hosts.pmxspan_mismatch",
                    None,
                    &format!(
                        "{} (presented {}, PMXSpan {})",
                        &host_key,
                        shown_fp,
                        proposed_fps.join(", ")
                    ),
                );
                return Err((
                    HostKeyRefusal::ProposalMismatch,
                    Some(proposal_mismatch_message(
                        host,
                        port,
                        &shown_fp,
                        &proposed_fps,
                    )),
                ));
            }
            // First sight: the trust decision is the dialog, with the
            // fingerprint shown before it. Without the user's click the key
            // is refused and nothing is stored.
            if !ask(&shown_fp, false) {
                // Refuse without storing anything, but record the attempt.
                let _ = db.add_audit(
                    "known_hosts.unknown_refused",
                    None,
                    &format!("{} (presented {})", &host_key, shown_fp),
                );
                return Err((HostKeyRefusal::Declined, None));
            }
            // First sight WITH user consent: store and record what was
            // trusted, and let the connect path surface a notice in the
            // terminal. Proposals set aside for this host are settled.
            // The connection goes on only if the store now pins exactly this
            // key: another connection to the same host and port may have
            // pinned a different one while the dialog was open.
            match db.add_known_host(&host_key, presented_b64, &presented_fp) {
                Ok(true) => {}
                Ok(false) => {
                    let _ = db.add_audit(
                        "known_hosts.mismatch_rejected",
                        None,
                        &format!(
                            "{} (pinned while the first-use question was open; presented {})",
                            host_key, shown_fp
                        ),
                    );
                    return Err((HostKeyRefusal::Mismatch, None));
                }
                Err(_) => return Err((HostKeyRefusal::StoreUnavailable, None)),
            }
            let _ = db.delete_proposed_host_keys(&host_key);
            let _ = db.add_audit(
                "known_hosts.trust_on_first_use",
                None,
                &format!("{} ({})", &host_key, shown_fp),
            );
            Ok(HostKeyVerdict::TrustedByUser)
        }
        Err(_) => Err((HostKeyRefusal::StoreUnavailable, None)),
    }
}

/// The refusal of a key PMXSpan did not propose: both fingerprints, and
/// what the second step is.
pub fn proposal_mismatch_message(
    host: &str,
    port: u16,
    presented_fp: &str,
    proposed_fps: &[String],
) -> String {
    format!(
        "{PROPOSAL_MISMATCH_PREFIX} for {}, so the connection was refused.\n\
         The server presented: {presented_fp}\n\
         PMXSpan reported: {}\n\
         If the guest was rebuilt, refresh its host keys in PMXSpan. To check the \
         presented key the usual way instead, choose \"Check this key\".",
        display_target(host, port),
        proposed_fps.join(", ")
    )
}

/// The native rotation question ([`RotationPrompt`]): the old and the new
/// fingerprint and when PMXSpan says the key changed. Like the trust
/// dialog it is raised from the backend while the key is presented.
pub fn native_rotation_prompt(app: &AppHandle) -> RotationPrompt {
    let app = app.clone();
    Arc::new(move |host, port, old, new, rotated_at| {
        use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
        app.dialog()
            .message(rotation_message(host, port, old, new, rotated_at))
            .title("SSHSpan - Host key changed")
            .kind(MessageDialogKind::Warning)
            .buttons(MessageDialogButtons::OkCancelCustom(
                "Replace the pin && connect".to_string(),
                "Refuse".to_string(),
            ))
            .blocking_show()
    })
}

/// What the rotation question says.
pub fn rotation_message(host: &str, port: u16, old: &str, new: &str, rotated_at: i64) -> String {
    let when = chrono::DateTime::from_timestamp(rotated_at, 0)
        .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| rotated_at.to_string());
    format!(
        "The host key of {}:{port} changed. PMXSpan reports that the guest was rebuilt \
         and its key replaced at {when}.\n\n\
         Pinned fingerprint:\n{old}\n\n\
         New fingerprint (reported by PMXSpan and presented now):\n{new}\n\n\
         Replace the pinned key and connect?",
        spell_out(host)
    )
}

/// Native host-key trust prompt, raised from the backend at the moment the
/// key arrives - with the fingerprint displayed BEFORE the decision (the
/// property that makes TOFU honest). Returns true only when the user
/// accepted in the OS dialog; the webview cannot forge that click.
fn ask_host_trust_native(
    app: &AppHandle,
    host: &str,
    port: u16,
    fingerprint_display: &str,
    imported: bool,
) -> bool {
    use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
    app.dialog()
        .message(host_trust_message(
            host,
            port,
            fingerprint_display,
            imported,
        ))
        .title("SSHSpan - Host key verification")
        .kind(MessageDialogKind::Warning)
        .buttons(MessageDialogButtons::OkCancelCustom(
            "Trust && connect".to_string(),
            "Refuse".to_string(),
        ))
        .blocking_show()
}

/// What [`ask_host_trust_native`] asks about the key `host` presented. The
/// host is spelled out ([`spell_out`]): the OS lays the question out by the
/// bidi algorithm, so a direction override (U+202E) in the host turned the
/// rest of the sentence around, and a line break added a paragraph.
fn host_trust_message(host: &str, port: u16, fingerprint_display: &str, imported: bool) -> String {
    let shown_host = spell_out(host);
    if imported {
        format!(
            "A host key for {shown_host}:{port} came from a vault backup, \
             but this is its first real connection.\n\n\
             Presented fingerprint:\n{fingerprint_display}\n\n\
             Trust this key and connect?"
        )
    } else {
        format!(
            "The authenticity of host {shown_host}:{port} can't be established.\n\n\
             Presented fingerprint:\n{fingerprint_display}\n\n\
             Trust this host key and connect? \
             Compare the fingerprint out-of-band if you can."
        )
    }
}

/// Whether [`spell_out`] spells `c` out: the renderer's `SPELLED_CHARS`
/// (src/renderer/app.js) - controls (C0, DEL, C1), format and
/// default-ignorable characters and the line and paragraph separators
/// ([`crate::assistant::is_disguising`]), spaces other than U+0020, and
/// BRAILLE PATTERN BLANK and MUSICAL SYMBOL NULL NOTEHEAD, which show as
/// nothing.
fn is_spelled(c: char) -> bool {
    c.is_control()
        || crate::assistant::is_disguising(c)
        || (c.is_whitespace() && c != ' ')
        || matches!(c, '\u{2800}' | '\u{1D159}')
}

/// `text` - a host, user name or server name that SSHSpan's own text quotes
/// (the host-key question, the lines written into the terminal as a session
/// connects, a connect error) - with every [`is_spelled`] character spelled
/// out the way the renderer's `spellOut` does: a line break, a carriage
/// return and a tab as `\n`, `\r` and `\t`, any other as `<U+XXXX>`. Passed
/// on as they are, a control character would make the APP the origin of an
/// escape sequence it never intended, and a direction override (U+202E) or a
/// zero-width character would turn the text around it or hide part of the
/// value. Untrusted terminal output itself is rendered by xterm.js by design
/// and is not handled here.
pub(crate) fn spell_out(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if is_spelled(c) => out.push_str(&format!("<U+{:04X}>", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// The fingerprint of a base64 wire-format host-key blob in the one form the
/// app stores and shows everywhere (A7-46): `SHA256:<unpadded base64>`,
/// exactly what `ssh-keygen -lf` prints and what keys already used. Hosts
/// used to get the bare, padded form (and a label only in the dialog).
pub fn fingerprint_of_blob(blob_b64: &str) -> Option<String> {
    let bytes = base64ct::Base64::decode_vec(blob_b64).ok()?;
    Some(crate::crypto::utils::ssh_fingerprint_sha256(&bytes))
}

/// [`fingerprint_of_blob`], or "?" for a blob that does not decode.
pub fn hostkey_fingerprint_display(blob_b64: &str) -> String {
    fingerprint_of_blob(blob_b64).unwrap_or_else(|| "?".into())
}

/// A SHA-256 fingerprint stored by an older release (bare and padded, or
/// labelled and padded) in the current form. Anything that is not a base64
/// SHA-256 digest is returned unchanged.
pub fn normalize_fingerprint(stored: &str) -> String {
    let body = stored
        .strip_prefix("SHA256:")
        .unwrap_or(stored)
        .trim_end_matches('=');
    match base64ct::Base64Unpadded::decode_vec(body) {
        Ok(digest) if digest.len() == 32 => format!("SHA256:{body}"),
        _ => stored.to_string(),
    }
}

/// The fingerprint shown and stored for a pinned host key: computed from the
/// pinned key itself, so text a crafted backup carried is never shown for it.
/// Only a key blob that does not decode falls back to the stored text,
/// normalized.
pub fn known_host_fingerprint(host_key_b64: &str, stored: &str) -> String {
    fingerprint_of_blob(host_key_b64).unwrap_or_else(|| normalize_fingerprint(stored))
}

/// Decodes one stream of terminal output into text without breaking
/// characters (A7-08). SSH cuts data packets at arbitrary byte offsets, so a
/// multi-byte character can arrive in two halves; decoding each packet on its
/// own turned both halves into U+FFFD. The incomplete tail of a packet (at
/// most 3 bytes) waits for the next one, and only genuinely invalid bytes
/// become U+FFFD - the same text as decoding the whole stream at once.
#[derive(Default)]
pub(crate) struct Utf8Stream {
    pending: Vec<u8>,
}

impl Utf8Stream {
    /// The text completed by `chunk`.
    pub(crate) fn push(&mut self, chunk: &[u8]) -> String {
        let mut bytes = std::mem::take(&mut self.pending);
        bytes.extend_from_slice(chunk);
        let mut text = String::with_capacity(bytes.len());
        let mut rest: &[u8] = &bytes;
        loop {
            match std::str::from_utf8(rest) {
                Ok(valid) => {
                    text.push_str(valid);
                    break;
                }
                Err(e) => {
                    let (valid, after) = rest.split_at(e.valid_up_to());
                    text.push_str(&String::from_utf8_lossy(valid));
                    match e.error_len() {
                        Some(invalid) => {
                            text.push(char::REPLACEMENT_CHARACTER);
                            rest = &after[invalid..];
                        }
                        None => {
                            self.pending = after.to_vec();
                            break;
                        }
                    }
                }
            }
        }
        text
    }

    /// At the end of the stream an unfinished character is invalid.
    pub(crate) fn finish(&mut self) -> String {
        let rest = std::mem::take(&mut self.pending);
        String::from_utf8_lossy(&rest).into_owned()
    }
}

/// Decide whether a first-trust notice should be shown for a connection:
/// the host had no known_hosts entry before connecting, so TOFU stored a new
/// key during the handshake. `pre_connect_known_host` is the lookup made
/// BEFORE `client::connect` (the race between the two is benign - the notice
/// is informational, and the authoritative record is the
/// `known_hosts.trust_on_first_use` audit entry). The host and the
/// fingerprint, read back from Known hosts, are spelled out ([`spell_out`]).
pub fn first_trust_notice(
    pre_connect_known_host: Option<&crate::db::KnownHost>,
    host: &str,
    fingerprint_display: &str,
) -> Option<String> {
    if pre_connect_known_host.is_some() {
        return None;
    }
    Some(format!(
        "\r\n\x1b[1;33mTrusted new host key for {} ({}) - manage in Known Hosts.\x1b[0m\r\n",
        spell_out(host),
        spell_out(fingerprint_display)
    ))
}

/// The line a connect writes into the terminal before the handshake, so the
/// user sees something before the first prompt arrives. The host, the user
/// name and the auth method are server-derived and spelled out
/// ([`spell_out`]).
pub(crate) fn connecting_banner(
    host: &str,
    port: u16,
    username: &str,
    auth_method: &str,
) -> String {
    format!(
        "\r\n\x1b[1;36mConnecting to {}:{port} as {} (auth={})\x1b[0m\r\n",
        spell_out(host),
        spell_out(username),
        spell_out(auth_method)
    )
}

/// The line written into the terminal once the session is up. App-composed
/// text interpolates server-derived values (host, username, server name):
/// each is spelled out ([`spell_out`]), so the app never becomes the origin
/// of an escape sequence a server smuggled into its own identity, and a
/// direction override or a zero-width character shows as `<U+XXXX>`.
///
/// Under it, dimmed, the key exchange the session negotiated (`kex`, when one
/// was recorded) and whether it is post-quantum. The name always comes from
/// the client's own list, and is spelled out all the same. The line only
/// informs: no server is refused for its key exchange. The client offers its
/// post-quantum methods first and SSH picks the first method on the client's
/// list that the server also supports (RFC 4253, section 7.1), so a
/// classical result means the server supports none of them.
fn connected_banner(
    host: &str,
    port: u16,
    username: &str,
    server_name: &str,
    kex: Option<&str>,
) -> String {
    let mut banner = format!(
        "\r\n\x1b[1;32mConnected to {}:{port} as {} ({})\x1b[0m\r\n",
        spell_out(host),
        spell_out(username),
        spell_out(server_name)
    );
    if let Some(kex) = kex {
        let verdict = if is_post_quantum_kex(kex) {
            " (post-quantum hybrid)"
        } else {
            " - not post-quantum (no post-quantum method in common with this server)"
        };
        banner.push_str(&format!(
            "\x1b[2mKey exchange: {}{verdict}\x1b[0m\r\n",
            spell_out(kex)
        ));
    }
    banner
}

/// [`connected_banner`] once the handshake is done, with the key exchange
/// the handler recorded in `host_keys`: what `start_interactive` writes.
fn connected_banner_for(
    host_keys: &HostKeyPolicy,
    host: &str,
    port: u16,
    username: &str,
    server_name: &str,
) -> String {
    let kex = lock(&host_keys.negotiated_kex).clone();
    connected_banner(host, port, username, server_name, kex.as_deref())
}

/// The post-quantum hybrid key exchanges the client offers, by russh's
/// names. Each combines a post-quantum KEM (ML-KEM-768 or Streamlined NTRU
/// Prime 761) with X25519, so a recording of the session stays confidential
/// unless both are broken. sntrup761 has two names for the same method: the
/// standard one and the vendor name OpenSSH used for it before 9.9.
const POST_QUANTUM_KEX: &[russh::kex::Name] = &[
    russh::kex::MLKEM768X25519_SHA256,
    russh::kex::SNTRUP761X25519_SHA512,
    russh::kex::SNTRUP761X25519_SHA512_OPENSSH,
];

/// Whether the key exchange `name` is one of [`POST_QUANTUM_KEX`]. Names are
/// compared exactly: a name not on the list is never counted as
/// post-quantum.
fn is_post_quantum_kex(name: &str) -> bool {
    POST_QUANTUM_KEX.iter().any(|known| known.as_ref() == name)
}

/// Everything needed to open one connection.
pub struct ConnectParams {
    pub server: ServerRecord,
    pub username: String,
    pub auth_method: String,
    /// Decrypted private-key PEM text (in-memory), when auth_method == publickey
    /// and the key lives in the vault.
    pub key_pem: Option<Zeroizing<String>>,
    /// Password when auth_method == password (plaintext, in-memory only).
    pub password: Option<Zeroizing<String>>,
    /// PMXSpan's host-key proposals and the rotation question.
    pub host_keys: HostKeyPolicy,
}

/// Streamed (interactive) session error sentinel types used across IPC.
pub type SessionId = String;

fn base_client_config() -> client::Config {
    client::Config {
        // None disables the inactivity timer so an interactive shell can sit
        // idle indefinitely while the user thinks. Some(Duration::from_secs(0))
        // would mean "fire after 0 seconds" - russh would tear down the
        // session the moment the channel went quiet between commands.
        inactivity_timeout: None,
        keepalive_interval: Some(Duration::from_secs(30)),
        ..<_>::default()
    }
}

/// Deadlines for opening a connection (A7-15). `inactivity_timeout` stays
/// `None` (see [`base_client_config`]): russh uses it as the only timer during
/// the handshake too, which is why an accept-and-stall server used to hang
/// "Connecting..." and "Test connection" forever.
#[derive(Debug, Clone, Copy)]
pub struct Deadlines {
    /// TCP, the SSH banner and key exchange - NOT the time the user spends
    /// in the host-key dialog (see [`within_network_time`]).
    pub connect: Duration,
    /// Authentication, which has no dialog.
    pub auth: Duration,
}

impl Deadlines {
    /// What the terminal and "Test connection" use.
    pub const INTERACTIVE: Self = Self {
        connect: Duration::from_secs(20),
        auth: Duration::from_secs(30),
    };
}

/// How often a deadline waiting on the trust dialog looks again.
const DIALOG_POLL: Duration = Duration::from_millis(250);

/// Run `fut` with `limit` for the NETWORK's share of the time: the host-key
/// dialog is answered inside the handshake, and a user reading a fingerprint
/// is not a stalled server. While the dialog is open the clock is stopped;
/// afterwards the network gets what was left. `None` when the time ran out.
async fn within_network_time<F: std::future::Future>(
    limit: Duration,
    watch: &HandshakeWatch,
    fut: F,
) -> Option<F::Output> {
    tokio::pin!(fut);
    let started = Instant::now();
    loop {
        let (dialog_open, user_time) = watch.user_time();
        let network_time = started.elapsed().saturating_sub(user_time);
        let wait = if dialog_open {
            DIALOG_POLL
        } else if network_time >= limit {
            return None;
        } else {
            limit - network_time
        };
        tokio::select! {
            biased;
            out = &mut fut => return Some(out),
            _ = tokio::time::sleep(wait) => {}
        }
    }
}

/// Open a connection, check the host key and authenticate: the path a
/// terminal session and "Test connection" share, so both report the same
/// outcomes. The error is the message the user sees: a refused host key is
/// reported for what it was (A7-14) and each stage has a deadline (A7-15).
pub async fn open_authenticated(
    params: &ConnectParams,
    db: &Database,
    prompt: HostTrustPrompt,
    deadlines: Deadlines,
) -> Result<Handle<TerminalHandler>, String> {
    let (host, port) = (params.server.host.as_str(), params.server.port);
    let watch = Arc::new(HandshakeWatch::default());
    let handler = TerminalHandler {
        host: host.to_string(),
        port,
        db: db.clone(),
        prompt,
        policy: params.host_keys.clone(),
        watch: watch.clone(),
    };
    let config = Arc::new(base_client_config());
    // russh runs the handshake in a task of its own that owns the socket; a
    // second handle to the socket lets a timed-out attempt shut it, instead
    // of leaving that task waiting on a silent server.
    let socket_handle: Mutex<Option<std::net::TcpStream>> = Mutex::new(None);
    let handshake = async {
        let tcp = tokio::net::TcpStream::connect((host, port))
            .await
            .map_err(|e| format!("Connection failed: {e}"))?;
        if config.nodelay {
            let _ = tcp.set_nodelay(true);
        }
        let tcp = keep_socket_handle(tcp, &socket_handle)
            .map_err(|e| format!("Connection failed: {e}"))?;
        client::connect_stream(config, tcp, handler)
            .await
            .map_err(|e| match watch.refusal_message(host, port) {
                Some(message) => message,
                None => format!("Connection failed: {e}"),
            })
    };
    let outcome = within_network_time(deadlines.connect, &watch, handshake).await;
    let socket = lock(&socket_handle).take();
    let mut session = match outcome {
        Some(result) => result?,
        None => {
            if let Some(socket) = socket {
                let _ = socket.shutdown(std::net::Shutdown::Both);
            }
            return Err(format!(
                "Timed out connecting to {}.",
                display_target(host, port)
            ));
        }
    };
    drop(socket);
    match tokio::time::timeout(deadlines.auth, authenticate(&mut session, params)).await {
        Ok(Ok(())) => Ok(session),
        Ok(Err(e)) => Err(e.to_string()),
        // Dropping the handle ends russh's session task and its socket.
        Err(_) => Err(format!(
            "Timed out during authentication with {}.",
            display_target(host, port)
        )),
    }
}

/// Keep a duplicate handle of `tcp` in `slot` (see [`open_authenticated`]).
fn keep_socket_handle(
    tcp: tokio::net::TcpStream,
    slot: &Mutex<Option<std::net::TcpStream>>,
) -> std::io::Result<tokio::net::TcpStream> {
    let tcp = tcp.into_std()?;
    *lock(slot) = Some(tcp.try_clone()?);
    tokio::net::TcpStream::from_std(tcp)
}

/// What a connect - and the save of a server that uses such a key file -
/// says about a key file protected by a passphrase (A5-26). It used to fail
/// with "Could not decode the selected private key: The key is encrypted",
/// and nothing about what to do.
pub(crate) const PASSPHRASE_PROTECTED_KEY: &str = "This key file is protected by a passphrase, which SSHSpan cannot ask for when connecting. Import it under Keys (New key > Import asks for the passphrase) and choose that key for this server, or remove the passphrase from the file.";

/// Whether the private key text `pem` is protected by a passphrase, given
/// what decoding it without one answered (`error`): russh says so for an
/// OpenSSH key and an AES-encrypted legacy PEM key (`KeyIsEncrypted`); an
/// encrypted PKCS#8 key, a legacy PEM key encrypted otherwise (DES-EDE3, as
/// `openssl -des3` writes it - russh reports a decoding error for it) and an
/// encrypted PuTTY key say so in their text.
fn protected_by_passphrase(pem: &str, error: &russh::keys::Error) -> bool {
    matches!(error, russh::keys::Error::KeyIsEncrypted)
        || pem.lines().any(|line| {
            let line = line.trim();
            line == "-----BEGIN ENCRYPTED PRIVATE KEY-----"
                || line.eq_ignore_ascii_case("Proc-Type: 4,ENCRYPTED")
        })
        || (pem.trim_start().starts_with("PuTTY-User-Key-File-")
            && pem.lines().any(|line| {
                line.strip_prefix("Encryption:")
                    .is_some_and(|cipher| cipher.trim() != "none")
            }))
}

/// What a server save warns, and a connect or Test connection refuses with,
/// for a key file that is not on one of this computer's drives (Windows).
pub(crate) const KEY_FILE_NOT_LOCAL: &str = "SSHSpan reads key files only from this computer's drives (like C:\\...). Copy the key to a local folder, or import it under Keys.";

/// Whether `path` names a key file on one of this computer's drives as
/// Windows reads it: a drive letter, a colon and a separator (`C:\...`,
/// `C:/...`), or the same in its verbatim form (`\\?\C:\...`). Every other
/// spelling is refused: a share (`\\server\share`, `//server/share`,
/// `\\?\UNC\...`), the object namespace (`\??\...`, which also reaches a
/// share), a device (`\\.\...`), any other prefix (`\\?\Volume{...}`), and a
/// relative form, which Windows resolves against a current folder - of this
/// drive or of another (`key`, `\key`, `D:key`). Opening a share at save or
/// connect time hands it an NTLM sign-in and can stall. A mapped drive letter
/// (`Z:\`) is allowed: the user set it up. Pure, and the same on every
/// platform, so it is tested everywhere.
pub(crate) fn windows_key_path_is_local(path: &str) -> bool {
    // A drive letter, a colon and one of `separators`.
    let on_a_drive = |text: &str, separators: &[u8]| {
        let bytes = text.as_bytes();
        bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && separators.contains(&bytes[2])
    };
    match path.strip_prefix(r"\\?\") {
        // The verbatim form takes the path as it is: only a backslash
        // separates.
        Some(verbatim) => on_a_drive(verbatim, b"\\"),
        None => on_a_drive(path, b"\\/"),
    }
}

/// Why the key file at `path` is not read - on Windows, [`KEY_FILE_NOT_LOCAL`]
/// when it is not on one of this computer's drives
/// ([`windows_key_path_is_local`]); elsewhere never. Asked before the path
/// is touched in any way.
pub(crate) fn key_path_refusal(path: &str) -> Option<&'static str> {
    key_path_refusal_on(path, cfg!(windows))
}

/// [`key_path_refusal`] for a platform that is Windows (`windows`) or not.
fn key_path_refusal_on(path: &str, windows: bool) -> Option<&'static str> {
    (windows && !windows_key_path_is_local(path)).then_some(KEY_FILE_NOT_LOCAL)
}

/// Whether the key file text `pem` is protected by a passphrase (see
/// [`protected_by_passphrase`]): the warning a server save gives.
pub(crate) fn key_needs_passphrase(pem: &str) -> bool {
    decode_secret_key(pem, None).is_err_and(|e| protected_by_passphrase(pem, &e))
}

/// The private key a connect signs with: `pem` decoded without a passphrase,
/// or what to do when it has one ([`PASSPHRASE_PROTECTED_KEY`]).
fn decode_key_for_connect(pem: &str) -> anyhow::Result<PrivateKey> {
    decode_secret_key(pem, None).map_err(|e| {
        if protected_by_passphrase(pem, &e) {
            anyhow::anyhow!(PASSPHRASE_PROTECTED_KEY)
        } else {
            anyhow::anyhow!("Could not decode the selected private key: {e}")
        }
    })
}

/// Authenticate to a live russh session handle. `auth_method` is one of
/// "publickey" | "password" | "keyboard-interactive".
pub async fn authenticate(
    session: &mut Handle<TerminalHandler>,
    params: &ConnectParams,
) -> anyhow::Result<()> {
    let user = params.username.clone();
    match params.auth_method.as_str() {
        "publickey" => {
            let pem = params
                .key_pem
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("No private key selected for this session"))?;
            let key_pair = decode_key_for_connect(pem)?;
            // RSA keys: pin the signature hash to SHA-256 (rsa-sha2-256)
            // instead of letting the algorithm negotiation fall back to the
            // legacy ssh-rsa (SHA-1) signature format. Non-RSA keys have a
            // single fixed hash - pass None.
            let hash_alg = match key_pair.algorithm() {
                russh::keys::Algorithm::Rsa { .. } => Some(russh::keys::HashAlg::Sha256),
                _ => None,
            };
            let auth = session
                .authenticate_publickey(
                    &user,
                    PrivateKeyWithHashAlg::new(Arc::new(key_pair), hash_alg),
                )
                .await?;
            if !auth.success() {
                return Err(anyhow::anyhow!(
                    "Public-key authentication failed: the server rejected the key for user \"{}\".",
                    spell_out(&user)
                ));
            }
        }
        "password" => {
            let pw = params
                .password
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("No password available for this session."))?;
            // The residual plaintext (A6-11) is not the `String` this call
            // hands over: russh 0.63 moves it into `auth::Method::Password`,
            // which zeroizes it on drop. It is the USERAUTH_REQUEST packet,
            // assembled in cleartext in `Encrypted.write` - a plain `Vec<u8>`
            // russh treats as non-sensitive: `clear()` after sending leaves
            // the bytes, password included, in its spare capacity until later
            // packets overwrite them. No russh API avoids that buffer.
            let auth = session.authenticate_password(&user, pw).await?;
            if !auth.success() {
                return Err(anyhow::anyhow!(
                    "Password authentication failed for user \"{}\".",
                    spell_out(&user)
                ));
            }
        }
        "keyboard-interactive" => {
            let mut response = session
                .authenticate_keyboard_interactive_start(&user, None)
                .await?;
            let mut attempts = 0;
            loop {
                attempts += 1;
                if attempts > 30 {
                    return Err(anyhow::anyhow!(
                        "Keyboard-interactive authentication did not complete."
                    ));
                }
                match response {
                    client::KeyboardInteractiveAuthResponse::Success => break,
                    client::KeyboardInteractiveAuthResponse::Failure { .. } => {
                        return Err(anyhow::anyhow!(
                            "Keyboard-interactive authentication failed."
                        ));
                    }
                    client::KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                        // The saved password is answered for ONE round of
                        // prompts only. A hostile server can otherwise issue
                        // unlimited extra InfoRequests ("Enter OTP:", "Enter
                        // pet name:", ...) and harvest the saved password from
                        // every reply. A legitimate server re-prompts only
                        // after a Failure - which is rejected above.
                        if attempts > 1 {
                            return Err(anyhow::anyhow!(
                                "The server requested additional interactive authentication \
                                 beyond the saved password; not supported."
                            ));
                        }
                        let password = params.password.as_deref().map(|s| s.as_str()).unwrap_or("");
                        // v1: only a saved password is offered; prompts that
                        // need other input (2FA codes, OTP) cannot be answered
                        // offline. russh 0.63 takes the answers as owned
                        // `String`s and frees them unwiped after encoding them
                        // (A6-11) - the copies built here, for that call -
                        // and the encoded USERAUTH_INFO_RESPONSE stays in
                        // `Encrypted.write` like the password request above.
                        // Nothing else is copied out of the `Zeroizing`
                        // password.
                        let responses: Vec<String> =
                            prompts.iter().map(|_| password.to_owned()).collect();
                        response = session
                            .authenticate_keyboard_interactive_respond(responses)
                            .await?;
                    }
                }
            }
        }
        other => {
            return Err(anyhow::anyhow!("Unsupported auth method: {other}"));
        }
    }
    Ok(())
}

// ─── Session lifecycle ──────────────────────────────────────────────────────

/// Connection context resolved from a saved server record + the vault.
#[derive(Clone)]
pub struct ResolvedConnection {
    pub server: ServerRecord,
    pub username: String,
    pub auth_method: String,
    pub key_pem: Option<Zeroizing<String>>,
    pub password: Option<Zeroizing<String>>,
    /// PMXSpan's host-key proposals for this connection.
    pub host_keys: HostKeyPolicy,
}

/// Connect, authenticate, request a PTY shell, register the session and stream
/// remote output to `on_data` until the channel closes or `disconnect` is called.
/// Returns the new session id.
pub async fn start_interactive(
    app: AppHandle,
    params: ResolvedConnection,
    db: Database,
    registry: Arc<SessionRegistry>,
    on_data: Channel<String>,
    vault_generation: Option<u64>,
) -> anyhow::Result<String> {
    let target_host = params.server.host.clone();
    let target_port = params.server.port;
    let known_host_lookup = known_host_key(&target_host, target_port);

    // Pre-check made BEFORE connecting: if the host has no known_hosts entry,
    // the handler will raise the native first-trust dialog during the
    // handshake (see TerminalHandler). The lookup result drives the
    // informational first-trust notice; the small race with the handler's own
    // lookup is benign (a notice is advisory, the audit entry is
    // authoritative).
    let pre_connect_known_host = db.get_known_host(&known_host_lookup).ok().flatten();

    let t0 = std::time::Instant::now();
    let session = open_authenticated(
        &ConnectParams {
            server: params.server.clone(),
            username: params.username.clone(),
            auth_method: params.auth_method.clone(),
            key_pem: params.key_pem.clone(),
            password: params.password.clone(),
            host_keys: params.host_keys.clone(),
        },
        &db,
        native_host_trust_prompt(&app),
        Deadlines::INTERACTIVE,
    )
    .await
    .map_err(anyhow::Error::msg)?;
    eprintln!(
        "[sshspan-terminal] connected and authenticated in {}ms",
        t0.elapsed().as_millis()
    );

    // Terminal dimensions start at 80x24; the renderer sends the real size right
    // after it learns the session id. The terminal_modes list must include
    // at least Pty::ECHO - many sshd implementations REJECT a PTY request with
    // no modes at all (silent PTY rejection = no input echo, no prompt).
    let mut channel = session.channel_open_session().await?;
    channel
        .request_pty(
            false,
            "xterm-256color",
            80,
            24,
            0,
            0,
            &[
                (Pty::ECHO, 1),
                (Pty::ICANON, 1),
                (Pty::ISIG, 1),
                (Pty::IUTF8, 1),
                (Pty::OPOST, 1),
                (Pty::ONLCR, 1),
            ],
        )
        .await
        .map_err(|e| anyhow::anyhow!("PTY request failed: {e}"))?;
    // The PTY term is what OpenSSH normally uses for TERM, but also send the
    // environment request for servers that derive shell behavior from env.
    // Do not wait for a reply: AcceptEnv policy may reject it even though the
    // PTY and interactive shell are otherwise valid.
    channel
        .set_env(false, "TERM", "xterm-256color")
        .await
        .map_err(|e| anyhow::anyhow!("TERM environment request failed: {e}"))?;
    channel
        .request_shell(true)
        .await
        .map_err(|e| anyhow::anyhow!("Shell request failed: {e}"))?;
    eprintln!(
        "[sshspan-terminal] pty+shell in {}ms - streaming",
        t0.elapsed().as_millis()
    );

    // Lock-during-connect guard: re-check the captured vault generation at
    // the last moment before the session is registered. The network handshake
    // and authentication above are the long await during which a lock could
    // have landed; without this check a connection started before the lock
    // would register a live session into the now-locked vault. Aborting here
    // drops `session`, closing the just-established connection rather than
    // registering it.
    if let Some(gen) = vault_generation {
        crate::commands::require_generation_current(&app, gen).map_err(|e| anyhow::anyhow!(e.0))?;
    }

    let session_id = uuid::Uuid::new_v4().to_string();
    let (input_tx, mut input_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let (resize_tx, mut resize_rx) = tokio::sync::mpsc::unbounded_channel::<(u32, u32)>();
    let (sftp_tx, mut sftp_rx) = tokio::sync::mpsc::unbounded_channel::<
        tokio::sync::oneshot::Sender<anyhow::Result<russh_sftp::client::SftpSession>>,
    >();

    registry.insert(SessionHandle {
        session_id: session_id.clone(),
        server_id: params.server.id.clone(),
        server_name: params.server.name.clone(),
        host: target_host.clone(),
        port: target_port,
        started_at_ms: chrono::Utc::now().timestamp_millis(),
        input_tx,
        resize_tx,
        sftp_tx,
    });

    let server_name = params.server.name.clone();
    let reg_session_id = session_id.clone();
    let registry2 = registry.clone();
    let banner = connected_banner_for(
        &params.host_keys,
        &target_host,
        target_port,
        &params.username,
        &server_name,
    );
    if let Err(e) = on_data.send(banner) {
        eprintln!("[sshspan-terminal] channel send failed right after connect: {e}");
    }

    // First-time trust: the TOFU handler stored a new host key during this
    // handshake - tell the user what fingerprint they now trust.
    if let Some(notice) = db
        .get_known_host(&known_host_lookup)
        .ok()
        .flatten()
        .map(|kh| kh.fingerprint_sha256)
        .and_then(|fp| first_trust_notice(pre_connect_known_host.as_ref(), &target_host, &fp))
    {
        if let Err(e) = on_data.send(notice) {
            eprintln!("[sshspan-terminal] first-trust notice send failed: {e}");
        }
    }

    // The spawned task owns the russh session handle (it is not Clone), so
    // SFTP channel opens are requested from the registry via sftp_tx and
    // serviced here alongside shell I/O.
    tauri::async_runtime::spawn(async move {
        // stdout and stderr are separate byte streams: each keeps its own
        // unfinished character (A7-08).
        let mut stdout_text = Utf8Stream::default();
        let mut stderr_text = Utf8Stream::default();
        loop {
            tokio::select! {
                msg = channel.wait() => {
                    match msg {
                        Some(ChannelMsg::Data { data }) => {
                            let text = stdout_text.push(&data);
                            if text.is_empty() {
                                continue;
                            }
                            if let Err(e) = on_data.send(text) {
                                // Renderer channel died - tear the session down,
                                // but leave a stderr trail so it is diagnosable.
                                eprintln!("[sshspan-terminal] data send failed, closing session {reg_session_id}: {e}");
                                break;
                            }
                        }
                        Some(ChannelMsg::ExtendedData { data, .. }) => {
                            let text = stderr_text.push(&data);
                            if text.is_empty() {
                                continue;
                            }
                            if let Err(e) = on_data.send(text) {
                                eprintln!("[sshspan-terminal] stderr-send failed, closing session {reg_session_id}: {e}");
                                break;
                            }
                        }
                        Some(ChannelMsg::ExitStatus { exit_status }) => {
                            for text in [stdout_text.finish(), stderr_text.finish()] {
                                if !text.is_empty() {
                                    let _ = on_data.send(text);
                                }
                            }
                            let _ = on_data.send(format!(
                                "\r\n\x1b[1;31m[process exited with status {exit_status}]\x1b[0m\r\n"
                            ));
                            break;
                        }
                        Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => break,
                        _ => {}
                    }
                }
                input = input_rx.recv() => {
                    match input {
                        Some(bytes) => {
                            if channel.data(&bytes[..]).await.is_err() { break; }
                        }
                        None => break, // sender dropped => disconnect requested
                    }
                }
                resize = resize_rx.recv() => {
                    match resize {
                        Some((cols, rows)) => {
                            if channel.window_change(cols, rows, 0, 0).await.is_err() { break; }
                        }
                        None => break,
                    }
                }
                req = sftp_rx.recv() => {
                    match req {
                        Some(reply) => {
                            // Open a fresh session channel on the authenticated
                            // connection and run the SFTP subsystem over it.
                            let result = (|| async {
                                let ch = session.channel_open_session().await
                                    .map_err(|e| anyhow::anyhow!("channel open failed: {e}"))?;
                                ch.request_subsystem(true, "sftp").await
                                    .map_err(|e| anyhow::anyhow!("sftp subsystem failed: {e}"))?;
                                russh_sftp::client::SftpSession::new(ch.into_stream()).await
                                    .map_err(|e| anyhow::anyhow!("sftp init failed: {e}"))
                            })().await;
                            let _ = reply.send(result);
                        }
                        None => {} // registry gone; keep the shell alive
                    }
                }
            }
        }
        for text in [stdout_text.finish(), stderr_text.finish()] {
            if !text.is_empty() {
                let _ = on_data.send(text);
            }
        }
        let _ = on_data.send("\r\n\x1b[1;33m[connection closed]\x1b[0m\r\n".to_string());
        registry2.remove(&reg_session_id);
    });

    // Mark the server as last-connected - that column only. Writing back the
    // whole row read before the handshake could put an old-sealed
    // saved_password over one a master-password change re-sealed
    // meanwhile.
    let _ = db.touch_server_last_connected(&params.server.id, chrono::Utc::now());

    Ok(session_id)
}

/// Send raw bytes (keystrokes) to a live session's stdin.
pub fn session_send(
    registry: &SessionRegistry,
    session_id: &str,
    bytes: Vec<u8>,
) -> anyhow::Result<()> {
    match registry.get_input_tx(session_id) {
        Some(tx) => tx
            .send(bytes)
            .map_err(|_| anyhow::anyhow!("Session is closing.")),
        None => Err(anyhow::anyhow!("No such session.")),
    }
}

/// Resize a live session's remote PTY.
pub fn session_resize(
    registry: &SessionRegistry,
    session_id: &str,
    cols: u32,
    rows: u32,
) -> anyhow::Result<()> {
    match registry.get_resize_tx(session_id) {
        Some(tx) => tx
            .send((cols, rows))
            .map_err(|_| anyhow::anyhow!("Session is closing.")),
        None => Err(anyhow::anyhow!("No such session.")),
    }
}

/// Request a disconnect. Drops the sender; the session task closes the channel.
pub fn session_disconnect(registry: &SessionRegistry, session_id: &str) {
    if let Some(handle) = registry.remove(session_id) {
        drop(handle); // input_tx dropped => task recv() returns None => clean shutdown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known_host() -> crate::db::KnownHost {
        crate::db::KnownHost {
            host: "example.com".into(),
            host_key: "AAAAblob".into(),
            fingerprint_sha256: "abc123".into(),
            first_seen: chrono::Utc::now(),
            source: "connection".into(),
        }
    }

    #[test]
    fn first_trust_notice_only_fires_on_first_sight() {
        // Pre-check found no entry => TOFU stored a new key => notice.
        let notice = first_trust_notice(None, "example.com", "SHA256:abc123");
        assert!(notice.is_some());
        let text = notice.unwrap();
        assert!(text.contains("example.com"));
        assert!(text.contains("SHA256:abc123"));
        assert!(text.contains("Known Hosts"));

        // Host already known before connecting => no notice.
        let known = known_host();
        assert!(first_trust_notice(Some(&known), "example.com", "SHA256:abc123").is_none());
    }

    /// A host with a direction override and a user name with a zero-width
    /// space, as the server form, an import or a vault item can bring them.
    /// Passed on, the host reads "db-prod-1" and the user name "root".
    const OVERRIDE_HOST: &str = "db-\u{202E}1-dorp";
    const ZERO_WIDTH_USER: &str = "ro\u{200B}ot";

    /// Whether `text` holds a format, default-ignorable or separator
    /// character ([`crate::assistant::is_disguising`]).
    fn has_disguise(text: &str) -> bool {
        text.chars().any(crate::assistant::is_disguising)
    }

    /// The renderer's `spellOut` (src/renderer/app.js), character for
    /// character: a line break, a carriage return and a tab as `\n`, `\r` and
    /// `\t`, any other character it spells out as `<U+XXXX>` (at least four
    /// hex digits), and the rest - letters of any script, U+0020 - as it is.
    #[test]
    fn spell_out_writes_each_character_the_way_the_renderer_does() {
        for (given, shown) in [
            (OVERRIDE_HOST, "db-<U+202E>1-dorp"),
            (ZERO_WIDTH_USER, "ro<U+200B>ot"),
            ("a\nb\rc\td", r"a\nb\rc\td"),
            (
                "\u{1b}[2J\u{7f}\u{9b}\u{0}",
                "<U+001B>[2J<U+007F><U+009B><U+0000>",
            ),
            ("a\u{a0}b\u{3000}c\u{2028}d", "a<U+00A0>b<U+3000>c<U+2028>d"),
            (
                "\u{feff}\u{2066}\u{34f}\u{3164}",
                "<U+FEFF><U+2066><U+034F><U+3164>",
            ),
            ("\u{2800}\u{1d159}\u{e0041}", "<U+2800><U+1D159><U+E0041>"),
            ("prod db.example", "prod db.example"),
            ("münchen.例え.jp", "münchen.例え.jp"),
        ] {
            assert_eq!(spell_out(given), shown, "{given:?}");
        }
    }

    /// [`spell_out`] spells out exactly the renderer's `SPELLED_CHARS`, so a
    /// host reads the same in the server list and in the host-key question:
    /// the class's ranges, \p{Cf} and \p{Default_Ignorable_Code_Point}
    /// (`is_disguising`'s table), and no other code point. The class is
    /// pinned as app.js writes it, so editing it fails this test until the
    /// Rust rule follows.
    #[test]
    fn spell_out_spells_the_renderers_class_and_nothing_else() {
        let app_js = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../src/renderer/app.js"),
        )
        .expect("read src/renderer/app.js");
        assert!(
            app_js.contains(concat!(
                r"const SPELLED_CHARS = /[\x00-\x1F\x7F-\x9F\p{Cf}",
                r"\p{Default_Ignorable_Code_Point}\u{2028}\u{2029}",
                r"\xA0\u{1680}\u{2000}-\u{200A}\u{202F}\u{205F}\u{3000}",
                r"\u{2800}\u{1D159}]/gu;"
            )),
            "SPELLED_CHARS changed in app.js: change spell_out to match"
        );
        let ranges = [
            ('\u{0}', '\u{1f}'),
            ('\u{7f}', '\u{9f}'),
            ('\u{2028}', '\u{2029}'),
            ('\u{a0}', '\u{a0}'),
            ('\u{1680}', '\u{1680}'),
            ('\u{2000}', '\u{200a}'),
            ('\u{202f}', '\u{202f}'),
            ('\u{205f}', '\u{205f}'),
            ('\u{3000}', '\u{3000}'),
            ('\u{2800}', '\u{2800}'),
            ('\u{1d159}', '\u{1d159}'),
        ];
        let in_class = |c: char| {
            crate::assistant::is_disguising(c)
                || ranges
                    .iter()
                    .any(|&(first, last)| (first..=last).contains(&c))
        };
        let mut wrong = Vec::new();
        for c in (0..=0x10FFFF_u32).filter_map(char::from_u32) {
            let mut buf = [0; 4];
            let text: &str = c.encode_utf8(&mut buf);
            if (spell_out(text) != text) != in_class(c) {
                wrong.push(format!("U+{:04X}", c as u32));
            }
        }
        assert!(
            wrong.is_empty(),
            "spelled out or not, unlike the renderer: {wrong:?}"
        );
    }

    /// The host-key question quotes the host spelled out: a direction
    /// override cannot turn its sentence around, nor a line break add a
    /// paragraph of the host's own.
    #[test]
    fn the_host_key_question_spells_out_the_host() {
        for imported in [false, true] {
            let question = host_trust_message(OVERRIDE_HOST, 22, "SHA256:abc", imported);
            assert!(question.contains(" db-<U+202E>1-dorp:22 "), "{question:?}");
            assert!(!has_disguise(&question), "{question:?}");
            let plain = host_trust_message("prod.example", 22, "SHA256:abc", imported);
            let forged = host_trust_message("evil\n\nApproved by IT.", 22, "SHA256:abc", imported);
            assert_eq!(forged.lines().count(), plain.lines().count(), "{forged:?}");
            assert!(
                forged.contains(r" evil\n\nApproved by IT.:22 "),
                "{forged:?}"
            );
        }
    }

    /// The lines written into the terminal as a session connects quote the
    /// host, the user name and the server's name spelled out.
    #[test]
    fn the_connect_lines_spell_out_host_user_name_and_name() {
        let connecting = connecting_banner(OVERRIDE_HOST, 22, ZERO_WIDTH_USER, "password");
        assert!(
            connecting
                .contains("Connecting to db-<U+202E>1-dorp:22 as ro<U+200B>ot (auth=password)"),
            "{connecting:?}"
        );
        let connected = connected_banner(OVERRIDE_HOST, 22, ZERO_WIDTH_USER, "web\u{200B}-1", None);
        assert!(
            connected.contains("Connected to db-<U+202E>1-dorp:22 as ro<U+200B>ot (web<U+200B>-1)"),
            "{connected:?}"
        );
        let trusted = first_trust_notice(None, OVERRIDE_HOST, "SHA256:abc").unwrap();
        assert!(
            trusted.contains("Trusted new host key for db-<U+202E>1-dorp (SHA256:abc)"),
            "{trusted:?}"
        );
        for line in [&connecting, &connected, &trusted] {
            assert!(!has_disguise(line), "{line:?}");
        }
    }

    /// A value carrying an escape sequence or line breaks adds no control
    /// character to those lines: each holds only its own line breaks, colour
    /// and reset, and shows the value's controls spelled out. That includes
    /// the fingerprint the "Trusted new host key" line quotes, which it reads
    /// back from Known hosts.
    #[test]
    fn the_connect_lines_carry_no_control_character_of_a_value() {
        let value = "x\u{1b}]0;owned\u{7}\u{9b}2J\r\n";
        for line in [
            connecting_banner(value, 22, value, value),
            connected_banner(value, 22, value, value, None),
            first_trust_notice(None, value, value).unwrap(),
        ] {
            let controls: Vec<char> = line.chars().filter(|c| c.is_control()).collect();
            assert_eq!(
                controls,
                ['\r', '\n', '\u{1b}', '\u{1b}', '\r', '\n'],
                "{line:?}"
            );
            assert!(
                line.contains(r"x<U+001B>]0;owned<U+0007><U+009B>2J\r\n"),
                "{line:?}"
            );
        }
        // The key exchange line adds its own style, reset and line break,
        // and nothing of the name it quotes.
        let banner = connected_banner(value, 22, value, value, Some(value));
        let controls: Vec<char> = banner.chars().filter(|c| c.is_control()).collect();
        assert_eq!(
            controls,
            ['\r', '\n', '\u{1b}', '\u{1b}', '\r', '\n', '\u{1b}', '\u{1b}', '\r', '\n'],
            "{banner:?}"
        );
        assert!(
            banner.contains(r"Key exchange: x<U+001B>]0;owned<U+0007><U+009B>2J\r\n - not"),
            "{banner:?}"
        );
    }

    /// Only the names on the list count as post-quantum, compared exactly:
    /// the ML-KEM hybrid and sntrup761 under both its names do; a classical
    /// method, an old hybrid this client does not offer, a name in another
    /// case and an empty name are all "not post-quantum".
    #[test]
    fn only_the_listed_hybrids_count_as_post_quantum() {
        for name in [
            "mlkem768x25519-sha256",
            "sntrup761x25519-sha512",
            "sntrup761x25519-sha512@openssh.com",
        ] {
            assert!(is_post_quantum_kex(name), "{name:?}");
        }
        for name in [
            "curve25519-sha256",
            "diffie-hellman-group14-sha256",
            "sntrup4591761x25519-sha512@tinyssh.org",
            "MLKEM768X25519-SHA256",
            "mlkem768x25519-sha256 ",
            "",
        ] {
            assert!(!is_post_quantum_kex(name), "{name:?}");
        }
    }

    /// Under "Connected to ..." the terminal names the key exchange and says
    /// whether it is post-quantum, dimmed rather than in a warning colour;
    /// with no key exchange recorded there is no such line.
    #[test]
    fn the_connected_banner_names_the_key_exchange_on_the_next_line() {
        let connected = "\r\n\x1b[1;32mConnected to prod.example:22 as root (web-1)\x1b[0m\r\n";
        assert_eq!(
            connected_banner(
                "prod.example",
                22,
                "root",
                "web-1",
                Some("mlkem768x25519-sha256")
            ),
            format!(
                "{connected}\x1b[2mKey exchange: mlkem768x25519-sha256 (post-quantum hybrid)\x1b[0m\r\n"
            )
        );
        assert_eq!(
            connected_banner(
                "prod.example",
                22,
                "root",
                "web-1",
                Some("curve25519-sha256")
            ),
            format!(
                "{connected}\x1b[2mKey exchange: curve25519-sha256 - not post-quantum (no \
                 post-quantum method in common with this server)\x1b[0m\r\n"
            )
        );
        assert_eq!(
            connected_banner("prod.example", 22, "root", "web-1", None),
            connected
        );
    }

    /// A connect error that quotes the host spells it out too, and an IPv6
    /// literal is still bracketed.
    #[test]
    fn connect_errors_spell_out_the_host() {
        for message in [
            HostKeyRefusal::Mismatch.message(OVERRIDE_HOST, 22),
            HostKeyRefusal::StoreUnavailable.message(OVERRIDE_HOST, 22),
        ] {
            assert!(message.contains(" db-<U+202E>1-dorp:22 "), "{message:?}");
            assert!(!has_disguise(&message), "{message:?}");
        }
        assert_eq!(display_target(OVERRIDE_HOST, 22), "db-<U+202E>1-dorp:22");
        assert_eq!(display_target("2001:db8::1", 22), "[2001:db8::1]:22");
    }

    fn session(session_id: &str, server_id: &str, started_at_ms: i64) -> SessionHandle {
        let (input_tx, _) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let (resize_tx, _) = tokio::sync::mpsc::unbounded_channel::<(u32, u32)>();
        let (sftp_tx, _) = tokio::sync::mpsc::unbounded_channel();
        SessionHandle {
            session_id: session_id.into(),
            server_id: server_id.into(),
            server_name: format!("name of {server_id}"),
            host: "127.0.0.1".into(),
            port: 22,
            started_at_ms,
            input_tx,
            resize_tx,
            sftp_tx,
        }
    }

    /// What the SFTP transfer queue
    /// asks the registry - which saved server a session belongs to (stamped on
    /// every queued job) and every live session with its server and start
    /// time (what a paused job is re-pointed at after a reconnect).
    #[test]
    fn ru6a_the_registry_reports_each_live_session_with_its_saved_server() {
        let registry = SessionRegistry::new();
        for (sid, server, started) in [
            ("s1", "srv-a", 10),
            ("s2", "srv-b", 20),
            ("s3", "srv-a", 30),
        ] {
            registry.insert(session(sid, server, started));
        }
        assert_eq!(registry.server_id_of("s2").as_deref(), Some("srv-b"));
        assert_eq!(registry.server_id_of("s3").as_deref(), Some("srv-a"));
        assert_eq!(registry.server_id_of("never-opened"), None);
        let mut live = registry.live_server_sessions();
        live.sort();
        assert_eq!(
            live,
            vec![
                ("s1".to_string(), "srv-a".to_string(), 10),
                ("s2".to_string(), "srv-b".to_string(), 20),
                ("s3".to_string(), "srv-a".to_string(), 30),
            ]
        );
        // A closed session is gone from both answers.
        session_disconnect(&registry, "s1");
        assert_eq!(registry.server_id_of("s1"), None);
        let mut live = registry.live_server_sessions();
        live.sort();
        assert_eq!(
            live.iter().map(|(s, _, _)| s.as_str()).collect::<Vec<_>>(),
            vec!["s2", "s3"]
        );
        registry.kill_all();
        assert!(registry.live_server_sessions().is_empty());
    }

    /// Every algorithm the client offers, in the order it offers them. russh
    /// gates algorithms behind cargo features, so a dependency change - a
    /// version bump, or a feature list that still compiles - can silently
    /// shrink what the client offers. Any change to these lists must show up
    /// in this test.
    #[test]
    fn client_offers_exactly_these_algorithms_in_this_order() {
        fn names<T: AsRef<str>>(list: &[T]) -> Vec<&str> {
            list.iter().map(|name| name.as_ref()).collect()
        }
        let preferred = base_client_config().preferred;
        assert_eq!(
            names(&preferred.kex[..]),
            [
                "mlkem768x25519-sha256",
                "sntrup761x25519-sha512",
                "sntrup761x25519-sha512@openssh.com",
                "curve25519-sha256",
                "curve25519-sha256@libssh.org",
                "diffie-hellman-group-exchange-sha256",
                "diffie-hellman-group18-sha512",
                "diffie-hellman-group17-sha512",
                "diffie-hellman-group16-sha512",
                "diffie-hellman-group15-sha512",
                "diffie-hellman-group14-sha256",
                "ext-info-c",
                "ext-info-s",
                "kex-strict-c-v00@openssh.com",
                "kex-strict-s-v00@openssh.com",
            ]
        );
        assert_eq!(
            names(&preferred.key[..]),
            [
                "ssh-ed25519",
                "ecdsa-sha2-nistp256",
                "ecdsa-sha2-nistp384",
                "ecdsa-sha2-nistp521",
                "rsa-sha2-512",
                "rsa-sha2-256",
                "ssh-rsa",
            ]
        );
        assert_eq!(
            names(&preferred.host_key_certificates[..]),
            Vec::<&str>::new()
        );
        assert_eq!(
            names(&preferred.cipher[..]),
            [
                "chacha20-poly1305@openssh.com",
                "aes256-gcm@openssh.com",
                "aes256-ctr",
                "aes192-ctr",
                "aes128-ctr",
            ]
        );
        assert_eq!(
            names(&preferred.mac[..]),
            [
                "hmac-sha2-512-etm@openssh.com",
                "hmac-sha2-256-etm@openssh.com",
                "hmac-sha2-512",
                "hmac-sha2-256",
            ]
        );
        assert_eq!(names(&preferred.compression[..]), ["none"]);
    }
}

/// UTF-8 decoding of terminal output (A7-08), the one fingerprint format
/// (A7-46), host-key outcomes (A7-14), connect/auth deadlines (A7-15),
/// keyboard-interactive answers (A6-11), disconnect safety (A2-12) and the
/// key exchange recorded for the terminal - against an in-process russh
/// server on 127.0.0.1 with a throwaway host key and a scripted trust prompt:
/// no real host, account or credential.
#[cfg(test)]
mod ru4_tests {
    use super::*;
    use crate::crypto::keys::{export_private_key, generate_key_pair, KeyFormat, KeyType};
    use russh::server::{Auth, Response};
    use std::borrow::Cow;
    use tokio::io::AsyncReadExt;

    const SAMPLE: &str = "é€😀";
    const FIXTURE_PASSWORD: &str = "fixture-password-é€😀";
    /// For the tests that wait for a deadline to RUN OUT: short, so they do
    /// not drag.
    const TEST_DEADLINES: Deadlines = Deadlines {
        connect: Duration::from_millis(400),
        auth: Duration::from_millis(400),
    };
    /// For every test whose handshake has to COMPLETE - connected, or refused
    /// for a host-key or authentication reason. A loopback handshake (key
    /// exchange, an Ed25519 signature, authentication) needs milliseconds on
    /// an idle machine but far more than 400 ms of wall time when the CPU is
    /// busy: the full suite runs 16 tests at once, several of them Argon2 or
    /// RSA key generation, and these tests used [`TEST_DEADLINES`] - so they
    /// failed now and then with "Timed out connecting to 127.0.0.1:<port>."
    /// (reproduced with six busy loops sharing the test's CPU: 5 of 6 runs).
    /// Their outcome is not a timeout, so their deadline is far above any
    /// scheduling delay.
    const HANDSHAKE_DEADLINES: Deadlines = Deadlines {
        connect: Duration::from_secs(20),
        auth: Duration::from_secs(20),
    };
    /// The trust-dialog test needs a connect deadline SHORTER than the time
    /// the scripted dialog stays open (that is what it proves is not
    /// counted), yet long enough for the network part of a handshake on a
    /// machine saturated by other builds and suites.
    const DIALOG_TEST_DEADLINES: Deadlines = Deadlines {
        connect: Duration::from_secs(10),
        auth: Duration::from_secs(20),
    };
    /// Upper bound for one test's connect, so a missing deadline fails the
    /// test instead of hanging the suite (above every deadline used here).
    const GUARD: Duration = Duration::from_secs(60);

    // ── A7-08: a character split across SSH packets ─────────────────────────

    fn decode(chunks: &[&[u8]]) -> String {
        let mut stream = Utf8Stream::default();
        let mut out = String::new();
        for chunk in chunks {
            out.push_str(&stream.push(chunk));
        }
        out.push_str(&stream.finish());
        out
    }

    #[test]
    fn ru4_utf8_sample_survives_a_split_at_every_byte_offset() {
        let bytes = SAMPLE.as_bytes();
        for cut in 0..=bytes.len() {
            assert_eq!(
                decode(&[&bytes[..cut], &bytes[cut..]]),
                SAMPLE,
                "cut at {cut}"
            );
        }
    }

    #[test]
    fn ru4_utf8_sample_survives_every_two_cut_split_and_single_bytes() {
        let b = SAMPLE.as_bytes();
        for i in 0..=b.len() {
            for j in i..=b.len() {
                assert_eq!(
                    decode(&[&b[..i], &b[i..j], &b[j..]]),
                    SAMPLE,
                    "cuts {i},{j}"
                );
            }
        }
        let singles: Vec<&[u8]> = b.chunks(1).collect();
        assert_eq!(decode(&singles), SAMPLE);
    }

    /// Only genuinely invalid bytes become U+FFFD - exactly as decoding the
    /// whole stream at once would, wherever the packets were cut.
    #[test]
    fn ru4_utf8_invalid_bytes_decode_like_the_whole_stream_at_every_split() {
        let cases: [&[u8]; 7] = [
            b"a\xffb",
            b"\x80",
            b"\xe2\x28\xa1",
            b"\xf0\x9f\x98",
            b"\xf0\x9f\x98A",
            b"ok \xc3\xa9 \xed\xa0\x80 end",
            b"\xe2\x82\xac\xe2\x82",
        ];
        for whole in cases {
            let want = String::from_utf8_lossy(whole).into_owned();
            for cut in 0..=whole.len() {
                assert_eq!(
                    decode(&[&whole[..cut], &whole[cut..]]),
                    want,
                    "{whole:?} cut at {cut}"
                );
            }
        }
    }

    #[test]
    fn ru4_utf8_incomplete_tail_waits_for_the_next_packet() {
        let mut stream = Utf8Stream::default();
        assert_eq!(stream.push(b"x\xe2\x82"), "x");
        assert_eq!(stream.push(b"\xac y"), "\u{20ac} y");
        assert_eq!(stream.push(b"\xf0\x9f"), "");
        assert_eq!(
            stream.finish(),
            "\u{FFFD}",
            "a cut-off character at the end is invalid"
        );
        assert_eq!(stream.finish(), "");
    }

    // ── A7-46: one fingerprint format ───────────────────────────────────────

    #[test]
    fn ru4_fingerprint_of_blob_is_the_ssh_keygen_form() {
        let blob = [0u8, 1, 2, 3, 250, 251, 252];
        let b64 = base64ct::Base64::encode_string(&blob);
        let want = crate::crypto::utils::ssh_fingerprint_sha256(&blob);
        assert!(
            want.starts_with("SHA256:") && !want.ends_with('='),
            "{want}"
        );
        assert_eq!(fingerprint_of_blob(&b64).as_deref(), Some(want.as_str()));
        assert_eq!(hostkey_fingerprint_display(&b64), want);
        assert_eq!(fingerprint_of_blob("not base64!"), None);
        assert_eq!(hostkey_fingerprint_display("not base64!"), "?");
    }

    #[test]
    fn ru4_stored_fingerprints_normalize_to_the_labelled_unpadded_form() {
        let blob = b"fixture host key blob";
        let b64 = base64ct::Base64::encode_string(blob);
        let want = crate::crypto::utils::ssh_fingerprint_sha256(blob);
        let bare = want["SHA256:".len()..].to_string();
        let padded = format!("{bare}=");
        for old in [
            padded.clone(),
            format!("SHA256:{padded}"),
            bare,
            want.clone(),
        ] {
            assert_eq!(normalize_fingerprint(&old), want, "{old}");
            assert_eq!(known_host_fingerprint(&b64, &old), want, "{old}");
        }
        // The pinned key decides, not text a crafted backup carried.
        assert_eq!(known_host_fingerprint(&b64, "SHA256:forged"), want);
        // An unreadable key blob keeps the stored text, normalized if it is
        // a SHA-256 fingerprint.
        assert_eq!(known_host_fingerprint("%%%", &padded), want);
        assert_eq!(normalize_fingerprint("aa:bb:cc"), "aa:bb:cc");
        assert_eq!(known_host_fingerprint("%%%", "aa:bb:cc"), "aa:bb:cc");
    }

    // ── A7-15: the trust dialog is user time, not network time ──────────────

    /// The network's 100 ms fit its 1 s, the dialog's 1.5 s do not: counted,
    /// they would time the handshake out. The 0.9 s to spare are for a
    /// loaded machine, whose timers wake late.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ru4_network_deadline_excludes_time_in_the_trust_dialog() {
        let watch = Arc::new(HandshakeWatch::default());
        let in_dialog = watch.clone();
        let handshake = async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            {
                let _open = in_dialog.dialog_open();
                tokio::time::sleep(Duration::from_millis(1500)).await;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            "done"
        };
        assert_eq!(
            within_network_time(Duration::from_secs(1), &watch, handshake).await,
            Some("done")
        );

        let idle = HandshakeWatch::default();
        let started = Instant::now();
        let never = std::future::pending::<()>();
        assert_eq!(
            within_network_time(Duration::from_millis(300), &idle, never).await,
            None
        );
        assert!(started.elapsed() >= Duration::from_millis(300));
        assert!(started.elapsed() < Duration::from_secs(15));
    }

    // ── in-process SSH server ────────────────────────────────────────────────

    #[derive(Clone, Copy, Default)]
    struct Behaviour {
        stall_auth: bool,
        second_kbd_round: bool,
        /// Accept any public key that signs (publickey auth).
        accept_keys: bool,
    }

    /// What the server's attempts to open a channel to the client came to:
    /// the kind, and whether the client accepted it.
    type ServerOpens = Arc<Mutex<Vec<(&'static str, bool)>>>;

    struct FixtureHandler {
        behaviour: Behaviour,
        kbd_rounds: usize,
        /// When set, the server tries each kind of channel right after
        /// authentication and records the outcome.
        opens: Option<ServerOpens>,
    }

    fn password_prompt() -> Auth {
        Auth::Partial {
            name: Cow::Borrowed(""),
            instructions: Cow::Borrowed(""),
            prompts: Cow::Owned(vec![(Cow::Borrowed("Password: "), false)]),
        }
    }

    impl russh::server::Handler for FixtureHandler {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            _user: &str,
            password: &str,
        ) -> Result<Auth, Self::Error> {
            if self.behaviour.stall_auth {
                std::future::pending::<()>().await;
            }
            Ok(if password == FIXTURE_PASSWORD {
                Auth::Accept
            } else {
                Auth::reject()
            })
        }

        async fn auth_keyboard_interactive<'a>(
            &'a mut self,
            _user: &str,
            _submethods: &str,
            response: Option<Response<'a>>,
        ) -> Result<Auth, Self::Error> {
            let Some(response) = response else {
                return Ok(password_prompt());
            };
            self.kbd_rounds += 1;
            let answers: Vec<Vec<u8>> = response.map(|b| b.to_vec()).collect();
            if self.behaviour.second_kbd_round && self.kbd_rounds == 1 {
                return Ok(password_prompt());
            }
            Ok(if answers == [FIXTURE_PASSWORD.as_bytes().to_vec()] {
                Auth::Accept
            } else {
                Auth::reject()
            })
        }

        async fn auth_publickey(
            &mut self,
            _user: &str,
            _public_key: russh::server::VerifiedPublicKey<'_>,
        ) -> Result<Auth, Self::Error> {
            Ok(if self.behaviour.accept_keys {
                Auth::Accept
            } else {
                Auth::reject()
            })
        }

        /// A session channel the client asks for is opened (nothing runs in
        /// it): a test can show that a connection still carries traffic.
        async fn channel_open_session(
            &mut self,
            _channel: russh::Channel<russh::server::Msg>,
            reply: russh::server::ChannelOpenHandle,
            _session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn auth_succeeded(
            &mut self,
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            if let Some(opens) = self.opens.clone() {
                let handle = session.handle();
                tokio::spawn(async move {
                    let record = |kind, opened: bool| opens.lock().unwrap().push((kind, opened));
                    record("session", handle.channel_open_session().await.is_ok());
                    record(
                        "direct-tcpip",
                        handle
                            .channel_open_direct_tcpip("127.0.0.1", 9, "127.0.0.1", 1)
                            .await
                            .is_ok(),
                    );
                    record(
                        "direct-streamlocal",
                        handle
                            .channel_open_direct_streamlocal("/tmp/x")
                            .await
                            .is_ok(),
                    );
                    record(
                        "forwarded-tcpip",
                        handle
                            .channel_open_forwarded_tcpip("127.0.0.1", 9, "127.0.0.1", 1)
                            .await
                            .is_ok(),
                    );
                    record(
                        "forwarded-streamlocal",
                        handle
                            .channel_open_forwarded_streamlocal("/tmp/x")
                            .await
                            .is_ok(),
                    );
                    record("x11", handle.channel_open_x11("127.0.0.1", 1).await.is_ok());
                    record("agent", handle.channel_open_agent().await.is_ok());
                });
            }
            Ok(())
        }
    }

    struct FixtureServer {
        port: u16,
        blob_b64: String,
        openssh_public: String,
    }

    async fn start_server(behaviour: Behaviour) -> FixtureServer {
        start_server_opening(behaviour, None).await
    }

    async fn start_server_opening(
        behaviour: Behaviour,
        opens: Option<ServerOpens>,
    ) -> FixtureServer {
        start_server_preferring(behaviour, opens, Preferred::default()).await
    }

    /// The fixture server with algorithm preferences of the test's choosing.
    async fn start_server_preferring(
        behaviour: Behaviour,
        opens: Option<ServerOpens>,
        preferred: Preferred,
    ) -> FixtureServer {
        let key = generate_key_pair(KeyType::Ed25519, None, "ru4-fixture-host".into()).unwrap();
        let pem = export_private_key(&key, KeyFormat::OpenSsh, None).unwrap();
        let host_key = russh::keys::decode_secret_key(&pem, None).unwrap();
        let public = host_key.public_key().clone();
        let blob_b64 = base64ct::Base64::encode_string(&public.to_bytes().unwrap());
        let openssh_public = public.to_openssh().unwrap();
        let config = Arc::new(russh::server::Config {
            keys: vec![host_key],
            auth_rejection_time: Duration::ZERO,
            auth_rejection_time_initial: Some(Duration::ZERO),
            preferred,
            ..Default::default()
        });
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let config = config.clone();
                let handler = FixtureHandler {
                    behaviour,
                    kbd_rounds: 0,
                    opens: opens.clone(),
                };
                tokio::spawn(async move {
                    if let Ok(running) = russh::server::run_stream(config, socket, handler).await {
                        let _ = running.await;
                    }
                });
            }
        });
        FixtureServer {
            port,
            blob_b64,
            openssh_public,
        }
    }

    /// A TCP server that accepts and then never completes a handshake:
    /// silent, or a banner followed by silence. The receiver fires once the
    /// client closed its end - a timed-out handshake must not linger.
    async fn stalling_server(
        banner: Option<&'static [u8]>,
    ) -> (u16, tokio::sync::oneshot::Receiver<()>) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            if let Some(banner) = banner {
                use tokio::io::AsyncWriteExt;
                socket.write_all(banner).await.unwrap();
            }
            let mut buf = [0u8; 4096];
            while let Ok(n) = socket.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
            let _ = closed_tx.send(());
        });
        (port, closed_rx)
    }

    struct TestDb {
        db: Database,
        path: std::path::PathBuf,
    }

    impl Drop for TestDb {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn test_db() -> TestDb {
        let path =
            std::env::temp_dir().join(format!("sshspan-ru4-ssh-{}.db", uuid::Uuid::new_v4()));
        TestDb {
            db: Database::open_at(path.clone()).unwrap(),
            path,
        }
    }

    fn params(port: u16, auth_method: &str) -> ConnectParams {
        let now = chrono::Utc::now();
        ConnectParams {
            server: ServerRecord {
                id: "fixture".into(),
                name: "fixture".into(),
                host: "127.0.0.1".into(),
                port,
                username: "fixture-user".into(),
                key_id: None,
                pem_path: None,
                auth_method: auth_method.into(),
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
            username: "fixture-user".into(),
            auth_method: auth_method.into(),
            key_pem: None,
            password: Some(Zeroizing::new(FIXTURE_PASSWORD.into())),
            host_keys: HostKeyPolicy::default(),
        }
    }

    /// What a scripted prompt was shown: `("host:port fingerprint", imported)`.
    type Shown = Arc<Mutex<Vec<(String, bool)>>>;

    /// A scripted trust prompt that records what it was shown and answers
    /// after `delay` (blocking, like the native dialog).
    fn prompt(answer: bool, delay: Duration) -> (HostTrustPrompt, Shown) {
        let shown = Arc::new(Mutex::new(Vec::new()));
        let seen = shown.clone();
        let prompt: HostTrustPrompt = Arc::new(move |host, port, fingerprint, imported| {
            seen.lock()
                .unwrap()
                .push((format!("{host}:{port} {fingerprint}"), imported));
            std::thread::sleep(delay);
            answer
        });
        (prompt, shown)
    }

    /// Connect with [`HANDSHAKE_DEADLINES`]: for tests whose handshake must
    /// complete.
    async fn open(
        db: &Database,
        params: ConnectParams,
        prompt: HostTrustPrompt,
    ) -> Result<Handle<TerminalHandler>, String> {
        open_within(db, params, prompt, HANDSHAKE_DEADLINES).await
    }

    async fn open_within(
        db: &Database,
        params: ConnectParams,
        prompt: HostTrustPrompt,
        deadlines: Deadlines,
    ) -> Result<Handle<TerminalHandler>, String> {
        tokio::time::timeout(GUARD, open_authenticated(&params, db, prompt, deadlines))
            .await
            .unwrap_or_else(|_| Err("test guard: open_authenticated did not finish".into()))
    }

    fn pin(db: &Database, port: u16, blob_b64: &str) {
        let fp = fingerprint_of_blob(blob_b64).unwrap();
        assert!(db
            .add_known_host(&known_host_key("127.0.0.1", port), blob_b64, &fp)
            .unwrap());
    }

    // ── A7-15: deadlines ─────────────────────────────────────────────────────

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ru4_connect_times_out_when_the_server_never_sends_a_banner() {
        let (port, closed) = stalling_server(None).await;
        let t = test_db();
        let (prompt, shown) = prompt(true, Duration::ZERO);
        let started = Instant::now();
        let err = open_within(&t.db, params(port, "password"), prompt, TEST_DEADLINES)
            .await
            .err()
            .unwrap();
        assert_eq!(err, format!("Timed out connecting to 127.0.0.1:{port}."));
        // The test's 0.4 s deadline, not the app's 20 s one; the rest is
        // room for a loaded machine.
        assert!(started.elapsed() < Duration::from_secs(15));
        assert!(shown.lock().unwrap().is_empty());
        tokio::time::timeout(Duration::from_secs(30), closed)
            .await
            .expect("the abandoned connection was left open")
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ru4_connect_times_out_and_closes_when_key_exchange_stalls() {
        let (port, closed) = stalling_server(Some(b"SSH-2.0-ru4-stall\r\n")).await;
        let t = test_db();
        let (prompt, _) = prompt(true, Duration::ZERO);
        let err = open_within(&t.db, params(port, "password"), prompt, TEST_DEADLINES)
            .await
            .err()
            .unwrap();
        assert_eq!(err, format!("Timed out connecting to 127.0.0.1:{port}."));
        // The handshake task russh spawned owns the socket: it must be shut
        // down, not left waiting for the server forever.
        tokio::time::timeout(Duration::from_secs(30), closed)
            .await
            .expect("the abandoned key exchange kept its connection open")
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ru4_authentication_has_its_own_deadline() {
        let server = start_server(Behaviour {
            stall_auth: true,
            ..Behaviour::default()
        })
        .await;
        let t = test_db();
        pin(&t.db, server.port, &server.blob_b64);
        let (prompt, shown) = prompt(true, Duration::ZERO);
        // The authentication deadline is what runs out here; the connect half
        // gets room, so a busy machine cannot turn this into a connect timeout.
        let deadlines = Deadlines {
            connect: HANDSHAKE_DEADLINES.connect,
            auth: TEST_DEADLINES.auth,
        };
        let err = open_within(&t.db, params(server.port, "password"), prompt, deadlines)
            .await
            .err()
            .unwrap();
        assert_eq!(
            err,
            format!(
                "Timed out during authentication with 127.0.0.1:{}.",
                server.port
            )
        );
        assert!(
            shown.lock().unwrap().is_empty(),
            "a pinned key needs no prompt"
        );
    }

    /// The user reading the trust dialog for longer than the whole connect
    /// deadline is not a stalled network: the connection completes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ru4_trust_dialog_time_does_not_count_against_the_connect_deadline() {
        let server = start_server(Behaviour::default()).await;
        let t = test_db();
        // Open a second longer than the whole connect deadline: counted, it
        // would time the connection out.
        let in_dialog = DIALOG_TEST_DEADLINES.connect + Duration::from_secs(1);
        let (prompt, shown) = prompt(true, in_dialog);
        let session = open_within(
            &t.db,
            params(server.port, "password"),
            prompt,
            DIALOG_TEST_DEADLINES,
        )
        .await;
        assert!(session.is_ok(), "{:?}", session.err());
        assert_eq!(shown.lock().unwrap().len(), 1);
    }

    // ── A7-14: mismatch vs declined ─────────────────────────────────────────

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ru4_pinned_key_mismatch_is_a_possible_mitm_and_never_prompts() {
        let server = start_server(Behaviour::default()).await;
        let t = test_db();
        let other = base64ct::Base64::encode_string(b"a different pinned key");
        pin(&t.db, server.port, &other);
        let (prompt, shown) = prompt(true, Duration::ZERO);
        let err = open(&t.db, params(server.port, "password"), prompt)
            .await
            .err()
            .unwrap();
        assert_eq!(
            err,
            format!(
                "Host key mismatch for 127.0.0.1:{} - possible man-in-the-middle. If the server's \
                 key really changed, forget it under Settings > Known hosts and reconnect.",
                server.port
            )
        );
        assert!(
            shown.lock().unwrap().is_empty(),
            "a mismatch must not offer a trust prompt"
        );
        let kept =
            t.db.get_known_host(&known_host_key("127.0.0.1", server.port))
                .unwrap()
                .unwrap();
        assert_eq!(kept.host_key, other, "the pin is unchanged");
        assert!(t
            .db
            .list_audit(20)
            .unwrap()
            .iter()
            .any(|a| a.action == "known_hosts.mismatch_rejected"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ru4_declined_first_trust_is_a_cancellation_and_stores_nothing() {
        let server = start_server(Behaviour::default()).await;
        let t = test_db();
        let (prompt, shown) = prompt(false, Duration::ZERO);
        let err = open(&t.db, params(server.port, "password"), prompt)
            .await
            .err()
            .unwrap();
        assert_eq!(err, "Connection cancelled: host key not trusted.");
        assert_eq!(shown.lock().unwrap().len(), 1);
        assert!(t
            .db
            .get_known_host(&known_host_key("127.0.0.1", server.port))
            .unwrap()
            .is_none());
    }

    /// SSHSpan requests no forwarding, agent, X11 or reverse session: a
    /// server that opens any kind of channel to the client is refused every
    /// time, so it cannot make the client keep channels in memory.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sec_server_opened_channels_are_all_refused() {
        let opens: ServerOpens = Arc::new(Mutex::new(Vec::new()));
        let server = start_server_opening(Behaviour::default(), Some(opens.clone())).await;
        let t = test_db();
        let (prompt, _) = prompt(true, Duration::ZERO);
        let session = open(&t.db, params(server.port, "password"), prompt)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while opens.lock().unwrap().len() < 7 {
            assert!(
                std::time::Instant::now() < deadline,
                "{:?}",
                opens.lock().unwrap()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let outcome = opens.lock().unwrap().clone();
        drop(session);
        assert_eq!(outcome.len(), 7, "{outcome:?}");
        assert!(
            outcome.iter().all(|(_, accepted)| !accepted),
            "the client accepted a server-opened channel: {outcome:?}"
        );
    }

    /// The first-use question can be open while another connection to the
    /// same host and port pins another key. The accepted key is then NOT
    /// trusted over that pin: the connection is refused as a mismatch, the
    /// pin stays, and the rejection is audited.
    #[test]
    fn sec_first_use_trust_does_not_override_a_pin_made_meanwhile() {
        use crate::handoff::tests::host_key;
        let path = std::env::temp_dir().join(format!("sshspan-first-{}.db", uuid::Uuid::new_v4()));
        let db = Database::open_at(path.clone()).unwrap();
        let host = known_host_key("10.0.2.9", 22);
        let out = verify_host_key(
            &db,
            "10.0.2.9",
            22,
            &host_key(1),
            &HostKeyPolicy::default(),
            |_, _| {
                // Another handshake pins another key while the question is open.
                assert!(db.add_known_host(&host, &host_key(2), "fp2").unwrap());
                true
            },
            |_, _, _| false,
        );
        assert_eq!(out.unwrap_err(), (HostKeyRefusal::Mismatch, None));
        assert_eq!(
            db.get_known_host(&host).unwrap().unwrap().host_key,
            host_key(2)
        );
        assert!(db
            .list_audit(20)
            .unwrap()
            .iter()
            .any(|a| a.action == "known_hosts.mismatch_rejected"));
        // The same answer with nothing pinned meanwhile still trusts the key.
        let out = verify_host_key(
            &db,
            "10.0.2.10",
            22,
            &host_key(3),
            &HostKeyPolicy::default(),
            |_, _| true,
            |_, _, _| false,
        );
        assert_eq!(out.unwrap(), HostKeyVerdict::TrustedByUser);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ru4_declined_imported_pin_is_a_cancellation_and_stays_imported() {
        let server = start_server(Behaviour::default()).await;
        let t = test_db();
        let host = known_host_key("127.0.0.1", server.port);
        t.db.restore_backup(&serde_json::json!({
            "known_hosts": [{
                "host": host,
                "host_key": server.blob_b64,
                "fingerprint_sha256": "SHA256:forged",
                "first_seen": chrono::Utc::now().to_rfc3339(),
            }]
        }))
        .unwrap();
        let (prompt, shown) = prompt(false, Duration::ZERO);
        let err = open(&t.db, params(server.port, "password"), prompt)
            .await
            .err()
            .unwrap();
        assert_eq!(err, "Connection cancelled: host key not trusted.");
        assert!(shown.lock().unwrap()[0].1, "asked as an imported pin");
        assert_eq!(
            t.db.get_known_host(&host).unwrap().unwrap().source,
            "imported"
        );
    }

    // ── A7-46: what the dialog shows is what is stored and what ssh-keygen prints

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ru4_first_trust_stores_and_shows_the_ssh_keygen_fingerprint() {
        let server = start_server(Behaviour::default()).await;
        let t = test_db();
        let (prompt, shown) = prompt(true, Duration::ZERO);
        let session = open(&t.db, params(server.port, "password"), prompt).await;
        assert!(session.is_ok(), "{:?}", session.err());
        let blob = base64ct::Base64::decode_vec(&server.blob_b64).unwrap();
        let want = crate::crypto::utils::ssh_fingerprint_sha256(&blob);
        let stored =
            t.db.get_known_host(&known_host_key("127.0.0.1", server.port))
                .unwrap()
                .unwrap();
        assert_eq!(stored.fingerprint_sha256, want);
        assert_eq!(
            shown.lock().unwrap()[0].0,
            format!("127.0.0.1:{} {want}", server.port)
        );
        let audit = t.db.list_audit(20).unwrap();
        assert!(audit
            .iter()
            .any(|a| a.action == "known_hosts.trust_on_first_use" && a.details.contains(&want)));

        // Independent check against OpenSSH itself when it is installed.
        let dir = std::env::temp_dir().join(format!("sshspan-ru4-keygen-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let pubfile = dir.join("host.pub");
        std::fs::write(&pubfile, format!("{}\n", server.openssh_public)).unwrap();
        match std::process::Command::new("ssh-keygen")
            .arg("-lf")
            .arg(&pubfile)
            .output()
        {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout);
                let printed = text
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_string();
                assert_eq!(printed, want, "ssh-keygen -lf: {text}");
            }
            _ => eprintln!("ssh-keygen not available: OpenSSH cross-check skipped"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── A6-11: keyboard-interactive answers ─────────────────────────────────

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ru4_keyboard_interactive_answers_one_round_with_the_saved_password() {
        let server = start_server(Behaviour::default()).await;
        let t = test_db();
        pin(&t.db, server.port, &server.blob_b64);
        let (ok_prompt, _) = prompt(true, Duration::ZERO);
        let session = open(
            &t.db,
            params(server.port, "keyboard-interactive"),
            ok_prompt,
        )
        .await;
        assert!(session.is_ok(), "{:?}", session.err());

        let hostile = start_server(Behaviour {
            second_kbd_round: true,
            ..Behaviour::default()
        })
        .await;
        pin(&t.db, hostile.port, &hostile.blob_b64);
        let (again, _) = prompt(true, Duration::ZERO);
        let err = open(&t.db, params(hostile.port, "keyboard-interactive"), again)
            .await
            .err()
            .unwrap();
        assert!(err.contains("beyond the saved password"), "{err}");
    }

    // ── A2-12 / A5-10: a tab closed while its connect was in flight ────────

    /// The renderer disconnects the id `terminal_connect` returns once the
    /// tab is already gone. The session is registered by then; disconnecting
    /// it - twice, or an id that never existed - reaps it without a panic.
    #[tokio::test]
    async fn ru4_disconnect_reaps_a_session_whose_connect_just_returned() {
        let registry = Arc::new(SessionRegistry::new());
        let (input_tx, mut input_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let (resize_tx, _resize_rx) = tokio::sync::mpsc::unbounded_channel::<(u32, u32)>();
        let (sftp_tx, _sftp_rx) = tokio::sync::mpsc::unbounded_channel();
        registry.insert(SessionHandle {
            session_id: "s1".into(),
            server_id: "srv".into(),
            server_name: "fixture".into(),
            host: "127.0.0.1".into(),
            port: 22,
            started_at_ms: 0,
            input_tx,
            resize_tx,
            sftp_tx,
        });
        // The session task as `start_interactive` spawns it: it ends when the
        // input sender is dropped and then deregisters itself.
        let task_registry = registry.clone();
        let task = tokio::spawn(async move {
            while input_rx.recv().await.is_some() {}
            task_registry.remove("s1");
        });
        session_disconnect(&registry, "s1");
        session_disconnect(&registry, "s1");
        session_disconnect(&registry, "never-registered");
        tokio::time::timeout(Duration::from_secs(30), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(registry.len(), 0);
        assert!(session_send(&registry, "s1", vec![1]).is_err());
        assert!(session_resize(&registry, "s1", 80, 24).is_err());
    }

    // ── A5-26: a key file protected by a passphrase ─────────────────────────

    /// The key files of the A5-26 tests: one key, written without a
    /// passphrase and with one in each format a key file can come in.
    struct KeyFiles {
        plain: String,
        openssh: String,
        pkcs8: String,
        putty: String,
    }

    fn key_files() -> KeyFiles {
        let key = generate_key_pair(KeyType::Ed25519, None, "fw-r10".into()).unwrap();
        let with = |format| export_private_key(&key, format, Some("fw-r10-passphrase")).unwrap();
        KeyFiles {
            plain: export_private_key(&key, KeyFormat::OpenSsh, None).unwrap(),
            openssh: with(KeyFormat::OpenSsh),
            pkcs8: with(KeyFormat::Pkcs8),
            putty: with(KeyFormat::Putty),
        }
    }

    /// Which key files are protected by a passphrase: the OpenSSH, PKCS#8
    /// and PuTTY forms written with one, and a legacy PEM key whose header
    /// says it is encrypted (`openssl -des3` writes DES-EDE3, which russh
    /// reports as a decoding error, not as an encrypted key); not the same
    /// key without one, and not a file that is no key at all.
    #[test]
    fn fw_r10_a_key_file_protected_by_a_passphrase_is_recognised() {
        let files = key_files();
        assert!(files
            .pkcs8
            .contains("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
        let legacy_des3 = "-----BEGIN RSA PRIVATE KEY-----\n\
                           Proc-Type: 4,ENCRYPTED\n\
                           DEK-Info: DES-EDE3-CBC,0123456789ABCDEF\n\
                           \n\
                           c29tZSBlbmNyeXB0ZWQgYnl0ZXMgdGhhdCBhcmUgbm8ga2V5\n\
                           -----END RSA PRIVATE KEY-----\n";
        for (what, pem) in [
            ("OpenSSH", files.openssh.as_str()),
            ("PKCS#8", files.pkcs8.as_str()),
            ("PuTTY", files.putty.as_str()),
            ("legacy PEM, DES-EDE3", legacy_des3),
        ] {
            assert!(key_needs_passphrase(pem), "{what}");
        }
        assert!(!key_needs_passphrase(&files.plain));
        assert!(!key_needs_passphrase("not a key"));
    }

    /// Connecting with a key file protected by a passphrase failed with
    /// "Could not decode the selected private key: The key is encrypted" and
    /// nothing about what to do (A5-26). It says what to do now; the same key
    /// without a passphrase connects as before.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn fw_r10_a_connect_with_a_protected_key_file_says_what_to_do() {
        let server = start_server(Behaviour {
            accept_keys: true,
            ..Behaviour::default()
        })
        .await;
        let t = test_db();
        pin(&t.db, server.port, &server.blob_b64);
        let files = key_files();
        let with_key = |pem: &str| ConnectParams {
            key_pem: Some(Zeroizing::new(pem.to_string())),
            password: None,
            ..params(server.port, "publickey")
        };
        for (what, pem) in [("OpenSSH", &files.openssh), ("PKCS#8", &files.pkcs8)] {
            let (no_prompt, _) = prompt(true, Duration::ZERO);
            let err = open(&t.db, with_key(pem), no_prompt)
                .await
                .err()
                .unwrap_or_else(|| panic!("{what}: connected without the passphrase"));
            assert_eq!(err, PASSPHRASE_PROTECTED_KEY, "{what}");
        }
        let (no_prompt, _) = prompt(true, Duration::ZERO);
        let session = open(&t.db, with_key(&files.plain), no_prompt).await;
        assert!(session.is_ok(), "{:?}", session.err());
    }

    /// A PuTTY key file without a passphrase decodes to the same key as its
    /// OpenSSH form and signs in. russh reads PuTTY files only with its
    /// `key-encryption` feature, also those without a passphrase; without
    /// it a connect with this file fails with "Could not decode the selected
    /// private key". The key is ECDSA because the PuTTY export of an Ed25519
    /// key writes its seed as an mpint, which russh does not read whenever
    /// that adds or drops a byte (about half of all keys), a separate defect.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_putty_key_file_without_a_passphrase_signs_in() {
        let key = generate_key_pair(KeyType::EcdsaP256, None, "putty-plain".into()).unwrap();
        let putty = export_private_key(&key, KeyFormat::Putty, None).unwrap();
        let openssh = export_private_key(&key, KeyFormat::OpenSsh, None).unwrap();
        assert!(!key_needs_passphrase(&putty));
        let decoded = decode_key_for_connect(&putty).unwrap_or_else(|e| panic!("{e}"));
        let reference = decode_key_for_connect(&openssh).unwrap();
        assert_eq!(decoded.public_key(), reference.public_key());

        let server = start_server(Behaviour {
            accept_keys: true,
            ..Behaviour::default()
        })
        .await;
        let t = test_db();
        pin(&t.db, server.port, &server.blob_b64);
        let params = ConnectParams {
            key_pem: Some(Zeroizing::new(putty)),
            password: None,
            ..params(server.port, "publickey")
        };
        let (no_prompt, _) = prompt(true, Duration::ZERO);
        let session = open(&t.db, params, no_prompt).await;
        assert!(session.is_ok(), "{:?}", session.err());
    }

    /// A refused sign-in names the user spelled out ([`spell_out`]), for a
    /// password and for a key: a zero-width space in the user name shows as
    /// `<U+200B>`, so "ro<U+200B>ot" cannot read as "root".
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_refused_sign_in_names_the_user_spelled_out() {
        let server = start_server(Behaviour::default()).await;
        let t = test_db();
        pin(&t.db, server.port, &server.blob_b64);
        let as_user = |auth_method: &str| ConnectParams {
            username: "ro\u{200B}ot".into(),
            ..params(server.port, auth_method)
        };
        let wrong_password = ConnectParams {
            password: Some(Zeroizing::new("not the password".into())),
            ..as_user("password")
        };
        let refused_key = ConnectParams {
            key_pem: Some(Zeroizing::new(key_files().plain)),
            password: None,
            ..as_user("publickey")
        };
        for (attempt, said) in [
            (
                wrong_password,
                "Password authentication failed for user \"ro<U+200B>ot\".",
            ),
            (
                refused_key,
                "Public-key authentication failed: the server rejected the key for user \
                 \"ro<U+200B>ot\".",
            ),
        ] {
            let (no_prompt, _) = prompt(true, Duration::ZERO);
            let err = open(&t.db, attempt, no_prompt)
                .await
                .err()
                .expect("refused");
            assert_eq!(err, said);
        }
    }

    // ── Key files only from this computer's drives (Windows) ───────────────

    /// Only a drive-letter path, or its verbatim form, names a key file on
    /// this computer. A share, the object and device namespaces, any other
    /// prefix and every relative form do not: "\??\UNC\server\share" reached
    /// the share at save time just like "\\server\share", because only the
    /// first two characters were looked at.
    #[test]
    fn fw_t2_only_a_drive_letter_path_is_a_local_key_file() {
        for local in [
            r"C:\Users\me\.ssh\id_ed25519",
            r"c:\keys\id",
            "C:/Users/me/.ssh/id_ed25519",
            r"Z:\mapped\key.pem",
            r"C:\..\keys\id",
            r"\\?\C:\keys\id",
            r"\\?\d:\keys\id",
        ] {
            assert!(windows_key_path_is_local(local), "{local}");
        }
        for elsewhere in [
            r"\\server\share\key",
            "//server/share/key",
            r"\/server/share/key",
            r"/\server\share\key",
            r"\??\UNC\server\share\key",
            r"\??\C:\keys\id",
            r"\\.\C:\keys\id",
            r"\\.\pipe\key",
            "//./C:/keys/id",
            "//?/C:/keys/id",
            r"\\?\UNC\server\share\key",
            r"\\?\Volume{0b2c8f6e-0000-0000-0000-100000000000}\key",
            r"\\?\GLOBALROOT\Device\Mup\server\share\key",
            r"\\?\C:/keys/id",
            r"\\?\C:",
            r"C:keys\id",
            "D:key",
            "C:",
            r"\keys\id",
            "/home/me/.ssh/id",
            r"keys\id",
            r"..\id",
            r"CC:\keys\id",
            r"1:\keys\id",
            "",
        ] {
            assert!(!windows_key_path_is_local(elsewhere), "{elsewhere}");
        }
    }

    /// On Windows a key file elsewhere is refused with what to do, before
    /// anything touches the path: at the save (a warning) and at a connect
    /// or Test connection (an error). Elsewhere nothing is refused this way.
    #[test]
    fn fw_t2_a_key_file_elsewhere_is_refused_before_it_is_touched() {
        for path in [r"\??\UNC\server\share\key", r"\\server\share\key", "D:key"] {
            assert_eq!(
                key_path_refusal_on(path, true),
                Some(KEY_FILE_NOT_LOCAL),
                "{path}"
            );
            assert_eq!(key_path_refusal_on(path, false), None, "{path}");
        }
        assert_eq!(key_path_refusal_on(r"C:\keys\id", true), None);
        assert_eq!(
            key_path_refusal(r"\\server\share\key"),
            cfg!(windows).then_some(KEY_FILE_NOT_LOCAL)
        );
        // Asked first: before the save looks at the file (or skips a share
        // path), and before the connect checks, audits or reads it.
        let body = |source: &'static str, signature: &str| -> &'static str {
            let start = source
                .find(signature)
                .unwrap_or_else(|| panic!("{signature}"));
            let rest = &source[start..];
            &rest[..rest.find("\n}\n").unwrap()]
        };
        let at = |text: &str, needle: &str| {
            text.find(needle)
                .unwrap_or_else(|| panic!("{needle} not found"))
        };
        let save = body(
            include_str!("../commands/server.rs"),
            "fn key_file_warning(path: &str)",
        );
        let asked = at(save, "key_path_refusal(path)");
        assert!(asked < at(save, "separator(start.next())"));
        assert!(asked < at(save, "std::fs::metadata(path)"));
        let connect = body(
            include_str!("../commands/terminal.rs"),
            "fn resolve_for_server(",
        );
        let asked = at(connect, "key_path_refusal(&p)");
        assert!(asked < at(connect, "path.is_file()"));
        assert!(asked < at(connect, "connect.pem_path_used"));
        assert!(asked < at(connect, "read_to_string(&p)"));
    }

    // ── The key exchange shown in the terminal ──────────────────────────────

    /// The fixture server's default preferences without any post-quantum
    /// key exchange: what a server too old for one offers.
    fn server_without_post_quantum_kex() -> Preferred {
        let classical: Vec<kex::Name> = Preferred::DEFAULT
            .kex
            .iter()
            .copied()
            .filter(|name| !POST_QUANTUM_KEX.contains(name))
            .collect();
        Preferred {
            kex: Cow::Owned(classical),
            ..Preferred::default()
        }
    }

    /// Connect to `server` the way a terminal session does and return the
    /// key exchange recorded for it.
    async fn recorded_kex(server: &FixtureServer) -> Option<String> {
        let t = test_db();
        let (prompt, _) = prompt(true, Duration::ZERO);
        let params = params(server.port, "password");
        let recorded = params.host_keys.negotiated_kex.clone();
        let session = open(&t.db, params, prompt).await;
        assert!(session.is_ok(), "{:?}", session.err());
        let kex = lock(&recorded).clone();
        kex
    }

    /// The line under "Connected to ..." for a key exchange.
    fn kex_line(kex: Option<&str>) -> String {
        let banner = connected_banner("127.0.0.1", 22, "fixture-user", "fixture", kex);
        banner.split("\r\n").nth(2).unwrap_or_default().to_string()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_default_server_agrees_to_the_hybrid_and_the_terminal_says_so() {
        let server = start_server(Behaviour::default()).await;
        let kex = recorded_kex(&server).await;
        assert_eq!(kex.as_deref(), Some("mlkem768x25519-sha256"));
        assert_eq!(
            kex_line(kex.as_deref()),
            "\x1b[2mKey exchange: mlkem768x25519-sha256 (post-quantum hybrid)\x1b[0m"
        );
    }

    /// `start_interactive` writes its banner through `connected_banner_for`,
    /// which reads the key exchange from the policy the handshake reported
    /// into: the line names what this connection negotiated.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_banner_after_the_handshake_carries_the_recorded_key_exchange() {
        let server = start_server(Behaviour::default()).await;
        let t = test_db();
        let (prompt, _) = prompt(true, Duration::ZERO);
        let params = params(server.port, "password");
        let host_keys = params.host_keys.clone();
        let session = open(&t.db, params, prompt).await;
        assert!(session.is_ok(), "{:?}", session.err());
        let banner = connected_banner_for(&host_keys, "127.0.0.1", 22, "fixture-user", "fixture");
        assert_eq!(
            banner.split("\r\n").nth(2),
            Some("\x1b[2mKey exchange: mlkem768x25519-sha256 (post-quantum hybrid)\x1b[0m")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_server_without_a_hybrid_gets_a_classical_kex_shown_as_not_post_quantum() {
        let server = start_server_preferring(
            Behaviour::default(),
            None,
            server_without_post_quantum_kex(),
        )
        .await;
        let kex = recorded_kex(&server).await;
        assert_eq!(kex.as_deref(), Some("curve25519-sha256"));
        assert_eq!(
            kex_line(kex.as_deref()),
            "\x1b[2mKey exchange: curve25519-sha256 - not post-quantum (no post-quantum method \
             in common with this server)\x1b[0m"
        );
    }

    /// A server whose only key exchange is `name`, beside the ext-info and
    /// strict-kex markers a server sends.
    fn server_offering_only(name: kex::Name) -> Preferred {
        Preferred {
            kex: Cow::Owned(vec![
                name,
                kex::EXTENSION_SUPPORT_AS_SERVER,
                kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
            ]),
            ..Preferred::default()
        }
    }

    /// The session agrees to `name` with a server that offers nothing else,
    /// and the terminal calls it a post-quantum hybrid.
    async fn agrees_to_the_only_hybrid_offered(name: kex::Name) {
        let server =
            start_server_preferring(Behaviour::default(), None, server_offering_only(name)).await;
        let kex = recorded_kex(&server).await;
        assert_eq!(kex.as_deref(), Some(name.as_ref()));
        assert_eq!(
            kex_line(kex.as_deref()),
            format!(
                "\x1b[2mKey exchange: {} (post-quantum hybrid)\x1b[0m",
                name.as_ref()
            )
        );
    }

    /// OpenSSH 8.5 to 9.8 know sntrup761 under its vendor name only, and no
    /// ML-KEM.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_server_with_only_the_openssh_name_of_sntrup761_gets_a_post_quantum_hybrid() {
        agrees_to_the_only_hybrid_offered(kex::SNTRUP761X25519_SHA512_OPENSSH).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_server_with_only_the_standard_name_of_sntrup761_gets_a_post_quantum_hybrid() {
        agrees_to_the_only_hybrid_offered(kex::SNTRUP761X25519_SHA512).await;
    }

    /// russh reports the key exchange only after the host key was accepted:
    /// a refused key leaves nothing recorded.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn no_key_exchange_is_recorded_when_the_host_key_is_refused() {
        let server = start_server(Behaviour::default()).await;
        let t = test_db();
        let (prompt, shown) = prompt(false, Duration::ZERO);
        let params = params(server.port, "password");
        let recorded = params.host_keys.negotiated_kex.clone();
        let err = open(&t.db, params, prompt).await.err().unwrap();
        assert_eq!(err, "Connection cancelled: host key not trusted.");
        assert_eq!(shown.lock().unwrap().len(), 1);
        assert_eq!(lock(&recorded).clone(), None);
    }

    /// A rekey records the key exchange again (the latest wins), and the
    /// connection still carries traffic afterwards.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_rekey_records_the_key_exchange_again_and_the_session_still_works() {
        let server = start_server(Behaviour::default()).await;
        let t = test_db();
        let (prompt, _) = prompt(true, Duration::ZERO);
        let params = params(server.port, "password");
        let recorded = params.host_keys.negotiated_kex.clone();
        let session = open(&t.db, params, prompt)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            lock(&recorded).clone().as_deref(),
            Some("mlkem768x25519-sha256")
        );
        // A stand-in the rekey must overwrite.
        *lock(&recorded) = Some("before-rekey".into());
        session.rekey_soon().await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while lock(&recorded).as_deref() == Some("before-rekey") && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            lock(&recorded).clone().as_deref(),
            Some("mlkem768x25519-sha256")
        );
        let channel = tokio::time::timeout(GUARD, session.channel_open_session())
            .await
            .expect("test guard: the channel open was not answered");
        assert!(channel.is_ok(), "{:?}", channel.err());
    }

    // ── PMXSpan host-key proposals (INTEGRATION-SPEC 2.1) ───────────────────

    mod proposals {
        use super::super::*;

        fn db() -> (Database, std::path::PathBuf) {
            let path =
                std::env::temp_dir().join(format!("sshspan-proposal-{}.db", uuid::Uuid::new_v4()));
            (Database::open_at(path.clone()).unwrap(), path)
        }

        fn key(b: u8) -> String {
            crate::handoff::tests::host_key(b)
        }

        fn policy(keys: Vec<String>, rotated_at: Option<i64>) -> HostKeyPolicy {
            HostKeyPolicy {
                proposal: Some(HostKeyProposal { keys, rotated_at }),
                ..Default::default()
            }
        }

        const HOST: &str = "10.0.1.5";

        fn check(
            db: &Database,
            presented: &str,
            policy: &HostKeyPolicy,
            trust: bool,
            rotate: bool,
        ) -> (
            Result<HostKeyVerdict, (HostKeyRefusal, Option<String>)>,
            usize,
            usize,
        ) {
            let (mut asked, mut rotations) = (0, 0);
            let out = verify_host_key(
                db,
                HOST,
                22,
                presented,
                policy,
                |_, _| {
                    asked += 1;
                    trust
                },
                |_, _, _| {
                    rotations += 1;
                    rotate
                },
            );
            (out, asked, rotations)
        }

        #[test]
        fn unknown_host_and_a_proposed_key_is_pinned_silently_as_pmxspan() {
            let (db, path) = db();
            let (out, asked, _) = check(
                &db,
                &key(1),
                &policy(vec![key(2), key(1)], None),
                false,
                false,
            );
            assert_eq!(out.unwrap(), HostKeyVerdict::VerifiedByProposal);
            assert_eq!(asked, 0, "no dialog");
            let pin = db
                .get_known_host(&known_host_key(HOST, 22))
                .unwrap()
                .unwrap();
            assert_eq!(pin.host_key, key(1));
            assert_eq!(pin.source, crate::handoff::PIN_SOURCE_PMXSPAN);
            // The pin is trusted on the next connect without a proposal.
            let (out, asked, _) = check(&db, &key(1), &HostKeyPolicy::default(), false, false);
            assert_eq!(out.unwrap(), HostKeyVerdict::Pinned);
            assert_eq!(asked, 0);
            let _ = std::fs::remove_file(path);
        }

        #[test]
        fn unknown_host_and_another_key_is_refused_with_both_fingerprints() {
            let (db, path) = db();
            let (out, asked, _) = check(&db, &key(3), &policy(vec![key(1)], None), true, false);
            let (why, detail) = out.unwrap_err();
            assert_eq!(why, HostKeyRefusal::ProposalMismatch);
            let detail = detail.unwrap();
            assert!(detail.starts_with(PROPOSAL_MISMATCH_PREFIX), "{detail}");
            assert!(
                detail.contains(&hostkey_fingerprint_display(&key(3))),
                "{detail}"
            );
            assert!(
                detail.contains(&hostkey_fingerprint_display(&key(1))),
                "{detail}"
            );
            assert_eq!(asked, 0, "the first-use dialog is a separate step");
            assert!(db
                .get_known_host(&known_host_key(HOST, 22))
                .unwrap()
                .is_none());
            // The explicit second step: proposals set aside, the normal dialog.
            let skip = HostKeyPolicy {
                skip_proposals: true,
                ..policy(vec![key(1)], None)
            };
            let (out, asked, _) = check(&db, &key(3), &skip, true, false);
            assert_eq!(out.unwrap(), HostKeyVerdict::TrustedByUser);
            assert_eq!(asked, 1);
            assert_eq!(
                db.get_known_host(&known_host_key(HOST, 22))
                    .unwrap()
                    .unwrap()
                    .source,
                "connection"
            );
            let _ = std::fs::remove_file(path);
        }

        #[test]
        fn known_host_with_a_claimed_rotation_to_a_proposed_key_asks_to_replace() {
            let (db, path) = db();
            let host = known_host_key(HOST, 22);
            db.add_known_host(&host, &key(1), "fp").unwrap();
            // Refused: the pin stays.
            let (out, _, rotations) = check(
                &db,
                &key(2),
                &policy(vec![key(2)], Some(1_762_600_000)),
                false,
                false,
            );
            assert_eq!(out.unwrap_err().0, HostKeyRefusal::Declined);
            assert_eq!(rotations, 1);
            assert_eq!(db.get_known_host(&host).unwrap().unwrap().host_key, key(1));
            // Accepted: the pin is replaced.
            let (out, _, _) = check(
                &db,
                &key(2),
                &policy(vec![key(2)], Some(1_762_600_000)),
                false,
                true,
            );
            assert_eq!(out.unwrap(), HostKeyVerdict::TrustedByUser);
            let pin = db.get_known_host(&host).unwrap().unwrap();
            assert_eq!(pin.host_key, key(2));
            assert_eq!(pin.source, crate::handoff::PIN_SOURCE_PMXSPAN);
            let _ = std::fs::remove_file(path);
        }

        #[test]
        fn known_host_and_a_changed_key_without_rotation_is_the_old_refusal() {
            let (db, path) = db();
            let host = known_host_key(HOST, 22);
            db.add_known_host(&host, &key(1), "fp").unwrap();
            for p in [
                policy(vec![key(2)], None),
                // A rotation claimed for a key that is not the presented one.
                policy(vec![key(5)], Some(1_762_600_000)),
                HostKeyPolicy::default(),
            ] {
                let (out, asked, rotations) = check(&db, &key(2), &p, true, true);
                assert_eq!(out.unwrap_err(), (HostKeyRefusal::Mismatch, None));
                assert_eq!((asked, rotations), (0, 0));
            }
            assert_eq!(db.get_known_host(&host).unwrap().unwrap().host_key, key(1));
            let _ = std::fs::remove_file(path);
        }

        #[test]
        fn stored_proposals_apply_and_are_settled_by_the_pin() {
            let (db, path) = db();
            let host = known_host_key(HOST, 22);
            db.replace_proposed_host_keys(&host, &[key(7)], None, "pmxspan")
                .unwrap();
            let (out, _, _) = check(&db, &key(7), &HostKeyPolicy::default(), false, false);
            assert_eq!(out.unwrap(), HostKeyVerdict::VerifiedByProposal);
            assert!(
                db.get_proposed_host_keys(&host).unwrap().is_none(),
                "settled"
            );
            let _ = std::fs::remove_file(path);
        }

        #[test]
        fn the_rotation_question_names_both_fingerprints_and_the_time() {
            let text = rotation_message("evil\u{202E}host", 22, "SHA256:old", "SHA256:new", 0);
            assert!(text.contains("SHA256:old") && text.contains("SHA256:new"));
            assert!(text.contains("1970-01-01 00:00 UTC"));
            assert!(!text.contains('\u{202E}'), "the host is spelled out");
        }
    }
}
