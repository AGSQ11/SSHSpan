//! A session for files: one SFTP channel of a connection.
//!
//! The protocol itself (packets, numbers of the requests, who gets which answer) is the work of
//! russh-sftp, by its [`RawSftpSession`]. Its own `SftpSession` is not used: that waits for each
//! block of a file before it asks for the next one, cannot send posix-rename, and cannot tell
//! whether its channel is still good for another transfer.

use std::collections::VecDeque;
use std::future::Future;
use std::io::{self, SeekFrom};
use std::pin::{pin, Pin};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll, Waker};
use std::time::{Duration, Instant};

use russh_sftp::client::error::Error;
use russh_sftp::client::rawsession::Limits;
use russh_sftp::client::{Config, RawSftpSession};
use russh_sftp::extensions::{HardlinkExtension, Statvfs};
use russh_sftp::protocol::{Data, FileAttributes, FileType, OpenFlags, Packet, Status, StatusCode};
use tokio::io::{AsyncRead, AsyncSeek, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch};

type Result<T> = std::result::Result<T, Error>;
type Answer<T> = Pin<Box<dyn Future<Output = Result<T>> + Send + Sync>>;

/// The most that one READ or WRITE carries, if the server names no other limit: what OpenSSH
/// takes.
pub(super) const BLOCK: u64 = 255 * 1024;
/// How many bytes of a file are on their way at once, and in how many READs or WRITEs. It is about
/// the window of a channel, here (russh) and in OpenSSH, so more would only wait elsewhere.
pub(super) const AHEAD: u64 = 8 * BLOCK;
const REQUESTS: u64 = 64;
/// A server that answers with less than it was asked for gets smaller READs, but not smaller than
/// this. Every server has to take that much.
const SMALL_BLOCK: u64 = 32 * 1024;
/// The first block goes alone. One more is on its way as long as the answers take at most twice as
/// long as the quickest one, or this much longer, and one less if not. So little waits on a slow
/// line, and the shell on the same connection stays usable.
const ALMOST: Duration = Duration::from_millis(150);
/// How long a request may take.
const PATIENCE: u64 = 10;
/// How long a channel that was given back waits for the next transfer.
const KEPT: Duration = Duration::from_secs(5);

pub struct SftpSession {
    channel: Arc<Channel>,
    /// Where [`SftpSession::keep`] puts it. What waits there does not have it: the queue would keep
    /// itself alive.
    back: Option<mpsc::UnboundedSender<SftpSession>>,
}

/// Give a channel to everyone who asks for one: one that a transfer has given back
/// ([`SftpSession::keep`]), or a new one from `open`. Those that are kept are closed when nobody
/// asks for a while ([`KEPT`]), and all with the session, which is when this is dropped.
pub async fn hand_out<F>(
    mut asked: mpsc::UnboundedReceiver<oneshot::Sender<anyhow::Result<SftpSession>>>,
    open: impl Fn() -> F,
) where
    F: Future<Output = anyhow::Result<SftpSession>>,
{
    let (back, mut kept) = mpsc::unbounded_channel::<SftpSession>();
    loop {
        let reply = match tokio::time::timeout(KEPT, asked.recv()).await {
            Ok(Some(reply)) => reply,
            Ok(None) => return,
            Err(_) => {
                while kept.try_recv().is_ok() {}
                continue;
            }
        };
        let is_open = |sftp: &SftpSession| !sftp.channel.has_ended();
        let good = std::iter::from_fn(|| kept.try_recv().ok()).find(is_open);
        let sftp = match good {
            Some(sftp) => Ok(sftp),
            None => open().await,
        };
        let back = Some(back.clone());
        let _ = reply.send(sftp.map(|sftp| SftpSession { back, ..sftp }));
    }
}

struct Channel {
    raw: RawSftpSession,
    /// In seconds, see [`PATIENCE`].
    patience: AtomicU64,
    /// A request had no answer in time, or one that makes no sense.
    doubtful: AtomicBool,
    /// Its other end goes when the server ends the channel ([`Watched`]). Nothing is sent.
    ended: watch::Receiver<()>,
    most_read: u64,
    most_written: u64,
    offers_posix_rename: bool,
    offers_fsync: bool,
    offers_statvfs: bool,
}

impl Channel {
    fn has_ended(&self) -> bool {
        self.ended.has_changed().is_err()
    }

    /// The answer to `request`. When the channel ends before that, russh-sftp would go on waiting.
    async fn answer<T>(&self, request: impl Future<Output = Result<T>>) -> Result<T> {
        let mut ended = self.ended.clone();
        let answer = tokio::select! {
            biased;
            answer = request => answer,
            _ = ended.changed() => Err(Error::Timeout),
        };
        match answer {
            Ok(_) | Err(Error::Status(_)) => answer,
            Err(_) if self.has_ended() => {
                Err(Error::UnexpectedBehavior("connection closed".into()))
            }
            Err(_) => {
                self.doubtful.store(true, Ordering::Relaxed);
                answer
            }
        }
    }

    /// The answer to `request`, if it comes in time.
    async fn ask<T>(&self, request: impl Future<Output = Result<T>>) -> Result<T> {
        self.ask_for(self.patience(), request).await
    }

    fn patience(&self) -> Duration {
        Duration::from_secs(self.patience.load(Ordering::Relaxed))
    }

    /// The answer to `request`, if it comes within `patience`. With none, if it is there.
    async fn ask_for<T>(
        &self,
        patience: Duration,
        request: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let in_time = tokio::time::timeout(patience, request);
        self.answer(async { in_time.await.unwrap_or(Err(Error::Timeout)) })
            .await
    }

    /// Send a request now. Its answer can be waited for later, or not at all.
    fn send<T, F>(self: &Arc<Self>, request: impl FnOnce(Arc<Self>) -> F) -> Answer<T>
    where
        T: Send + Sync + 'static,
        F: Future<Output = Result<T>> + Send + Sync + 'static,
    {
        let (channel, request) = (self.clone(), request(self.clone()));
        let mut answer: Answer<T> = Box::pin(async move { channel.answer(request).await });
        // The first look at the answer sends the request, also when this task has done so much that
        // tokio wants others to go on first. The answer is never there yet, but the request can
        // fail at once.
        let now = &mut Context::from_waker(Waker::noop());
        match pin!(tokio::task::unconstrained(answer.as_mut())).poll(now) {
            Poll::Ready(failed) => Box::pin(std::future::ready(failed)),
            Poll::Pending => answer,
        }
    }
}

impl SftpSession {
    pub async fn new<S>(stream: S) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (open, ended) = watch::channel(());
        let stream = Watched {
            stream,
            open: Some(open),
            writer: None,
        };
        // How long an answer may take is for this file to say: a READ that is asked for ahead has
        // others before it.
        let config = Config {
            request_timeout_secs: u32::MAX.into(),
            ..Config::default()
        };
        let mut channel = Channel {
            raw: RawSftpSession::new_with_config(stream, config),
            patience: PATIENCE.into(),
            doubtful: false.into(),
            ended,
            most_read: BLOCK,
            most_written: BLOCK,
            offers_posix_rename: false,
            offers_fsync: false,
            offers_statvfs: false,
        };
        let offers = channel.ask(channel.raw.init()).await?.extensions;
        let offers = |name: &str, version: &str| offers.get(name).is_some_and(|v| v == version);
        if offers("limits@openssh.com", "1") {
            let limits = Limits::from(channel.ask(channel.raw.limits()).await?);
            // What it does not name follows from the longest packet.
            let longest = limits.packet_len.unwrap_or(u64::MAX);
            let fits = longest.saturating_sub(1024).clamp(1, BLOCK);
            channel.most_read = limits.read_len.map_or(fits, |most| most.min(BLOCK));
            channel.most_written = limits.write_len.map_or(fits, |most| most.min(BLOCK));
        }
        channel.offers_posix_rename = offers("posix-rename@openssh.com", "1");
        channel.offers_fsync = offers("fsync@openssh.com", "1");
        channel.offers_statvfs = offers("statvfs@openssh.com", "2");
        Ok(Self {
            channel: Arc::new(channel),
            back: None,
        })
    }

    /// The transfer is done, and another one can have the channel. Without this it is closed. So
    /// it is when anything is left open on it, or when an answer did not come in time: that one
    /// could still come.
    pub fn keep(mut self) {
        let is_free = Arc::strong_count(&self.channel) == 1;
        let doubtful = self.channel.doubtful.load(Ordering::Relaxed);
        if let Some(back) = self.back.take().filter(|_| is_free && !doubtful) {
            let _ = back.send(self);
        }
    }

    #[cfg(test)]
    pub async fn close(&self) -> Result<()> {
        self.channel.raw.close_session()
    }

    /// How long a request may take, in seconds.
    #[cfg(test)]
    pub fn set_timeout(&self, secs: u64) {
        self.channel.patience.store(secs, Ordering::Relaxed);
    }

    pub async fn open(&self, path: impl Into<String>) -> Result<File> {
        self.open_with_flags(path, OpenFlags::READ).await
    }

    #[cfg(test)]
    pub async fn create(&self, path: impl Into<String>) -> Result<File> {
        let flags = OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE;
        self.open_with_flags(path, flags).await
    }

    pub async fn open_with_flags(&self, path: impl Into<String>, flags: OpenFlags) -> Result<File> {
        self.open_with_flags_and_attributes(path, flags, FileAttributes::empty())
            .await
    }

    pub async fn open_with_flags_and_attributes(
        &self,
        path: impl Into<String>,
        flags: OpenFlags,
        attributes: FileAttributes,
    ) -> Result<File> {
        let opened = self.channel.raw.open(path, flags, attributes);
        let handle = self.channel.ask(opened).await?.handle;
        Ok(File::new(self.channel.clone(), handle))
    }

    /// Follows a link.
    pub async fn metadata(&self, path: impl Into<String>) -> Result<FileAttributes> {
        let stat = self.channel.raw.stat(path);
        Ok(self.channel.ask(stat).await?.attrs)
    }

    /// Of a link itself.
    pub async fn symlink_metadata(&self, path: impl Into<String>) -> Result<FileAttributes> {
        let lstat = self.channel.raw.lstat(path);
        Ok(self.channel.ask(lstat).await?.attrs)
    }

    pub async fn set_metadata(
        &self,
        path: impl Into<String>,
        attributes: FileAttributes,
    ) -> Result<()> {
        let setstat = self.channel.raw.setstat(path, attributes);
        self.channel.ask(setstat).await.map(drop)
    }

    pub async fn canonicalize(&self, path: impl Into<String>) -> Result<String> {
        let realpath = self.channel.raw.realpath(path);
        first_name(self.channel.ask(realpath).await?)
    }

    pub async fn read_link(&self, path: impl Into<String>) -> Result<String> {
        let readlink = self.channel.raw.readlink(path);
        first_name(self.channel.ask(readlink).await?)
    }

    pub async fn create_dir(&self, path: impl Into<String>) -> Result<()> {
        let mkdir = self.channel.raw.mkdir(path, FileAttributes::empty());
        self.channel.ask(mkdir).await.map(drop)
    }

    pub async fn remove_dir(&self, path: impl Into<String>) -> Result<()> {
        let rmdir = self.channel.raw.rmdir(path);
        self.channel.ask(rmdir).await.map(drop)
    }

    pub async fn remove_file(&self, path: impl Into<String>) -> Result<()> {
        let remove = self.channel.raw.remove(path);
        self.channel.ask(remove).await.map(drop)
    }

    /// [`SftpSession::remove_file`] for several files, see [`SftpSession::ask_all`].
    pub async fn remove_files(&self, paths: &[String]) -> Vec<Result<()>> {
        let remove = |channel: Arc<Channel>, path| async move { channel.raw.remove(path).await };
        let answers = self.ask_all(paths, remove).await.into_iter();
        answers.map(|answer| answer.map(drop)).collect()
    }

    /// [`SftpSession::symlink_metadata`] of several entries, see [`SftpSession::ask_all`].
    pub async fn symlink_metadata_of(&self, paths: &[String]) -> Vec<Result<FileAttributes>> {
        let lstat = |channel: Arc<Channel>, path| async move { channel.raw.lstat(path).await };
        let answers = self.ask_all(paths, lstat).await.into_iter();
        answers.map(|answer| Ok(answer?.attrs)).collect()
    }

    /// Send a request for each of `paths`, all at once. The answers are in the order of `paths`.
    /// After the first one that does not come in time nobody waits for another: what is there by
    /// then counts.
    async fn ask_all<T, F>(
        &self,
        paths: &[String],
        request: impl Fn(Arc<Channel>, String) -> F,
    ) -> Vec<Result<T>>
    where
        T: Send + Sync + 'static,
        F: Future<Output = Result<T>> + Send + Sync + 'static,
    {
        let send = |path: &String| self.channel.send(|channel| request(channel, path.clone()));
        let sent: Vec<_> = paths.iter().map(send).collect();
        let mut patience = self.channel.patience();
        let mut answers = Vec::new();
        for answer in sent {
            let answer = self.channel.ask_for(patience, answer).await;
            if !matches!(answer, Ok(_) | Err(Error::Status(_))) {
                patience = Duration::ZERO;
            }
            answers.push(answer);
        }
        answers
    }

    /// SFTP v3 says that it fails when `to` exists.
    pub async fn rename(&self, from: impl Into<String>, to: impl Into<String>) -> Result<()> {
        let rename = self.channel.raw.rename(from, to);
        self.channel.ask(rename).await.map(drop)
    }

    /// Give `from` the name `to` in one step, whatever has it. `Ok(false)`: the server does not
    /// offer that and was not asked. A link at `to` is replaced too, so the caller looks first.
    pub async fn posix_rename(&self, from: &str, to: &str) -> Result<bool> {
        if !self.channel.offers_posix_rename {
            return Ok(false);
        }
        // Two paths, like the request for a hard link.
        let paths = HardlinkExtension {
            oldpath: from.into(),
            newpath: to.into(),
        };
        let name = "posix-rename@openssh.com";
        let request = self.channel.raw.extended(name, paths.try_into()?);
        match self.channel.ask(request).await? {
            Packet::Status(status) if status.status_code == StatusCode::Ok => Ok(true),
            Packet::Status(status) => Err(Error::Status(status)),
            _ => Err(Error::UnexpectedPacket),
        }
    }

    /// The space on the disk of `path`. `None`: the server does not offer to say it.
    pub async fn fs_info(&self, path: impl Into<String>) -> Result<Option<Statvfs>> {
        if !self.channel.offers_statvfs {
            return Ok(None);
        }
        let statvfs = self.channel.raw.statvfs(path);
        self.channel.ask(statvfs).await.map(Some)
    }

    /// What is in a folder. The server is asked for more names twice at once, because the last
    /// answer only says that there are no more. Nobody waits for the CLOSE.
    pub async fn read_dir(&self, path: impl Into<String>) -> Result<std::vec::IntoIter<DirEntry>> {
        let opened = self.channel.raw.opendir(path);
        let handle = self.channel.ask(opened).await?.handle;
        let ask_for_more = || {
            let handle = handle.clone();
            self.channel
                .send(|channel| async move { channel.raw.readdir(handle).await })
        };
        let (mut entries, mut is_all) = (Vec::new(), false);
        while !is_all {
            for answer in [ask_for_more(), ask_for_more()] {
                match self.channel.ask(answer).await {
                    Ok(more) => entries.extend(more.files.into_iter().map(|file| DirEntry {
                        name: file.filename,
                        attributes: file.attrs,
                    })),
                    Err(_) if is_all => {}
                    Err(Error::Status(status)) if status.status_code == StatusCode::Eof => {
                        is_all = true
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        let close = |channel: Arc<Channel>| async move { channel.raw.close(handle).await };
        drop(self.channel.send(close));
        entries.retain(|entry| entry.name != "." && entry.name != "..");
        Ok(entries.into_iter())
    }

    #[cfg(test)]
    pub async fn read(&self, path: impl Into<String>) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        let mut file = self.open(path).await?;
        tokio::io::AsyncReadExt::read_to_end(&mut file, &mut bytes).await?;
        Ok(bytes)
    }
}

fn first_name(name: russh_sftp::protocol::Name) -> Result<String> {
    let first = name.files.into_iter().next();
    let first = first.ok_or_else(|| Error::UnexpectedBehavior("no file".into()))?;
    Ok(first.filename)
}

pub struct DirEntry {
    name: String,
    attributes: FileAttributes,
}

impl DirEntry {
    pub fn file_name(&self) -> String {
        self.name.clone()
    }

    pub fn file_type(&self) -> FileType {
        self.attributes.file_type()
    }

    pub fn metadata(&self) -> FileAttributes {
        self.attributes.clone()
    }
}

/// An open file. [`File::close`] waits for the answers to all its writes. When it is dropped it is
/// closed too, and nobody hears how that went.
pub struct File {
    channel: Arc<Channel>,
    handle: String,
    is_open: bool,
    /// Where the next byte is read or written.
    pos: u64,
    /// See [`File::read_ahead`].
    end: Option<u64>,
    /// In the order of their places in the file. There is no gap between them.
    reads: VecDeque<Read>,
    /// How long a READ is.
    block: u64,
    /// How many READs or WRITEs may be on their way ([`ALMOST`]).
    most: u64,
    /// The shortest time that one of them took.
    quickest: Duration,
    /// Where the next READ begins.
    next: u64,
    /// When an answer that is waited for now comes too late.
    late: Option<Pin<Box<tokio::time::Sleep>>>,
    /// A block that has come, and how much of it was handed over.
    data: Vec<u8>,
    used: usize,
    writes: VecDeque<(Instant, Answer<Status>)>,
    /// The FSYNC or the CLOSE that comes after them.
    last: Option<Answer<Status>>,
}

struct Read {
    at: u64,
    len: u64,
    sent: Instant,
    answer: Answer<Data>,
}

impl File {
    fn new(channel: Arc<Channel>, handle: String) -> Self {
        Self {
            block: channel.most_read,
            channel,
            handle,
            is_open: true,
            pos: 0,
            end: None,
            reads: VecDeque::new(),
            most: 1,
            quickest: Duration::MAX,
            next: 0,
            late: None,
            data: Vec::new(),
            used: 0,
            writes: VecDeque::new(),
            last: None,
        }
    }

    /// The file has `size` bytes: several of its blocks may be on their way at once, up to there.
    /// They are handed over in their order. Nothing is asked for beyond the end, because some
    /// servers answer that with a failure.
    pub fn read_ahead(&mut self, size: u64) {
        self.end = Some(size);
    }

    pub async fn metadata(&self) -> Result<FileAttributes> {
        let fstat = self.channel.raw.fstat(self.handle.as_str());
        Ok(self.channel.ask(fstat).await?.attrs)
    }

    pub async fn set_metadata(&self, attributes: FileAttributes) -> Result<()> {
        let raw = &self.channel.raw;
        let fsetstat = raw.fsetstat(self.handle.as_str(), attributes);
        self.channel.ask(fsetstat).await.map(drop)
    }

    pub async fn close(mut self) -> io::Result<()> {
        tokio::io::AsyncWriteExt::shutdown(&mut self).await
    }

    fn move_to(&mut self, pos: u64) {
        (self.pos, self.next) = (pos, pos);
        (self.data, self.used, self.late) = (Vec::new(), 0, None);
        self.reads.clear();
    }

    fn send_read(&self, at: u64, len: u64) -> Read {
        let handle = self.handle.clone();
        let read =
            |channel: Arc<Channel>| async move { channel.raw.read(handle, at, len as u32).await };
        Read {
            at,
            len,
            sent: Instant::now(),
            answer: self.channel.send(read),
        }
    }

    /// The next block of the file, not longer than `room` if its end is not known. An empty one:
    /// it has ended.
    fn poll_block(&mut self, cx: &mut Context<'_>, room: usize) -> Poll<Result<Vec<u8>>> {
        let most = if self.end.is_some() { self.most } else { 1 };
        while (self.reads.len() as u64) < most {
            let left = match self.end {
                Some(end) => end.saturating_sub(self.next),
                None => room as u64,
            };
            let len = left.min(self.block);
            if len == 0 {
                break;
            }
            self.reads.push_back(self.send_read(self.next, len));
            self.next += len;
        }
        let Some(first) = self.reads.front_mut() else {
            return Poll::Ready(Ok(Vec::new()));
        };
        let answer = ready!(in_time(
            &mut first.answer,
            &mut self.late,
            &self.channel,
            cx
        ));
        let Read { at, len, sent, .. } = self.reads.pop_front().expect("it was there");
        let data = match answer {
            Ok(Data { data, .. }) if data.len() as u64 > len => {
                Err(Error::UnexpectedBehavior("more data than asked for".into()))
            }
            Ok(Data { data, .. }) => Ok(data),
            Err(Error::Status(status)) if status.status_code == StatusCode::Eof => Ok(Vec::new()),
            Err(e) => Err(e),
        };
        let got = data.as_ref().map_or(0, Vec::len) as u64;
        if got == 0 || self.end.is_none() {
            // Whatever is asked for next begins after the last byte that has come.
            self.reads.clear();
            self.next = at + got;
        } else if got < len {
            self.reads.push_front(self.send_read(at + got, len - got));
            self.block = self.block.min(got.max(SMALL_BLOCK));
        }
        // An upload that goes on has read short ones before. No whole block is as quick.
        if self.end.is_some() {
            self.pace(sent.elapsed(), self.block);
        }
        Poll::Ready(data)
    }

    /// Whether more or fewer requests for a `block` go out, after one of them `took` so long.
    fn pace(&mut self, took: Duration, block: u64) {
        self.quickest = self.quickest.min(took);
        self.most = match took <= self.quickest + ALMOST.max(self.quickest) {
            true => (self.most + 1).min((AHEAD / block).clamp(1, REQUESTS)),
            false => (self.most - 1).max(1),
        };
    }

    /// The answers to the writes, until fewer than `fewer` are left.
    fn poll_writes(&mut self, cx: &mut Context<'_>, fewer: usize) -> Poll<io::Result<()>> {
        while self.writes.len() >= fewer {
            let Some((sent, answer)) = self.writes.front_mut() else {
                break;
            };
            let (answer, took) = (ready!(answer.as_mut().poll(cx)), sent.elapsed());
            self.writes.pop_front();
            self.pace(took, self.channel.most_written);
            if let Err(e) = answer {
                return Poll::Ready(Err(io::Error::other(match e {
                    Error::Status(status) => status.error_message,
                    e => e.to_string(),
                })));
            }
        }
        Poll::Ready(Ok(()))
    }

    /// The answers to all writes, and then that to `last`.
    fn poll_last(
        &mut self,
        cx: &mut Context<'_>,
        last: impl FnOnce(&Self) -> Option<Answer<Status>>,
    ) -> Poll<io::Result<()>> {
        if self.last.is_none() {
            self.last = last(self);
        }
        if let Err(e) = ready!(self.poll_writes(cx, 0)) {
            self.last = None;
            return Poll::Ready(Err(e));
        }
        let Some(last) = &mut self.last else {
            return Poll::Ready(Ok(()));
        };
        let answer = ready!(in_time(last, &mut self.late, &self.channel, cx));
        self.last = None;
        Poll::Ready(
            answer
                .map(drop)
                .map_err(|e| io::Error::other(e.to_string())),
        )
    }
}

/// The answer, or an error when it is waited for longer than a request may take. The time before
/// that does not count: others can be on their way before it.
fn in_time<T>(
    answer: &mut Answer<T>,
    late: &mut Option<Pin<Box<tokio::time::Sleep>>>,
    channel: &Channel,
    cx: &mut Context<'_>,
) -> Poll<Result<T>> {
    let answer = match answer.as_mut().poll(cx) {
        Poll::Ready(answer) => answer,
        Poll::Pending => {
            let patience = Duration::from_secs(channel.patience.load(Ordering::Relaxed));
            let late = late.get_or_insert_with(|| Box::pin(tokio::time::sleep(patience)));
            ready!(late.as_mut().poll(cx));
            channel.doubtful.store(true, Ordering::Relaxed);
            Err(Error::Timeout)
        }
    };
    *late = None;
    Poll::Ready(answer)
}

impl Drop for File {
    fn drop(&mut self) {
        if self.is_open {
            let handle = std::mem::take(&mut self.handle);
            let close = |channel: Arc<Channel>| async move { channel.raw.close(handle).await };
            drop(self.channel.send(close));
        }
    }
}

impl AsyncRead for File {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let file = self.get_mut();
        if file.used == file.data.len() {
            let block = ready!(file.poll_block(cx, buf.remaining()));
            file.data = block.map_err(|e| io::Error::other(e.to_string()))?;
            file.used = 0;
        }
        let rest = &file.data[file.used..];
        let n = rest.len().min(buf.remaining());
        buf.put_slice(&rest[..n]);
        file.used += n;
        file.pos += n as u64;
        Poll::Ready(Ok(()))
    }
}

impl AsyncSeek for File {
    /// Not from the end: that would be a request.
    fn start_seek(self: Pin<&mut Self>, to: SeekFrom) -> io::Result<()> {
        let to = match to {
            SeekFrom::Start(to) => Some(to),
            SeekFrom::Current(by) => self.pos.checked_add_signed(by),
            SeekFrom::End(_) => None,
        };
        let to = to.ok_or(io::ErrorKind::InvalidInput)?;
        self.get_mut().move_to(to);
        Ok(())
    }

    fn poll_complete(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<u64>> {
        Poll::Ready(Ok(self.pos))
    }
}

impl AsyncWrite for File {
    /// Returns when the bytes are sent. The answers are waited for when too many are missing. That
    /// has no limit in time, because the line can be slow.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let file = self.get_mut();
        // Shorter READs can have come before, and more of them may be on their way than of these.
        let most = file.most.min(AHEAD / file.channel.most_written);
        ready!(file.poll_writes(cx, most as usize))?;
        let len = bytes.len().min(file.channel.most_written as usize);
        let (handle, at, data) = (file.handle.clone(), file.pos, bytes[..len].to_vec());
        let write =
            |channel: Arc<Channel>| async move { channel.raw.write(handle, at, data).await };
        let sent = file.channel.send(write);
        file.writes.push_back((Instant::now(), sent));
        file.move_to(at + len as u64);
        Poll::Ready(Ok(len))
    }

    /// All bytes are on the disk of the server, if it offers to say that. The question goes out
    /// behind the writes, and does not wait for their answers.
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_last(cx, |file| {
            let handle = file.handle.clone();
            let fsync = |channel: Arc<Channel>| async move { channel.raw.fsync(handle).await };
            let offered = file.channel.offers_fsync;
            offered.then(|| file.channel.send(fsync))
        })
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let file = self.get_mut();
        ready!(file.poll_writes(cx, 0))?;
        file.is_open = false;
        file.poll_last(cx, |file| {
            let handle = file.handle.clone();
            let close = |channel: Arc<Channel>| async move { channel.raw.close(handle).await };
            Some(file.channel.send(close))
        })
    }
}

/// The stream of a channel. When the server has ended it, everyone who waits hears of it: for an
/// answer ([`Channel::ended`]), and for room in the window, which russh would go on waiting for.
struct Watched<S> {
    stream: S,
    /// Until then.
    open: Option<watch::Sender<()>>,
    /// Who waits to write.
    writer: Option<Waker>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let read = ready!(Pin::new(&mut this.stream).poll_read(cx, buf));
        if read.is_err() || buf.filled().len() == before {
            this.open = None;
            if let Some(writer) = this.writer.take() {
                writer.wake();
            }
        }
        Poll::Ready(read)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.open.is_none() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        this.writer = Some(cx.waker().clone());
        Pin::new(&mut this.stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

    /// A server with one file that answers READs in a way that the protocol allows and the usual
    /// ones do not. It is not `testkit`, which answers one request after the other.
    #[derive(Clone, Default)]
    struct Odd {
        file: Arc<Vec<u8>>,
        /// So many READs wait for their answer before it gives one, if more can come, and then
        /// it takes any of them. 0: one after the other.
        holds: usize,
        /// The longest packet, READ and WRITE that it says it takes, and the most that it reads.
        limits: Option<[u64; 3]>,
        gives: usize,
        /// The connection ends when so much was sent.
        cut: Option<usize>,
        /// Before each block.
        takes: Duration,
        seed: u32,
        asked: Arc<Mutex<Asked>>,
    }

    #[derive(Default)]
    struct Asked {
        /// Where the READs begin and end.
        reads: Vec<(u64, u64)>,
        /// The most that waited for an answer at once.
        at_once: usize,
        /// How long the WRITEs are. They get no answer.
        writes: Vec<u64>,
        closed: bool,
    }

    impl Odd {
        fn random(&mut self, below: usize) -> usize {
            self.seed = self
                .seed
                .wrapping_mul(1_664_525)
                .wrapping_add(1_013_904_223);
            (self.seed >> 8) as usize % below.max(1)
        }

        /// The packets of the client, each without its length.
        fn requests(
            mut stream: impl AsyncRead + Unpin + Send + 'static,
        ) -> mpsc::UnboundedReceiver<Vec<u8>> {
            let (tx, rx) = mpsc::unbounded_channel();
            tokio::spawn(async move {
                while let Ok(len) = stream.read_u32().await {
                    let mut packet = vec![0; len as usize];
                    if stream.read_exact(&mut packet).await.is_err() || tx.send(packet).is_err() {
                        break;
                    }
                }
            });
            rx
        }

        async fn serve(mut self, stream: tokio::io::DuplexStream) {
            let (from_client, mut to_client) = tokio::io::split(stream);
            let mut requests = Self::requests(from_client);
            let mut waiting: Vec<([u8; 4], u64, u64)> = Vec::new();
            let mut sent = 0;
            loop {
                // Whoever waits for more gets no more after a moment.
                let moment = match waiting.len() {
                    0 => Duration::from_secs(60),
                    n if n < self.holds => Duration::from_millis(3),
                    _ => Duration::ZERO,
                };
                match tokio::time::timeout(moment, requests.recv()).await {
                    Ok(None) => return,
                    Ok(Some(packet)) => {
                        let (id, body) = (packet.get(1..5).unwrap(), &packet[5..]);
                        let answer: Vec<u8> = match packet[0] {
                            // INIT: the version, and what it offers
                            1 => {
                                let mut offers = vec![2, 0, 0, 0, 3];
                                if self.limits.is_some() {
                                    for text in ["limits@openssh.com", "1"] {
                                        offers.extend((text.len() as u32).to_be_bytes());
                                        offers.extend(text.as_bytes());
                                    }
                                }
                                offers
                            }
                            // OPEN: a handle of one letter
                            3 => [&[102], id, &[0, 0, 0, 1, b'h']].concat(),
                            // READ: the handle, the place, the length
                            5 => {
                                let at = u64::from_be_bytes(body[5..13].try_into().unwrap());
                                let len = u32::from_be_bytes(body[13..17].try_into().unwrap());
                                waiting.push((id.try_into().unwrap(), at, len.into()));
                                let mut asked = self.asked.lock().unwrap();
                                asked.reads.push((at, at + u64::from(len)));
                                asked.at_once = asked.at_once.max(waiting.len());
                                continue;
                            }
                            // WRITE: the handle, the place, the bytes with their length
                            6 => {
                                let len = body.len() as u64 - 17;
                                self.asked.lock().unwrap().writes.push(len);
                                continue;
                            }
                            // limits@openssh.com: these, and the open files
                            200 => {
                                let limits = self.limits.unwrap().map(u64::to_be_bytes);
                                [&[201], id, limits.as_flattened(), &[0; 8]].concat()
                            }
                            kind => {
                                self.asked.lock().unwrap().closed |= kind == 4;
                                [&[101], id, &[0; 12]].concat()
                            }
                        };
                        let len = (answer.len() as u32).to_be_bytes();
                        let _ = to_client.write_all(&[&len, &answer[..]].concat()).await;
                    }
                    Err(_) if waiting.is_empty() => return,
                    Err(_) => {
                        tokio::time::sleep(self.takes).await;
                        let which = match self.holds {
                            0 => 0,
                            _ => self.random(waiting.len()),
                        };
                        let (id, at, len) = waiting.remove(which);
                        let file = self.file.clone();
                        let rest = &file[(at as usize).min(file.len())..];
                        let mut n = rest.len().min(len as usize);
                        if self.gives > 0 {
                            n = n.min(1 + self.random(self.gives));
                        }
                        // An end that is crossed is a failure.
                        let answer = match n {
                            0 => [&[101], &id[..], &[0, 0, 0, 4], &[0; 8]].concat(),
                            n => {
                                let len = (n as u32).to_be_bytes();
                                [&[103], &id[..], &len, &rest[..n]].concat()
                            }
                        };
                        let len = (answer.len() as u32).to_be_bytes();
                        let mut packet = [&len, &answer[..]].concat();
                        sent += packet.len();
                        let over = self.cut.and_then(|cut| sent.checked_sub(cut));
                        packet.truncate(packet.len() - over.unwrap_or(0).min(packet.len()));
                        let _ = to_client.write_all(&packet).await;
                        if over.is_some() {
                            let _ = to_client.shutdown().await;
                            return;
                        }
                    }
                }
            }
        }

        async fn open(&self) -> (SftpSession, File) {
            let (near, far) = tokio::io::duplex(1 << 16);
            tokio::spawn(self.clone().serve(far));
            let sftp = SftpSession::new(near).await.unwrap();
            let file = sftp.open("/f").await.unwrap();
            (sftp, file)
        }
    }

    fn noise(seed: u32, len: usize) -> Vec<u8> {
        let byte = |i: u32| ((i ^ seed).wrapping_mul(2_654_435_761) >> 24) as u8;
        (0..len as u32).map(byte).collect()
    }

    /// Whatever a server answers, in whatever order, and wherever the line is cut: what has been
    /// handed over is the beginning of the file, without a gap. And nothing was asked for beyond
    /// its end.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_cut_download_is_a_true_beginning_of_the_file() {
        let (mut whole, mut parts) = (0, 0);
        for seed in 0..60 {
            let mut server = Odd {
                seed,
                ..Odd::default()
            };
            let most = [None, Some(4096), Some(100_000)][seed as usize % 3];
            server.limits = most.map(|most| [0, most, most]);
            let size = 1 + server.random(most.map_or(3 << 20, |most| 30 * most as usize));
            server.file = Arc::new(noise(seed, size));
            server.holds = 1 + server.random(9);
            server.gives = [0, 300_000, 40_000][seed as usize / 3 % 3];
            server.cut = (seed % 4 > 0).then(|| server.random(size));
            let (_sftp, mut file) = server.open().await;
            file.channel.patience.store(1, Ordering::Relaxed);
            file.read_ahead(size as u64);
            let mut got = Vec::new();
            let done = file.read_to_end(&mut got).await;
            assert!(got == server.file[..got.len()], "{seed}");
            assert_eq!(done.is_ok(), server.cut.is_none(), "{seed}: {done:?}");
            assert_eq!(done.is_ok(), got.len() == size, "{seed}");
            *(if done.is_ok() { &mut whole } else { &mut parts }) += 1;
            let asked = server.asked.lock().unwrap();
            assert!(asked.reads.iter().all(|(_, end)| *end <= size as u64));
        }
        assert!(whole >= 15 && parts >= 40, "{whole} {parts}");
    }

    /// Several blocks are on their way at once, but only of a file whose end is known. The server
    /// waits before each answer. The clock goes on only when nobody has anything to do, so that is
    /// not taken for a slow line.
    #[tokio::test(start_paused = true)]
    async fn only_a_file_with_a_known_end_is_read_ahead() {
        for (known, limits, at_once) in [
            (true, None, 8..=8),
            (true, Some([0, 4096, 4096]), 20..=REQUESTS as usize),
            (false, None, 1..=1),
        ] {
            let server = Odd {
                file: Arc::new(noise(1, 6 << 20)),
                holds: 100,
                limits,
                ..Odd::default()
            };
            let (_sftp, mut file) = server.open().await;
            if known {
                file.read_ahead(6 << 20);
            }
            let mut got = vec![0; 6 << 20];
            file.read_exact(&mut got).await.unwrap();
            assert!(got == *server.file);
            let most_at_once = server.asked.lock().unwrap().at_once;
            assert!(
                at_once.contains(&most_at_once),
                "{limits:?}: {most_at_once}"
            );
        }
    }

    /// After a seek the file goes on from there, whatever was on its way.
    #[tokio::test]
    async fn a_seek_leaves_what_was_asked_for() {
        let server = Odd {
            file: Arc::new(noise(2, 3 << 20)),
            holds: 5,
            ..Odd::default()
        };
        let (_sftp, mut file) = server.open().await;
        file.read_ahead(3 << 20);
        let mut got = vec![0; 1 << 20];
        for at in [1_500_000, 7, 2 << 20] {
            file.seek(SeekFrom::Start(at)).await.unwrap();
            file.read_exact(&mut got).await.unwrap();
            assert!(got == server.file[at as usize..][..1 << 20], "{at}");
            assert_eq!(file.stream_position().await.unwrap(), at + (1 << 20));
        }
    }

    /// A slow line has no more on its way than before. And a block that has others before it is
    /// not late as long as these come: each has the whole time.
    #[tokio::test]
    async fn a_slow_line_is_not_flooded_and_not_given_up() {
        let mut server = Odd {
            file: Arc::new(noise(3, 1 << 20)),
            takes: Duration::from_millis(300),
            ..Odd::default()
        };
        let (_sftp, mut file) = server.open().await;
        file.read_ahead(1 << 20);
        let mut got = vec![0; 1 << 20];
        file.read_exact(&mut got).await.unwrap();
        assert!(server.asked.lock().unwrap().at_once <= 3);

        server.takes = Duration::from_millis(400);
        server.asked = Arc::default();
        let (sftp, mut file) = server.open().await;
        sftp.set_timeout(1);
        file.read_ahead(1 << 20);
        file.most = 5;
        file.read_exact(&mut got).await.unwrap(); // the last one comes after two seconds
        assert!(got == *server.file);
        assert_eq!(server.asked.lock().unwrap().at_once, 5);
    }

    /// On a line with a long round trip, blocks that share it come later than the first one, by less
    /// than its time: it is not full yet. The short READs of an upload that goes on do not count.
    #[tokio::test]
    async fn a_long_round_trip_is_not_taken_for_a_full_line() {
        let server = Odd {
            file: Arc::new(noise(5, 1 << 16)),
            ..Odd::default()
        };
        let (_sftp, mut file) = server.open().await;
        file.read_exact(&mut vec![0; 1 << 16]).await.unwrap();
        for (took, most) in [(430, 2), (700, 3), (900, 2)] {
            file.pace(Duration::from_millis(took), BLOCK);
            assert_eq!(file.most, most, "after {took} ms");
        }
    }

    /// An upload goes on [`AHEAD`] bytes before the end of its partial file. No more may be on
    /// their way without an answer, also when it has just read the end back in short READs. And
    /// each fits into a packet of the server.
    #[tokio::test]
    async fn no_more_is_on_its_way_than_an_upload_goes_back() {
        for (limits, longest) in [
            (None, BLOCK),
            (Some([0, 1024, BLOCK]), BLOCK),
            (Some([BLOCK + 1024, 4096, BLOCK]), BLOCK),
            (Some([34_000, 0, 0]), 34_000 - 1024),
        ] {
            let server = Odd {
                file: Arc::new(noise(4, 1 << 16)),
                limits,
                ..Odd::default()
            };
            let (_sftp, mut file) = server.open().await;
            file.read_exact(&mut vec![0; 1 << 16]).await.unwrap();
            let bytes = vec![0; 4 * AHEAD as usize];
            let writes = tokio::time::timeout(Duration::from_millis(300), file.write_all(&bytes));
            assert!(writes.await.is_err(), "{limits:?}: nothing was answered");
            let sent = &server.asked.lock().unwrap().writes;
            let all: u64 = sent.iter().sum();
            assert!(all <= AHEAD, "{limits:?}: {all}");
            assert_eq!(sent.iter().max(), Some(&longest), "{limits:?}");
        }
    }

    /// The names of a folder can come in several answers. The server is asked twice at once, and
    /// nobody waits for the answer to the CLOSE.
    #[tokio::test]
    async fn a_folder_is_read_with_two_requests_at_once() {
        let (near, far) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            let (from_client, mut to_client) = tokio::io::split(far);
            let mut requests = Odd::requests(from_client);
            let name = |name| [&[0, 0, 0, 1, 0, 0, 0, 1, name], &[0; 8][..]].concat();
            let end = [&[0, 0, 0, 1], &[0; 8][..]].concat();
            // INIT, OPENDIR and READDIR. What stands in one line is answered when all of it is
            // there.
            for answers in [
                vec![(2, vec![])],
                vec![(102, vec![0, 0, 0, 1, b'h'])],
                vec![(104, name(b'a')), (104, name(b'.'))],
                vec![(104, name(b'b')), (101, end)],
            ] {
                let mut asked = Vec::new();
                for _ in &answers {
                    asked.push(requests.recv().await.unwrap());
                }
                for (request, (kind, rest)) in asked.iter().zip(answers) {
                    let answer = [&[kind], &request[1..5], &rest].concat();
                    to_client.write_u32(answer.len() as u32).await.unwrap();
                    to_client.write_all(&answer).await.unwrap();
                }
            }
            requests.recv().await.unwrap()[0]
        });
        let sftp = SftpSession::new(near).await.unwrap();
        let listed = tokio::time::timeout(Duration::from_secs(5), sftp.read_dir("/")).await;
        let listed = listed.expect("it waits for one answer").unwrap();
        let names: Vec<_> = listed.map(|entry| entry.file_name()).collect();
        assert_eq!(names, ["a", "b"]);
        assert_eq!(server.await.unwrap(), 4, "the CLOSE");
    }

    /// The server gets all requests before it answers one, and can answer the last one first. It
    /// does not answer all: what has come counts, and after the first wait there is no other.
    #[tokio::test]
    async fn several_files_are_deleted_at_once() {
        let (near, far) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            let (from_client, mut to_client) = tokio::io::split(far);
            let mut requests = Odd::requests(from_client);
            // INIT, then the REMOVEs: of "b" it says "permission denied", and of "-" nothing.
            for (kind, many) in [(2, 1), (101, 5)] {
                let mut asked = Vec::new();
                for _ in 0..many {
                    asked.push(requests.recv().await.unwrap());
                }
                for request in asked.iter().rev().filter(|r| r.last() != Some(&b'-')) {
                    let code = if request.last() == Some(&b'b') { 3 } else { 0 };
                    let rest: &[u8] = &[0, 0, 0, code, 0, 0, 0, 0, 0, 0, 0, 0];
                    let rest = if kind == 101 { rest } else { &[] };
                    let answer = [&[kind], &request[1..5], rest].concat();
                    to_client.write_u32(answer.len() as u32).await.unwrap();
                    to_client.write_all(&answer).await.unwrap();
                }
            }
            requests
        });
        let sftp = SftpSession::new(near).await.unwrap();
        sftp.set_timeout(1);
        let paths = ["/a", "/-", "/b", "/-", "/c"].map(String::from);
        let took = Instant::now();
        let answers = sftp.remove_files(&paths).await;
        assert!(took.elapsed() < Duration::from_millis(1900));
        let answers = answers.iter().map(|answer| match answer {
            Ok(()) => "gone",
            Err(Error::Status(_)) => "refused",
            Err(_) => "no answer",
        });
        let want = ["gone", "no answer", "refused", "no answer", "gone"];
        assert_eq!(answers.collect::<Vec<_>>(), want);
        server.await.unwrap();
    }

    /// A channel that waits for the next transfer does not keep the queue alive in which it waits. It
    /// can get there in the moment when the session ends, and nobody would close it then.
    #[tokio::test]
    async fn a_kept_channel_does_not_hold_its_queue() {
        let (mut sftp, file) = Odd::default().open().await;
        drop(file);
        let (back, mut kept) = mpsc::unbounded_channel();
        sftp.back = Some(back);
        sftp.keep();
        let _kept = kept.try_recv().expect("it is kept");
        assert_eq!(kept.sender_strong_count(), 0);
    }

    /// Whoever has done a lot has to let other tasks go on, and is told that nothing is ready. A
    /// file that is dropped then is closed all the same.
    #[tokio::test]
    async fn a_request_does_not_wait_for_other_tasks() {
        let server = Odd::default();
        let (_sftp, file) = server.open().await;
        while tokio::task::coop::has_budget_remaining() {
            tokio::task::coop::consume_budget().await;
        }
        drop(file);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(server.asked.lock().unwrap().closed);
    }

    /// The process of the server dies while a write waits for room in the window. Nobody makes any
    /// more then, but the upload hears of the end, and lets go of the channel.
    #[tokio::test]
    async fn an_upload_that_waits_for_room_hears_of_the_end() {
        // One pipe for each direction, so that one can end without the other.
        let (down, mut to_client) = tokio::io::duplex(1 << 16);
        let (up, mut from_client) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            // The answers to INIT and OPEN.
            for (kind, rest) in [(2, &[][..]), (102, &[0, 0, 0, 1, b'h'][..])] {
                let len = from_client.read_u32().await.unwrap();
                let mut packet = vec![0; len as usize];
                from_client.read_exact(&mut packet).await.unwrap();
                let answer = [&[kind], &packet[1..5], rest].concat();
                to_client.write_u32(answer.len() as u32).await.unwrap();
                to_client.write_all(&answer).await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            to_client.shutdown().await.unwrap();
            from_client
        });
        let sftp = SftpSession::new(tokio::io::join(down, up)).await.unwrap();
        let mut file = sftp.create("/f").await.unwrap();
        let guard = Duration::from_secs(5);
        let bytes = vec![0; AHEAD as usize];
        let written = tokio::time::timeout(guard, file.write_all(&bytes)).await;
        assert!(written.expect("it hears of the end").is_err());
        let mut from_client = server.await.unwrap();
        let mut rest = Vec::new();
        let read = tokio::time::timeout(guard, from_client.read_to_end(&mut rest)).await;
        read.expect("the channel is let go").unwrap();
        assert!(rest.len() <= 1 << 16, "{}: it went on writing", rest.len());
    }
}
