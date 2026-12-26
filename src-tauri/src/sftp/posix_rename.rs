//! posix-rename@openssh.com: one request that puts a file in the place of another one.
//!
//! The `SftpSession` of russh-sftp 2.4 cannot send it, nor say whether the server offers it.
//! It knows hardlink@openssh.com, which has the same form: two paths, and a status for an
//! answer. The app makes no hard links, so [`Names`] swaps the names: russh-sftp hears of hard
//! links when the server offers posix-rename, and its request for one goes out as posix-rename.
//!
//! russh-sftp 4 has `SftpSession::posix_rename`, with the same answers as [`replace`]. With
//! that version this file can go.

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use russh_sftp::client::{error::Error, SftpSession};
use russh_sftp::extensions::HARDLINK;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const POSIX_RENAME: &str = "posix-rename@openssh.com";
/// SSH_FXP_EXTENDED: a request that is known by its name.
const EXTENDED: u8 = 200;
/// The length, the type and the number of a packet (the version, in the first one).
const HEAD: usize = 9;
/// A first packet that says it is longer is no list of offers. It is not collected:
/// russh-sftp gets it as it comes.
const LONGEST: usize = 256 * 1024;

/// A session over `stream`. All those of the app come from here: in another one [`replace`]
/// would make a hard link.
pub(crate) async fn open<S>(stream: S) -> Result<SftpSession, Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    SftpSession::new(Names::new(stream)).await
}

/// Give `from` the name `to` in one step, whatever has it. `Ok(false)`: the server does not
/// offer that and was not asked. A link at `to` is replaced too, so the caller looks first.
pub(super) async fn replace(sftp: &SftpSession, from: &str, to: &str) -> Result<bool, Error> {
    sftp.hardlink(from, to).await
}

/// See the head of this file.
struct Names<S> {
    stream: S,
    /// The first packet of the server as far as it has come, and then what russh-sftp has
    /// still to read of it.
    first: Vec<u8>,
    first_has_come: bool,
    /// How much is still to come of the packet that russh-sftp writes. Only its start is
    /// looked at: the data of a file can look like a request.
    lacks: usize,
    /// What goes out in the place of that packet, and how much of it has gone.
    other: Vec<u8>,
    gone: usize,
}

impl<S> Names<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            first: Vec::new(),
            first_has_come: false,
            lacks: 0,
            other: Vec::new(),
            gone: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Names<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.first_has_come {
            let len = packet_len(&this.first).filter(|len| *len <= LONGEST);
            let missing = len.unwrap_or(4) - this.first.len();
            let mut chunk = [0; 1024];
            let mut chunk = ReadBuf::new(&mut chunk[..missing.min(1024)]);
            if missing > 0 {
                ready!(Pin::new(&mut this.stream).poll_read(cx, &mut chunk))?;
                this.first.extend_from_slice(chunk.filled());
            }
            // Nothing is missing, or nothing more comes.
            if chunk.filled().is_empty() {
                this.first_has_come = true;
                if let Some(offers) = with_our_name(&this.first) {
                    this.first = offers;
                }
            }
        }
        if this.first.is_empty() {
            return Pin::new(&mut this.stream).poll_read(cx, buf);
        }
        let n = this.first.len().min(buf.remaining());
        buf.put_slice(&this.first[..n]);
        this.first.drain(..n);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Names<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.lacks == 0 {
            // A new packet, which russh-sftp hands over as a whole.
            this.lacks = packet_len(buf).unwrap_or(buf.len());
            if this.lacks == buf.len() {
                this.other = with_the_name_it_has(buf).unwrap_or_default();
            }
        }
        while this.gone < this.other.len() {
            let rest = &this.other[this.gone..];
            match ready!(Pin::new(&mut this.stream).poll_write(cx, rest))? {
                0 => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                n => this.gone += n,
            }
        }
        let n = match this.gone {
            0 => ready!(Pin::new(&mut this.stream).poll_write(cx, buf))?,
            _ => buf.len(),
        };
        (this.other, this.gone) = (Vec::new(), 0);
        this.lacks = this.lacks.saturating_sub(n);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

/// The length of the packet or string that begins here, with the four bytes that say it.
fn packet_len(bytes: &[u8]) -> Option<usize> {
    let len = bytes.first_chunk::<4>()?;
    Some(4 + u32::from_be_bytes(*len) as usize)
}

/// Take a string off the front.
fn take<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (string, rest) = bytes.split_at_checked(packet_len(bytes)?)?;
    *bytes = rest;
    Some(&string[4..])
}

/// A packet with this head, in which the length is put right, these strings, and then `rest`.
fn packet(head: &[u8], strings: &[&[u8]], rest: &[u8]) -> Vec<u8> {
    let mut packet = head.to_vec();
    for string in strings {
        packet.extend((string.len() as u32).to_be_bytes());
        packet.extend(*string);
    }
    packet.extend(rest);
    let len = (packet.len() - 4) as u32;
    packet[..4].copy_from_slice(&len.to_be_bytes());
    packet
}

/// The first packet of a server, its list of offers, with the name that russh-sftp knows.
/// `None`: it is no such list, or not a whole one.
fn with_our_name(offers: &[u8]) -> Option<Vec<u8>> {
    let whole = packet_len(offers)? == offers.len();
    let (head, mut rest) = offers.split_at_checked(HEAD).filter(|_| whole)?;
    let mut strings = Vec::new();
    while !rest.is_empty() {
        let (name, version) = (take(&mut rest)?, take(&mut rest)?);
        if name == POSIX_RENAME.as_bytes() {
            strings.extend([HARDLINK.as_bytes(), version]);
        } else if name != HARDLINK.as_bytes() {
            strings.extend([name, version]);
        }
    }
    Some(packet(head, &strings, &[]))
}

/// A request for a hard link as one for posix-rename. `None`: it is another packet.
fn with_the_name_it_has(request: &[u8]) -> Option<Vec<u8>> {
    let (head, mut rest) = request.split_at_checked(HEAD)?;
    let ours = head[4] == EXTENDED && take(&mut rest)? == HARDLINK.as_bytes();
    ours.then(|| packet(head, &[POSIX_RENAME.as_bytes()], rest))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::sftp::testkit;
    use tokio::io::AsyncWriteExt;

    /// Every packet gets through in small pieces, also a file full of requests for hard links.
    /// Only a request itself is changed, and a server never hears of a hard link.
    #[tokio::test]
    async fn only_the_request_itself_gets_another_name() {
        let (_, fx) = testkit::serve().await;
        let link = packet(
            &[0, 0, 0, 0, EXTENDED, 0, 0, 0, 1],
            &[HARDLINK.as_bytes()],
            b"",
        );
        assert!(with_the_name_it_has(&link).is_some());
        let content = link.repeat(200);
        for (offered, size) in [(true, 3), (true, 1 << 16), (false, 3)] {
            fx.knobs.lock().unwrap().posix_rename = offered;
            fx.knobs.lock().unwrap().ops.clear();
            fx.write("/a", b"old");
            let (near, far) = tokio::io::duplex(size);
            testkit::answer(&fx, far).await;
            let sftp = open(near).await.unwrap();
            let mut file = sftp.create("/a.part").await.unwrap();
            file.write_all(&content).await.unwrap();
            file.close().await.unwrap();
            assert_eq!(replace(&sftp, "/a.part", "/a").await.unwrap(), offered);
            let new = if offered { "/a" } else { "/a.part" };
            assert!(sftp.read(new).await.unwrap() == content, "{offered} {size}");
            let ops = fx.ops();
            assert!(!ops.iter().any(|op| op.contains("hardlink")), "{ops:?}");
            let ours = ops.iter().filter(|op| *op == "posix-rename /a.part /a");
            assert_eq!(ours.count(), usize::from(offered));
        }
    }

    /// What is no list of a server's offers stays as it is.
    #[test]
    fn a_broken_packet_is_left_alone() {
        let offers: &[&[u8]] = &[
            b"x@y",
            b"1",
            POSIX_RENAME.as_bytes(),
            b"1",
            HARDLINK.as_bytes(),
        ];
        let whole = packet(
            &[0, 0, 0, 0, 2, 0, 0, 0, 3],
            &[offers, &[b"1"]].concat(),
            b"",
        );
        let ours = with_our_name(&whole).unwrap();
        let same: &[&[u8]] = &[b"x@y", b"1", HARDLINK.as_bytes(), b"1"];
        assert_eq!(ours, packet(&whole[..HEAD], same, b""));
        assert_eq!(with_our_name(&packet(&whole[..HEAD], offers, b"")), None);
        for end in 0..whole.len() {
            assert!(with_the_name_it_has(&whole[..end]).is_none());
        }
        assert_eq!(with_our_name(b"nonsense"), None);
    }

    /// The first packet can end too early, and the text of a login script is a packet of a
    /// gigabyte. russh-sftp gets both as they come.
    #[tokio::test]
    async fn a_first_packet_is_not_waited_for_in_vain() {
        use tokio::io::AsyncReadExt;
        let offers: &[&[u8]] = &[POSIX_RENAME.as_bytes(), b"1"];
        let whole = packet(&[0, 0, 0, 0, 2, 0, 0, 0, 3], offers, b"");
        for end in 0..whole.len() {
            let mut got = Vec::new();
            let mut names = Names::new(&whole[..end]);
            names.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, whole[..end]);
        }
        let text = b"Welcome to this server\n";
        let (near, mut far) = tokio::io::duplex(1024);
        far.write_all(text).await.unwrap();
        let mut got = vec![0; text.len()];
        let mut names = Names::new(near);
        let soon = std::time::Duration::from_secs(5);
        let read = tokio::time::timeout(soon, names.read_exact(&mut got)).await;
        read.expect("it waits for the rest").unwrap();
        assert_eq!(got, text);
    }

    /// Without [`Names`] in between [`replace`] would make a hard link. Every source file is
    /// read.
    #[test]
    fn every_session_is_opened_here() {
        const NEW: &str = "SftpSession::new";
        let mut opens = Vec::new();
        let mut dirs = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else if std::fs::read_to_string(&path).is_ok_and(|code| code.contains(NEW)) {
                    opens.push(path);
                }
            }
        }
        assert_eq!(opens.len(), 1, "{opens:?}");
        assert!(opens[0].ends_with("sftp/posix_rename.rs"));
    }
}
