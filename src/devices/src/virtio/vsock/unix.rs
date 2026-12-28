use super::{
    defs::{self, uapi},
    proxy::{ProxyRemoval, RecvPkt},
};

use nix::errno::Errno;
use nix::fcntl::{fcntl, FcntlArg, OFlag};
use nix::sys::socket::{
    accept, bind, connect, listen, recv, send, shutdown, socket, AddressFamily, Backlog, MsgFlags,
    Shutdown, SockFlag, SockType, UnixAddr,
};
use std::collections::{HashMap, VecDeque};
use std::num::Wrapping;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
use super::super::linux_errno::linux_errno_raw;
use super::super::Queue as VirtQueue;
use super::muxer::{push_packet, MuxerRx};
use super::muxer_rxq::MuxerRxQ;
use super::packet::{TsiAcceptReq, TsiConnectReq, TsiListenReq, TsiSendtoAddr, VsockPacket};
use super::proxy::{Checked, NewProxyType, Proxy, ProxyError, ProxyStatus, ProxyUpdate};
use utils::epoll::EventSet;

use vm_memory::GuestMemoryMmap;

const SHUTDOWN_MASK: u32 = uapi::VSOCK_FLAGS_SHUTDOWN_RCV | uapi::VSOCK_FLAGS_SHUTDOWN_SEND;

/// What the guest sent and the host socket has not taken yet. Whoever reads that
/// socket may stop for as long as it likes, so a write never waits for it: that
/// would hold up the event loop, and with it every other connection. The guest gets
/// its credit back only as the bytes are taken, which bounds what is kept here. All
/// connections together keep at most [`MAX_WAITING`]: beyond it one that is stuck
/// is ended ([`most_stuck`]).
struct Pending {
    bytes: VecDeque<u8>,
    /// What all of them keep.
    all: &'static AtomicUsize,
}

/// The most that waits for all the readers of the VM.
const MAX_WAITING: usize = 256 * 1024 * 1024;
static WAITING: AtomicUsize = AtomicUsize::new(0);

/// How often, once a second, a guest is asked for that sends to a host that is gone and
/// reads nothing of what that wrote, until it is told by a reset. What the host wrote
/// goes with it, so one that only reads late, or was suspended, is not told.
const UNREAD: u32 = 45;

/// A reader that has taken nothing for so long is stuck, not slow.
const STUCK: Duration = Duration::from_secs(3);

/// The connection to end when too much waits: of those whose reader is stuck the one
/// that holds most, else the one whose reader has taken nothing for longest.
pub(super) fn most_stuck(
    proxies: &HashMap<u64, Mutex<Box<dyn Proxy>>>,
    now: Instant,
) -> Option<u64> {
    let all = proxies.iter().filter_map(|(id, proxy)| {
        let (since, holds) = proxy.lock().unwrap().stuck()?;
        Some((*id, now.saturating_duration_since(since), holds))
    });
    let one = all.max_by_key(|(_, stuck, holds)| match *stuck >= STUCK {
        true => (true, *holds, *stuck),
        false => (false, 0, *stuck),
    });
    one.map(|(id, _, _)| id)
}

/// Whether more waits than [`MAX_WAITING`].
pub(super) fn too_much_waits() -> bool {
    WAITING.load(Ordering::Relaxed) > MAX_WAITING
}

/// Before the VM ends, which a guest does behind its last output: let the hosts'
/// readers take what waits for them: for as long as they do, but not for ever.
pub(super) fn wait_for_readers() {
    wait_until_taken(&WAITING, Duration::from_secs(2), Duration::from_secs(10));
}

fn wait_until_taken(all: &AtomicUsize, patience: Duration, limit: Duration) {
    let began = Instant::now();
    let (mut left, mut since) = (all.load(Ordering::Relaxed), began);
    while left > 0 && since.elapsed() < patience && began.elapsed() < limit {
        std::thread::sleep(Duration::from_millis(2));
        let now = all.load(Ordering::Relaxed);
        if now != left {
            (left, since) = (now, Instant::now());
        }
    }
}

impl Default for Pending {
    fn default() -> Self {
        Self {
            bytes: VecDeque::new(),
            all: &WAITING,
        }
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.all.fetch_sub(self.bytes.len(), Ordering::Relaxed);
    }
}

impl Pending {
    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Write `data` behind what is kept. Returns how much of it the socket took.
    fn write(&mut self, fd: RawFd, data: &[u8]) -> Result<usize, Errno> {
        let taken = match self.is_empty() {
            true => send_some(fd, data)?,
            false => 0,
        };
        let rest = &data[taken..];
        if self.bytes.len() + rest.len() > defs::CONN_TX_BUF_SIZE {
            // The guest sends more than its credit allows.
            return Err(Errno::ENOBUFS);
        }
        self.all.fetch_add(rest.len(), Ordering::Relaxed);
        self.bytes.extend(rest);
        Ok(taken)
    }

    /// Write on what is kept. Returns how much of it the socket took.
    fn flush(&mut self, fd: RawFd) -> Result<usize, Errno> {
        let mut taken = 0;
        while !self.is_empty() {
            let n = send_some(fd, self.bytes.as_slices().0)?;
            if n == 0 {
                return Ok(taken);
            }
            self.bytes.drain(..n);
            self.all.fetch_sub(n, Ordering::Relaxed);
            taken += n;
        }
        // Give the memory back.
        self.bytes = VecDeque::new();
        Ok(taken)
    }
}

/// Write what `fd`, which is non-blocking, takes now: that can be nothing.
fn send_some(fd: RawFd, data: &[u8]) -> Result<usize, Errno> {
    #[cfg(target_os = "macos")]
    let flags = MsgFlags::empty();
    #[cfg(target_os = "linux")]
    let flags = MsgFlags::MSG_NOSIGNAL;

    if data.is_empty() {
        return Ok(0);
    }
    loop {
        match send(fd, data, flags) {
            Err(Errno::EINTR) => {}
            Err(Errno::EAGAIN) => return Ok(0),
            sent => return sent,
        }
    }
}

/// What happened while bytes of the guest were [`Pending`]: acted on after them.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Then {
    GoOn,
    /// The guest shut its side down.
    Shutdown,
    /// The guest reset the connection. (It is `Closed` at once.)
    Release,
    /// The host's peer writes no more, and may still read.
    HostDone,
}

pub struct UnixProxy {
    id: u64,
    cid: u64,
    fd: OwnedFd,
    pub status: ProxyStatus,
    mem: GuestMemoryMmap,
    queue: Arc<Mutex<VirtQueue>>,
    rxq: Arc<Mutex<MuxerRxQ>>,
    path: PathBuf,
    peer_port: u32,
    local_port: u32,
    control_port: u32,
    peer_shutdown: u32,
    peer_fwd_cnt: Wrapping<u32>,
    peer_buf_alloc: u32,
    pending: Pending,
    then: Then,
    /// Since when nothing of what waits was taken.
    stuck: Instant,
    /// The host's peer is gone. What it wrote before is still read for the guest, and
    /// what the guest sends goes nowhere until it learns of it.
    host_left: bool,
    /// The guest has sent something since then, and since it was last asked for.
    sent_in_vain: bool,
    /// How often it was asked for since the guest read something of the host's.
    unread: u32,
    /// Bytes of the guest that the host socket took.
    tx_cnt: Wrapping<u32>,
    last_tx_cnt_sent: Wrapping<u32>,
    push_cnt: Wrapping<u32>,
    rx_cnt: Wrapping<u32>,
}

/// Reads and writes of a proxy never wait. (`MSG_DONTWAIT` is not enough: macOS
/// ignores it in `send`.)
fn set_nonblocking(fd: &OwnedFd, id: u64) {
    match fcntl(fd, FcntlArg::F_GETFL) {
        Ok(flags) => match OFlag::from_bits(flags) {
            Some(flags) => {
                if let Err(e) = fcntl(fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK)) {
                    warn!("error switching to non-blocking: id={id}, err={e}");
                }
            }
            None => error!("invalid fd flags id={id}"),
        },
        Err(e) => error!("couldn't obtain fd flags id={id}, err={e}"),
    };
}

fn proxy_fd_create(id: u64) -> Result<OwnedFd, ProxyError> {
    let fd = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::empty(),
        None,
    )
    .map_err(ProxyError::CreatingSocket)?;

    set_nonblocking(&fd, id);

    #[cfg(target_os = "macos")]
    {
        // nix doesn't provide an abstraction for SO_NOSIGPIPE, fall back to libc.
        let option_value: libc::c_int = 1;
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                &option_value as *const _ as *const libc::c_void,
                std::mem::size_of_val(&option_value) as libc::socklen_t,
            )
        };
    }

    Ok(fd)
}

impl UnixProxy {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: u64,
        cid: u64,
        local_port: u32,
        control_port: u32,
        mem: GuestMemoryMmap,
        queue: Arc<Mutex<VirtQueue>>,
        rxq: Arc<Mutex<MuxerRxQ>>,
        path: PathBuf,
    ) -> Result<Self, ProxyError> {
        let fd = proxy_fd_create(id)?;

        Ok(UnixProxy {
            id,
            cid,
            local_port,
            peer_port: 0,
            control_port,
            peer_shutdown: 0,
            fd,
            status: ProxyStatus::Idle,
            mem,
            queue,
            rxq,
            peer_buf_alloc: 0,
            peer_fwd_cnt: Wrapping(0),
            path,
            pending: Pending::default(),
            then: Then::GoOn,
            stuck: Instant::now(),
            host_left: false,
            sent_in_vain: false,
            unread: 0,
            tx_cnt: Wrapping(0),
            last_tx_cnt_sent: Wrapping(0),
            push_cnt: Wrapping(0),
            rx_cnt: Wrapping(0),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_reverse(
        id: u64,
        cid: u64,
        local_port: u32,
        peer_port: u32,
        fd: OwnedFd,
        mem: GuestMemoryMmap,
        queue: Arc<Mutex<VirtQueue>>,
        rxq: Arc<Mutex<MuxerRxQ>>,
    ) -> Self {
        debug!("new_reverse: id={id} local_port={local_port} peer_port={peer_port}");
        set_nonblocking(&fd, id);
        UnixProxy {
            id,
            cid,
            local_port,
            peer_port,
            control_port: 0,
            peer_shutdown: 0,
            fd,
            status: ProxyStatus::ReverseInit,
            mem,
            queue,
            rxq,
            rx_cnt: Wrapping(0),
            pending: Pending::default(),
            then: Then::GoOn,
            stuck: Instant::now(),
            host_left: false,
            sent_in_vain: false,
            unread: 0,
            tx_cnt: Wrapping(0),
            last_tx_cnt_sent: Wrapping(0),
            peer_buf_alloc: 0,
            peer_fwd_cnt: Wrapping(0),
            push_cnt: Wrapping(0),
            path: Default::default(),
        }
    }

    fn switch_to_connected(&mut self) {
        // (The socket stays non-blocking.)
        self.status = ProxyStatus::Connected;
    }

    /// Behind a shutdown of that side the host socket always says that it has ended,
    /// which is not the host's end.
    fn guest_reads(&self) -> bool {
        self.peer_shutdown & uapi::VSOCK_FLAGS_SHUTDOWN_RCV == 0
    }

    /// What to wait for on the host socket.
    fn events(&self) -> EventSet {
        let mut events = EventSet::empty();
        if self.status == ProxyStatus::Connected
            && self.then != Then::HostDone
            && self.guest_reads()
        {
            events |= EventSet::IN;
        }
        if !self.pending.is_empty() {
            events |= EventSet::OUT;
        } else if !self.host_left
            && (self.status == ProxyStatus::WaitingCreditUpdate
                || self.status == ProxyStatus::Connected && !self.guest_reads())
        {
            // Only for the hang-up of a host that leaves.
            events |= EventSet::OUT | EventSet::EDGE_TRIGGERED;
        }
        events
    }

    fn poll(&self) -> Option<(u64, RawFd, EventSet)> {
        Some((self.id, self.fd.as_raw_fd(), self.events()))
    }

    /// The guest's buffer, and what it has read of the host's: in every packet of it.
    fn credit_told(&mut self, buf_alloc: u32, fwd_cnt: u32) -> ProxyUpdate {
        self.peer_buf_alloc = buf_alloc;
        // Only forwards: an older packet may be looked at later.
        let read = Wrapping(fwd_cnt) - self.peer_fwd_cnt;
        if read.0 != 0 && read.0 <= u32::MAX / 2 {
            self.peer_fwd_cnt = Wrapping(fwd_cnt);
            self.unread = 0;
        }

        // It answers a request at once, also when it has read nothing. To ask again then
        // would go on without pause; it says so by itself once it has read.
        if self.status != ProxyStatus::WaitingCreditUpdate || self.peer_avail_credit() == 0 {
            return ProxyUpdate::default();
        }
        self.status = ProxyStatus::Connected;
        ProxyUpdate {
            polling: self.poll(),
            ..Default::default()
        }
    }

    /// Count `taken` more bytes that the host socket took, and give the guest their
    /// credit back once it is worth a packet.
    fn give_credit(&mut self, taken: usize, update: &mut ProxyUpdate) {
        self.tx_cnt += Wrapping(taken as u32);
        if taken > 0 {
            self.stuck = Instant::now();
        }
        // (The guest waits once it has used up our window, whatever its own is.)
        let window = self.peer_buf_alloc.min(defs::CONN_TX_BUF_SIZE as u32);
        // (One that the guest was told is over needs none.)
        if taken == 0
            || self.status == ProxyStatus::Closed
            || (self.tx_cnt - self.last_tx_cnt_sent).0 < window / 2
        {
            return;
        }
        debug!(
            "sending credit update: id={}, tx_cnt={}, last_tx_cnt={}",
            self.id, self.tx_cnt, self.last_tx_cnt_sent
        );
        self.last_tx_cnt_sent = self.tx_cnt;
        let rx = MuxerRx::CreditUpdate {
            local_port: self.local_port,
            peer_port: self.peer_port,
            fwd_cnt: self.tx_cnt.0,
        };
        push_packet(self.cid, rx, &self.rxq, &self.queue, &self.mem);
        update.signal_queue = true;
    }

    /// The connection is over at once: tell the guest, which would wait for credit
    /// that never comes.
    fn end(&mut self, why: Errno) -> ProxyUpdate {
        debug!("ending proxy: id={}, err={why}", self.id);
        if self.status != ProxyStatus::Closed {
            self.push_reset();
        }
        self.status = ProxyStatus::Closed;
        self.then = Then::GoOn;
        self.pending = Pending::default();
        let mut update = self.removal();
        update.polling = self.poll();
        update.signal_queue = true;
        update
    }

    /// The host's peer takes nothing any more. What it wrote before it left is still
    /// read: the reset would come before it.
    fn host_leaves(&mut self, why: Errno) -> ProxyUpdate {
        let open = matches!(
            self.status,
            ProxyStatus::Connected | ProxyStatus::WaitingCreditUpdate
        );
        if !open || !self.guest_reads() || self.then == Then::HostDone {
            return self.end(why);
        }
        self.host_left = true;
        self.unread = 0;
        self.then = Then::GoOn;
        let dropped = std::mem::take(&mut self.pending).bytes.len();
        let mut update = ProxyUpdate::default();
        self.give_credit(dropped, &mut update);
        update.polling = self.poll();
        // The guest is told once it has read the rest, or sends and does not read it.
        update.check_later = true;
        update
    }

    /// Send what the guest sent. Returns how much of it the host socket took at once.
    fn send_on(&mut self, buf: &[u8]) -> (usize, ProxyUpdate) {
        let mut update = ProxyUpdate::default();
        // (What the guest sent before it knew that the host writes no more still goes.)
        if self.status == ProxyStatus::Closed && self.then != Then::HostDone {
            return (0, update);
        }

        if self.host_left {
            self.sent_in_vain = true;
            self.give_credit(buf.len(), &mut update);
            return (0, update);
        }

        let waited = !self.pending.is_empty();
        let taken = match self.pending.write(self.fd.as_raw_fd(), buf) {
            Ok(taken) => taken,
            Err(Errno::ENOBUFS) => return (0, self.end(Errno::ENOBUFS)),
            Err(e) => {
                let mut update = self.host_leaves(e);
                // (This went nowhere, too.)
                if self.host_left {
                    self.sent_in_vain = true;
                    self.give_credit(buf.len(), &mut update);
                }
                return (0, update);
            }
        };
        self.give_credit(taken, &mut update);
        if !waited && !self.pending.is_empty() {
            self.stuck = Instant::now();
            update.polling = self.poll();
        }
        (taken, update)
    }

    /// The host's peer writes no more. It may still read what waits for it; if it is
    /// gone, the next write says so.
    fn host_closed(&mut self) -> ProxyUpdate {
        self.then = Then::HostDone;
        if !self.pending.is_empty() {
            self.status = ProxyStatus::Connected;
            return ProxyUpdate {
                polling: self.poll(),
                signal_queue: true,
                ..Default::default()
            };
        }
        debug!("endpoint closed, sending reset: id={}", self.id);
        self.push_reset();
        ProxyUpdate {
            polling: self.poll(),
            signal_queue: true,
            ..Default::default()
        }
    }

    /// Write on what the host socket did not take before.
    fn write_on(&mut self) -> ProxyUpdate {
        let taken = match self.pending.flush(self.fd.as_raw_fd()) {
            Ok(taken) => taken,
            Err(e) => return self.host_leaves(e),
        };
        let mut update = ProxyUpdate::default();
        // Also behind a shutdown: that may be of the guest's reading side only.
        self.give_credit(taken, &mut update);
        if self.pending.is_empty() {
            let told = update.signal_queue;
            update = match self.then {
                Then::GoOn => update,
                Then::Shutdown => self.finish_shutdown(),
                Then::Release => self.removal(),
                Then::HostDone => {
                    self.then = Then::GoOn;
                    if self.status != ProxyStatus::Closed {
                        self.push_reset();
                    }
                    self.status = ProxyStatus::Closed;
                    let mut update = self.removal();
                    update.signal_queue = true;
                    update
                }
            };
            update.signal_queue |= told;
        }
        update.polling = self.poll();
        update
    }

    fn push_connect_rsp(&self, result: i32) {
        debug!(
            "push_connect_rsp: id: {}, control_port: {}, result: {}",
            self.id, self.control_port, result
        );

        // This response goes to the control port (DGRAM).
        let rx = MuxerRx::ConnResponse {
            local_port: 1025,
            peer_port: self.control_port,
            result,
        };
        push_packet(self.cid, rx, &self.rxq, &self.queue, &self.mem);
    }

    fn push_reset(&self) {
        debug!(
            "push_reset: id: {}, peer_port: {}, local_port: {}",
            self.id, self.peer_port, self.local_port
        );

        let rx = MuxerRx::Reset {
            local_port: self.local_port,
            peer_port: self.peer_port,
        };

        push_packet(self.cid, rx, &self.rxq, &self.queue, &self.mem);
    }

    fn peer_avail_credit(&self) -> usize {
        // (There may be more on its way than the guest's buffer holds by now.)
        let on_its_way = (self.rx_cnt - self.peer_fwd_cnt).0;
        self.peer_buf_alloc.saturating_sub(on_its_way) as usize
    }

    fn recv_to_pkt(&self, pkt: &mut VsockPacket) -> RecvPkt {
        if let Some(buf) = pkt.buf_mut() {
            let peer_credit = self.peer_avail_credit();
            let max_len = std::cmp::min(buf.len(), peer_credit);

            debug!(
                "recv_to_pkt: peer_avail_credit={}, buf.len={}, max_len={}",
                self.peer_avail_credit(),
                buf.len(),
                max_len
            );

            if max_len == 0 {
                return RecvPkt::WaitForCredit;
            }

            match recv(
                self.fd.as_raw_fd(),
                &mut buf[..max_len],
                MsgFlags::MSG_DONTWAIT,
            ) {
                Ok(cnt) => {
                    debug!("recv cnt={cnt}");
                    if cnt > 0 {
                        debug!("recv rx_cnt={}", self.rx_cnt);
                        RecvPkt::Read(cnt)
                    } else {
                        RecvPkt::Close
                    }
                }
                Err(e) => {
                    debug!("recv_pkt: recv error: {e:?}");
                    RecvPkt::Error
                }
            }
        } else {
            debug!("recv_pkt: pkt without buf");
            RecvPkt::Error
        }
    }

    fn recv_pkt(&mut self) -> (bool, bool) {
        let mut have_used = false;
        let mut wait_credit = false;
        let mut queue = self.queue.lock().unwrap();

        while let Some(head) = queue.pop(&self.mem) {
            let len = match VsockPacket::from_rx_virtq_head(&head) {
                Ok(mut pkt) => match self.recv_to_pkt(&mut pkt) {
                    RecvPkt::WaitForCredit => {
                        wait_credit = true;
                        0
                    }
                    RecvPkt::Read(cnt) => {
                        self.rx_cnt += Wrapping(cnt as u32);
                        self.init_data_pkt(&mut pkt);
                        pkt.set_len(cnt as u32);
                        pkt.hdr().len() + cnt
                    }
                    RecvPkt::Close => {
                        self.status = ProxyStatus::Closed;
                        0
                    }
                    RecvPkt::Error => 0,
                },
                Err(e) => {
                    debug!("recv_pkt: RX queue error: {e:?}");
                    0
                }
            };

            if len == 0 {
                queue.undo_pop();
                break;
            } else {
                have_used = true;
                self.push_cnt += Wrapping(len as u32);
                debug!(
                    "recv_pkt: pushing packet with {} bytes, push_cnt={}",
                    len, self.push_cnt
                );
                if let Err(e) = queue.add_used(&self.mem, head.index, len as u32) {
                    error!("failed to add used elements to the queue: {e:?}");
                }
            }
        }

        debug!("recv_pkt: have_used={have_used}");
        (have_used, wait_credit)
    }

    fn init_data_pkt(&self, pkt: &mut VsockPacket) {
        debug!(
            "init_data_pkt: id={}, local_port={}, peer_port={}",
            self.id, self.local_port, self.peer_port
        );

        pkt.set_op(uapi::VSOCK_OP_RW)
            .set_src_cid(uapi::VSOCK_HOST_CID)
            .set_dst_cid(self.cid)
            .set_src_port(self.local_port)
            .set_dst_port(self.peer_port)
            .set_type(uapi::VSOCK_TYPE_STREAM)
            .set_buf_alloc(defs::CONN_TX_BUF_SIZE as u32)
            .set_fwd_cnt(self.tx_cnt.0);
    }

    fn do_shutdown(&self, flags: u32) {
        // One after the other: with one side down already, macOS refuses both at
        // once and leaves the other one open.
        for (flag, how) in [
            (uapi::VSOCK_FLAGS_SHUTDOWN_SEND, Shutdown::Write),
            (uapi::VSOCK_FLAGS_SHUTDOWN_RCV, Shutdown::Read),
        ] {
            if flags & flag != 0 {
                if let Err(e) = shutdown(self.fd.as_raw_fd(), how) {
                    debug!("error sending shutdown to socket: {e}");
                }
            }
        }
    }

    fn shut(&mut self, flags: u32) -> ProxyUpdate {
        let shutdown = flags & SHUTDOWN_MASK;
        if shutdown == 0 || self.peer_shutdown == SHUTDOWN_MASK {
            return ProxyUpdate::default();
        }

        self.peer_shutdown |= shutdown;
        if self.peer_shutdown == uapi::VSOCK_FLAGS_SHUTDOWN_RCV {
            // That is no matter of what the guest sends.
            self.do_shutdown(self.peer_shutdown);
            return ProxyUpdate {
                polling: self.poll(),
                ..Default::default()
            };
        }
        if !self.pending.is_empty() {
            self.then = Then::Shutdown;
            return ProxyUpdate {
                polling: self.poll(),
                ..Default::default()
            };
        }
        self.finish_shutdown()
    }

    /// The guest's shutdown, behind all that it sent before.
    fn finish_shutdown(&mut self) -> ProxyUpdate {
        self.then = Then::GoOn;
        self.do_shutdown(self.peer_shutdown);

        if self.peer_shutdown != SHUTDOWN_MASK {
            return ProxyUpdate {
                polling: self.poll(),
                ..Default::default()
            };
        }

        self.push_reset();
        let mut update = self.removal();
        self.status = ProxyStatus::Closed;
        update.polling = self.poll();
        update.signal_queue = true;
        update
    }

    /// The end of the connection. The proxy goes later, the host's peer learns it now.
    fn removal(&self) -> ProxyUpdate {
        self.do_shutdown(SHUTDOWN_MASK);
        // A connection that never reached Connected carries no data and is not
        // registered for polling yet, so there is nothing to reserve its id for.
        // Keeping it would leave the accepted host socket open, and its peer
        // blocked, until the reaper reclaims the proxy.
        let remove_proxy = match self.status {
            ProxyStatus::ReverseInit | ProxyStatus::Connecting => ProxyRemoval::Immediate,
            _ => ProxyRemoval::Deferred,
        };

        ProxyUpdate {
            remove_proxy,
            ..Default::default()
        }
    }
}

impl Proxy for UnixProxy {
    fn id(&self) -> u64 {
        self.id
    }

    fn status(&self) -> ProxyStatus {
        self.status
    }

    fn connect(&mut self, _pkt: &VsockPacket, _req: TsiConnectReq) -> ProxyUpdate {
        let mut update = ProxyUpdate::default();

        let addr = UnixAddr::new(&self.path).unwrap();

        let result = match connect(self.fd.as_raw_fd(), &addr) {
            Ok(()) => {
                debug!("connect: Connected");
                self.switch_to_connected();
                0
            }
            Err(nix::errno::Errno::EINPROGRESS) => {
                debug!("connect: Connecting");
                self.status = ProxyStatus::Connecting;
                0
            }
            Err(e) => {
                debug!("Error connecting: {e}");
                #[cfg(target_os = "macos")]
                let errno = -linux_errno_raw(Errno::last_raw());
                #[cfg(target_os = "linux")]
                let errno = -Errno::last_raw();
                errno
            }
        };

        if self.status == ProxyStatus::Connecting {
            update.polling = Some((self.id, self.fd.as_raw_fd(), EventSet::IN | EventSet::OUT));
        } else {
            if self.status == ProxyStatus::Connected {
                update.polling = Some((self.id, self.fd.as_raw_fd(), EventSet::IN));
            }
            self.push_connect_rsp(result);
        }

        update
    }

    fn confirm_connect(&mut self, pkt: &VsockPacket) -> Option<ProxyUpdate> {
        debug!(
            "confirm_connect: local_port={} peer_port={}, src_port={}, dst_port={}",
            pkt.dst_port(),
            pkt.src_port(),
            self.local_port,
            self.peer_port,
        );

        self.peer_buf_alloc = pkt.buf_alloc();
        self.peer_fwd_cnt = Wrapping(pkt.fwd_cnt());

        self.local_port = pkt.dst_port();
        self.peer_port = pkt.src_port();

        // This response goes to the connection.
        let rx = MuxerRx::OpResponse {
            local_port: pkt.dst_port(),
            peer_port: pkt.src_port(),
        };
        push_packet(self.cid, rx, &self.rxq, &self.queue, &self.mem);

        None
    }

    fn getpeername(&mut self, _pkt: &VsockPacket) {
        todo!();
    }

    fn sendmsg(&mut self, pkt: &VsockPacket) -> ProxyUpdate {
        let Some(buf) = pkt.buf() else {
            return ProxyUpdate::default();
        };
        let credit = self.credit_told(pkt.buf_alloc(), pkt.fwd_cnt());
        let mut update = self.send_on(buf).1;
        update.polling = update.polling.or(credit.polling);
        update.make_room = too_much_waits();
        update
    }

    fn sendto_addr(&mut self, _req: TsiSendtoAddr) -> ProxyUpdate {
        todo!();
    }

    fn listen(
        &mut self,
        _pkt: &VsockPacket,
        _req: TsiListenReq,
        _host_port_map: &Option<HashMap<u16, u16>>,
    ) -> ProxyUpdate {
        todo!();
    }

    fn accept(&mut self, _req: TsiAcceptReq) -> ProxyUpdate {
        todo!();
    }

    fn update_peer_credit(&mut self, pkt: &VsockPacket) -> ProxyUpdate {
        debug!(
            "update_credit: buf_alloc={} rx_cnt={} fwd_cnt={}",
            pkt.buf_alloc(),
            self.rx_cnt,
            pkt.fwd_cnt()
        );
        self.credit_told(pkt.buf_alloc(), pkt.fwd_cnt())
    }

    fn push_op_request(&self) {
        debug!(
            "push_op_request: id={}, local_port={} peer_port={}",
            self.id, self.local_port, self.peer_port
        );

        // This packet goes to the connection.
        let rx = MuxerRx::OpRequest {
            local_port: self.local_port,
            peer_port: self.peer_port,
        };
        push_packet(self.cid, rx, &self.rxq, &self.queue, &self.mem);
    }

    fn process_op_response(&mut self, pkt: &VsockPacket) -> ProxyUpdate {
        debug!(
            "process_op_response: id={} src_port={} dst_port={}",
            self.id,
            pkt.src_port(),
            pkt.dst_port()
        );

        self.peer_buf_alloc = pkt.buf_alloc();
        self.peer_fwd_cnt = Wrapping(pkt.fwd_cnt());

        self.switch_to_connected();

        ProxyUpdate {
            polling: self.poll(),
            ..Default::default()
        }
    }

    fn enqueue_accept(&mut self) {
        todo!();
    }

    fn shutdown(&mut self, pkt: &VsockPacket) -> ProxyUpdate {
        self.shut(pkt.flags())
    }

    fn release(&mut self) -> ProxyUpdate {
        debug!(
            "release: id={}, tx_cnt={}, last_tx_cnt={}",
            self.id, self.tx_cnt, self.last_tx_cnt_sent
        );

        if !self.pending.is_empty() {
            self.then = Then::Release;
            self.status = ProxyStatus::Closed;
            return ProxyUpdate {
                polling: self.poll(),
                ..Default::default()
            };
        }
        let mut update = self.removal();
        self.status = ProxyStatus::Closed;
        update.polling = self.poll();
        update
    }

    fn stuck(&self) -> Option<(Instant, usize)> {
        let holds = self.pending.bytes.len();
        (holds > 0).then_some((self.stuck, holds))
    }

    fn check(&mut self) -> Checked {
        if !self.host_left || self.status == ProxyStatus::Closed {
            return Checked::Over;
        }
        // (Only one that goes on sending counts.)
        self.unread += u32::from(std::mem::take(&mut self.sent_in_vain));
        match self.unread >= UNREAD {
            true => Checked::End(self.end(Errno::EPIPE)),
            false => Checked::Again,
        }
    }

    fn give_up(&mut self) -> ProxyUpdate {
        self.end(Errno::ENOBUFS)
    }

    fn process_event(&mut self, evset: EventSet) -> ProxyUpdate {
        let mut update = ProxyUpdate::default();

        if evset.contains(EventSet::HANG_UP) {
            debug!("process_event: HANG_UP");

            if self.status == ProxyStatus::Connecting {
                self.push_connect_rsp(-libc::ECONNREFUSED);
                self.status = ProxyStatus::Closed;
                update.polling = self.poll();
                update.signal_queue = true;
                update.remove_proxy = ProxyRemoval::Deferred;
                return update;
            }
            if !self.host_left {
                update = self.host_leaves(Errno::EPIPE);
            }
            if !self.host_left {
                return update;
            }
        }

        if evset.contains(EventSet::IN) || self.host_left {
            debug!("process_event: IN");
            if self.status == ProxyStatus::Connected && self.guest_reads() {
                let (signal_queue, wait_credit) = self.recv_pkt();
                update.signal_queue |= signal_queue;
                if signal_queue {
                    self.unread = 0;
                }

                if wait_credit && self.status != ProxyStatus::WaitingCreditUpdate {
                    self.status = ProxyStatus::WaitingCreditUpdate;
                    let rx = MuxerRx::CreditRequest {
                        local_port: self.local_port,
                        peer_port: self.peer_port,
                        fwd_cnt: self.tx_cnt.0,
                    };
                    // Now, while the proxy is locked: a credit update of the device's
                    // thread could overtake it, and the guest believes the last counter.
                    push_packet(self.cid, rx, &self.rxq, &self.queue, &self.mem);
                    update.signal_queue = true;
                }

                if self.status == ProxyStatus::Closed && self.host_left {
                    self.status = ProxyStatus::Connected;
                    return self.end(Errno::EPIPE);
                } else if self.status == ProxyStatus::Closed {
                    return self.host_closed();
                } else if self.status == ProxyStatus::WaitingCreditUpdate {
                    debug!("process_event: WaitingCreditUpdate");
                    update.polling = self.poll();
                }
            } else {
                debug!("EventSet::IN while not connected: {:?}", self.status);
            }
        }

        if evset.contains(EventSet::OUT) {
            debug!("process_event: OUT");
            if self.status == ProxyStatus::Connecting {
                self.switch_to_connected();
                self.push_connect_rsp(0);
                update.signal_queue = true;
                update.polling = Some((self.id(), self.fd.as_raw_fd(), EventSet::IN));
            } else if !self.pending.is_empty() {
                let written = self.write_on();
                update.polling = written.polling;
                update.remove_proxy = written.remove_proxy;
                update.signal_queue |= written.signal_queue;
            }
        }

        update
    }
}

impl AsRawFd for UnixProxy {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

pub struct UnixAcceptorProxy {
    id: u64,
    fd: OwnedFd,
    peer_port: u32,
}

impl UnixAcceptorProxy {
    pub fn new(id: u64, path: &PathBuf, peer_port: u32) -> Result<Self, ProxyError> {
        let fd = socket(
            AddressFamily::Unix,
            SockType::Stream,
            SockFlag::empty(),
            None,
        )
        .map_err(ProxyError::CreatingSocket)?;
        bind(
            fd.as_raw_fd(),
            &UnixAddr::new(path).map_err(ProxyError::CreatingSocket)?,
        )
        .map_err(ProxyError::CreatingSocket)?;
        listen(&fd, Backlog::new(5).map_err(ProxyError::CreatingSocket)?)
            .map_err(ProxyError::CreatingSocket)?;
        Ok(UnixAcceptorProxy { id, fd, peer_port })
    }
}

impl Proxy for UnixAcceptorProxy {
    fn id(&self) -> u64 {
        self.id
    }
    fn status(&self) -> ProxyStatus {
        ProxyStatus::WaitingOnAccept
    }
    fn connect(&mut self, _: &VsockPacket, _: TsiConnectReq) -> ProxyUpdate {
        unreachable!()
    }
    fn getpeername(&mut self, _: &VsockPacket) {
        unreachable!()
    }
    fn sendmsg(&mut self, _: &VsockPacket) -> ProxyUpdate {
        unreachable!()
    }
    fn sendto_addr(&mut self, _: TsiSendtoAddr) -> ProxyUpdate {
        unreachable!()
    }
    fn listen(
        &mut self,
        _: &VsockPacket,
        _: TsiListenReq,
        _: &Option<HashMap<u16, u16>>,
    ) -> ProxyUpdate {
        unreachable!()
    }
    fn accept(&mut self, _: TsiAcceptReq) -> ProxyUpdate {
        unreachable!()
    }
    fn update_peer_credit(&mut self, _: &VsockPacket) -> ProxyUpdate {
        unreachable!()
    }
    fn process_op_response(&mut self, _: &VsockPacket) -> ProxyUpdate {
        unreachable!()
    }
    fn release(&mut self) -> ProxyUpdate {
        unreachable!()
    }
    fn process_event(&mut self, evset: EventSet) -> ProxyUpdate {
        let mut update = ProxyUpdate::default();

        if evset.contains(EventSet::HANG_UP) {
            debug!("process_event: HANG_UP");
            update.polling = Some((self.id, self.fd.as_raw_fd(), EventSet::empty()));
            update.signal_queue = true;
            update.remove_proxy = ProxyRemoval::Deferred;
            return update;
        }
        if evset.contains(EventSet::IN) {
            match accept(self.fd.as_raw_fd()) {
                Ok(accept_fd) => {
                    // Safe because we've just obtained the FD from the `accept` call above.
                    let new_fd = unsafe { OwnedFd::from_raw_fd(accept_fd) };
                    update.new_proxy = Some((
                        self.peer_port,
                        new_fd,
                        AddressFamily::Unix,
                        NewProxyType::Unix,
                    ));
                }
                Err(e) => warn!("error accepting connection: id={}, err={}", self.id, e),
            };
            update.signal_queue = true;
        }
        update
    }
}

impl AsRawFd for UnixAcceptorProxy {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    /// A reader that stops holds nothing up, and gets every byte in order once it
    /// goes on.
    #[test]
    fn a_write_never_waits_and_loses_nothing() {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let ours = OwnedFd::from(ours);
        set_nonblocking(&ours, 0);
        let fd = ours.as_raw_fd();
        let sent: Vec<u8> = (0..1_000_000u32).flat_map(u32::to_le_bytes).collect();
        let mut pending = Pending::default();
        let mut taken = 0;
        for packet in sent.chunks(60_000) {
            taken += pending.write(fd, packet).unwrap();
        }
        assert!(taken < sent.len() && taken + pending.bytes.len() == sent.len());

        let reader = std::thread::spawn(move || {
            let mut got = Vec::new();
            theirs.read_to_end(&mut got).unwrap();
            got
        });
        while !pending.is_empty() {
            taken += pending.flush(fd).unwrap();
            std::thread::yield_now();
        }
        assert_eq!(taken, sent.len());
        drop(ours);
        assert!(reader.join().unwrap() == sent);
    }

    #[test]
    fn more_than_the_credit_and_a_reader_that_left_are_errors() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let ours = OwnedFd::from(ours);
        set_nonblocking(&ours, 0);
        let fd = ours.as_raw_fd();
        let mut pending = Pending::default();
        let packet = vec![0; 64 * 1024];
        let refused = (0..1000).find_map(|_| pending.write(fd, &packet).err());
        assert_eq!(refused, Some(Errno::ENOBUFS));
        assert!(pending.bytes.len() <= defs::CONN_TX_BUF_SIZE);
        drop(theirs);
        assert!(pending.flush(fd).is_err());
    }

    const MANY: usize = 500_000;

    /// A connection of the host that reads nothing yet, with `MANY` bytes that the
    /// guest sent on their way, more than the socket takes.
    fn proxy_with_bytes_left() -> (UnixProxy, UnixStream, Vec<u8>) {
        let (mut proxy, theirs) = proxy_that_waits_for_nothing();
        let sent: Vec<u8> = (0..MANY).map(|n| (n / 251 + n) as u8).collect();
        for packet in sent.chunks(60_000) {
            let fd = proxy.fd.as_raw_fd();
            let taken = proxy.pending.write(fd, packet).unwrap();
            proxy.give_credit(taken, &mut ProxyUpdate::default());
        }
        assert!(!proxy.pending.is_empty());
        assert_eq!(proxy.events(), EventSet::IN | EventSet::OUT);
        (proxy, theirs, sent)
    }

    fn proxy_that_waits_for_nothing() -> (UnixProxy, UnixStream) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let mem = GuestMemoryMmap::from_ranges(&[(vm_memory::GuestAddress(0), 0x10000)]).unwrap();
        let queue = Arc::new(Mutex::new(VirtQueue::new(16)));
        let rxq = Arc::new(Mutex::new(MuxerRxQ::new()));
        let mut proxy = UnixProxy::new_reverse(1, 3, 5000, 1024, ours.into(), mem, queue, rxq);
        proxy.peer_buf_alloc = 256 * 1024;
        proxy.switch_to_connected();
        (proxy, theirs)
    }

    /// (On macOS a read that begins just as the other side is shut down, behind its last
    /// bytes, is seldom not woken by it. It sees the end when it asks again.)
    fn read_all(mut theirs: UnixStream) -> std::thread::JoinHandle<Vec<u8>> {
        let limit = Duration::from_millis(200);
        theirs.set_read_timeout(Some(limit)).unwrap();
        let until = Instant::now() + Duration::from_secs(20);
        std::thread::spawn(move || {
            let (mut got, mut part) = (Vec::new(), [0; 8192]);
            loop {
                match theirs.read(&mut part) {
                    Ok(0) => return got,
                    Ok(n) => got.extend(&part[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < until, "no end");
                    }
                    Err(e) => panic!("{e}"),
                }
            }
        })
    }

    /// Drive the proxy until nothing is left to write.
    fn write_out(proxy: &mut UnixProxy) -> ProxyUpdate {
        loop {
            let update = proxy.process_event(EventSet::OUT);
            if proxy.pending.is_empty() {
                return update;
            }
            std::thread::yield_now();
        }
    }

    /// The guest gets credit only for what the host took, and all of it in the end.
    #[test]
    fn credit_comes_with_the_reader() {
        let (mut proxy, theirs, sent) = proxy_with_bytes_left();
        assert!((proxy.tx_cnt.0 as usize) < MANY);
        let reader = read_all(theirs);
        write_out(&mut proxy);
        assert_eq!(proxy.tx_cnt.0 as usize, MANY);
        assert!(MANY as u32 - proxy.last_tx_cnt_sent.0 < proxy.peer_buf_alloc / 2);
        assert_eq!(proxy.events(), EventSet::IN);
        drop(proxy);
        assert!(reader.join().unwrap() == sent);
    }

    /// The guest that closes, or resets, with bytes on their way: they arrive before
    /// the end does.
    #[test]
    fn what_was_sent_before_a_close_arrives() {
        for reset in [false, true] {
            let (mut proxy, theirs, sent) = proxy_with_bytes_left();
            let first = match reset {
                true => proxy.release(),
                false => proxy.shut(SHUTDOWN_MASK),
            };
            assert!(matches!(first.remove_proxy, ProxyRemoval::Keep));
            assert!(proxy.events().contains(EventSet::OUT));
            let reader = read_all(theirs);
            let last = write_out(&mut proxy);
            assert!(matches!(last.remove_proxy, ProxyRemoval::Deferred));
            assert_eq!(proxy.events() & EventSet::OUT, EventSet::empty());
            // At once, not when the proxy goes.
            assert!(reader.join().unwrap() == sent, "reset: {reset}");
        }
    }

    /// A guest that only stops reading goes on sending, and gets its credit.
    #[test]
    fn a_guest_that_reads_no_more_goes_on_sending() {
        let (mut proxy, theirs, mut sent) = proxy_with_bytes_left();
        let update = proxy.shut(uapi::VSOCK_FLAGS_SHUTDOWN_RCV);
        assert_eq!(update.polling.unwrap().2, EventSet::OUT);
        // One that was on its way already: the socket says that it has ended.
        proxy.process_event(EventSet::IN);
        assert!(proxy.status == ProxyStatus::Connected && proxy.then == Then::GoOn);
        for round in 0..20 {
            let more = vec![round; 200_000];
            let fd = proxy.fd.as_raw_fd();
            let taken = proxy.pending.write(fd, &more).unwrap();
            proxy.give_credit(taken, &mut ProxyUpdate::default());
            sent.extend(&more);
        }
        let reader = read_all(theirs);
        write_out(&mut proxy);
        assert_eq!(proxy.tx_cnt.0 as usize, sent.len());
        assert!((proxy.tx_cnt - proxy.last_tx_cnt_sent).0 < proxy.peer_buf_alloc / 2);
        assert!(proxy.status == ProxyStatus::Connected);
        assert_eq!(proxy.events(), EventSet::OUT | EventSet::EDGE_TRIGGERED);
        let end = proxy.shut(SHUTDOWN_MASK);
        assert!(matches!(end.remove_proxy, ProxyRemoval::Deferred));
        assert!(reader.join().unwrap() == sent);
    }

    /// The credit for what is taken behind a shutdown of both sides comes, too.
    #[test]
    fn credit_comes_behind_a_shutdown() {
        let (mut proxy, theirs, _) = proxy_with_bytes_left();
        proxy.shut(uapi::VSOCK_FLAGS_SHUTDOWN_SEND);
        let reader = read_all(theirs);
        write_out(&mut proxy);
        assert_eq!(proxy.tx_cnt.0 as usize, MANY);
        assert_eq!(reader.join().unwrap().len(), MANY);
    }

    /// The host that ends its writing gets what is on its way, and then the end.
    #[test]
    fn a_host_that_writes_no_more_gets_the_rest() {
        let (mut proxy, theirs, sent) = proxy_with_bytes_left();
        theirs.shutdown(std::net::Shutdown::Write).unwrap();
        // (The guest has a buffer ready for what comes, which is the end.)
        proxy.status = ProxyStatus::Closed;
        let update = proxy.host_closed();
        assert!(matches!(update.remove_proxy, ProxyRemoval::Keep));
        assert_eq!(proxy.events(), EventSet::OUT);
        let reader = read_all(theirs);
        let last = write_out(&mut proxy);
        assert!(matches!(last.remove_proxy, ProxyRemoval::Deferred));
        assert!(proxy.status == ProxyStatus::Closed && last.signal_queue);
        assert!(reader.join().unwrap() == sent);
    }

    /// Also what the guest sent before it is told so.
    #[test]
    fn a_host_that_writes_no_more_gets_what_was_on_its_way() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let mem = GuestMemoryMmap::from_ranges(&[(vm_memory::GuestAddress(0), 0x10000)]).unwrap();
        let queue = Arc::new(Mutex::new(VirtQueue::new(16)));
        let rxq = Arc::new(Mutex::new(MuxerRxQ::new()));
        let mut proxy = UnixProxy::new_reverse(1, 3, 5000, 1024, ours.into(), mem, queue, rxq);
        proxy.status = ProxyStatus::Closed;
        proxy.host_closed();
        let told = proxy.rxq.lock().unwrap().len();
        let mut sent = Vec::new();
        for round in 0..20 {
            let more = vec![round; 60_000];
            let taken = proxy.send_on(&more).0;
            assert!(taken <= more.len());
            sent.extend(more);
        }
        assert_eq!(proxy.events(), EventSet::OUT);
        let reader = read_all(theirs);
        let last = write_out(&mut proxy);
        assert!(matches!(last.remove_proxy, ProxyRemoval::Deferred));
        assert!(reader.join().unwrap() == sent);
        // It is told once.
        assert_eq!(proxy.rxq.lock().unwrap().len(), told);
        assert!(proxy.send_on(&[1]).1.polling.is_none() && proxy.pending.is_empty());
    }

    /// A guest that sends more than it may is reset, and the host learns it at once.
    #[test]
    fn a_reset_by_the_proxy_ends_the_hosts_socket() {
        let (mut proxy, theirs, _) = proxy_with_bytes_left();
        let packet = vec![0; 1 << 20];
        let last = (0..20).map(|_| proxy.send_on(&packet).1).last().unwrap();
        assert!(proxy.status == ProxyStatus::Closed && proxy.events().is_empty());
        assert!(matches!(last.remove_proxy, ProxyRemoval::Keep));
        // (Else it would wait for as long as the proxy is there.)
        assert!(read_all(theirs).join().unwrap().len() < MANY);
    }

    /// What is dropped or taken counts no more, and the end of the VM waits for it as
    /// long as somebody takes it.
    #[test]
    fn all_that_waits_is_counted() {
        static ALL: AtomicUsize = AtomicUsize::new(0);
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let ours = OwnedFd::from(ours);
        set_nonblocking(&ours, 0);
        let new = || Pending {
            bytes: VecDeque::new(),
            all: &ALL,
        };
        let mut one = new();
        let mut sent = 0;
        while one.is_empty() {
            one.write(ours.as_raw_fd(), &[1; 60_000]).unwrap();
            sent += 60_000;
        }
        let waits = ALL.load(Ordering::Relaxed);
        assert_eq!(waits, one.bytes.len());
        // Nobody takes it.
        let began = Instant::now();
        let (short, long) = (Duration::from_millis(200), Duration::from_secs(60));
        wait_until_taken(&ALL, short, long);
        assert!(began.elapsed() >= short);
        // A slow reader does, for longer than the patience.
        one.write(ours.as_raw_fd(), &[1; 300_000]).unwrap();
        sent += 300_000;
        let writer = std::thread::spawn(move || {
            while !one.is_empty() {
                one.flush(ours.as_raw_fd()).unwrap();
                std::thread::yield_now();
            }
        });
        let reader = std::thread::spawn(move || {
            let (mut got, mut part) = (0, [0; 5000]);
            loop {
                match theirs.read(&mut part).unwrap() {
                    0 => return got,
                    n => got += n,
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        // Not for longer than the limit, however it goes on.
        let began = Instant::now();
        wait_until_taken(&ALL, short, Duration::from_millis(100));
        assert!(began.elapsed() < short && ALL.load(Ordering::Relaxed) > 0);
        wait_until_taken(&ALL, short, long);
        assert_eq!(ALL.load(Ordering::Relaxed), 0);
        writer.join().unwrap();
        assert_eq!(reader.join().unwrap(), sent);
        let mut two = new();
        two.bytes.extend([1; 9]);
        ALL.fetch_add(9, Ordering::Relaxed);
        drop(two);
        assert_eq!(ALL.load(Ordering::Relaxed), 0);
    }

    /// The one to end when too much waits. A slow reader is none, and neither is one of
    /// many small ones while a stuck one holds more.
    #[test]
    fn the_one_that_is_ended_is_stuck_and_holds_most() {
        let of = |proxy: UnixProxy| Mutex::new(Box::new(proxy) as Box<dyn Proxy>);
        let holding = |bytes: usize| {
            let (mut proxy, theirs, _) = proxy_with_bytes_left();
            proxy.send_on(&vec![0; bytes]);
            (proxy, theirs)
        };
        let (mut reads, mut taken, _) = proxy_with_bytes_left();
        let ((old, _a), (large, _b), (small, _c)) = (holding(0), holding(2 << 20), holding(9));
        let last = [&old, &large, &small].map(|p| p.stuck);
        let last = last.into_iter().max().unwrap();
        std::thread::sleep(Duration::from_millis(50));
        // (How much has to be read before the socket takes more is the system's.)
        let before = reads.stuck;
        while reads.stuck == before {
            taken.read_exact(&mut [0; 1000]).unwrap();
            reads.process_event(EventSet::OUT);
        }
        reads.send_on(&vec![0; 4 << 20]);
        assert!(!reads.pending.is_empty());
        let (first, goes_on) = (old.stuck, reads.stuck);
        let (idle, _theirs) = proxy_that_waits_for_nothing();
        assert!(idle.stuck().is_none());
        let all = [reads, old, large, small, idle];
        let map: HashMap<u64, Mutex<Box<dyn Proxy>>> = (0..).zip(all.map(of)).collect();
        // None is stuck yet: the one that waits longest.
        assert_eq!(most_stuck(&map, first + Duration::from_millis(1)), Some(1));
        assert_eq!(most_stuck(&map, last + STUCK), Some(2));
        let update = map[&2].lock().unwrap().give_up();
        assert!(matches!(update.remove_proxy, ProxyRemoval::Deferred));
        assert_ne!(most_stuck(&map, last + STUCK), Some(0));
        assert_eq!(most_stuck(&map, goes_on + STUCK), Some(0));
    }

    /// A guest that sends to a host that is gone, and does not read what that wrote, is
    /// told all the same. One that only reads late is not: it would lose it.
    #[test]
    fn a_guest_that_sends_in_vain_is_told_after_a_while() {
        let (mut proxy, theirs) = proxy_that_waits_for_nothing();
        proxy.status = ProxyStatus::WaitingCreditUpdate;
        assert_eq!(proxy.events(), EventSet::OUT | EventSet::EDGE_TRIGGERED);
        assert!(matches!(proxy.check(), Checked::Over));
        drop(theirs);
        let update = proxy.process_event(EventSet::OUT | EventSet::HANG_UP);
        assert!(update.check_later && proxy.events().is_empty());
        let told = |proxy: &UnixProxy| proxy.rxq.lock().unwrap().len();
        let before = told(&proxy);
        let again = |proxy: &mut UnixProxy, times: u32| {
            (0..times).all(|_| matches!(proxy.check(), Checked::Again))
        };
        assert!(again(&mut proxy, UNREAD * 10));
        // One that sent something once does not go on in vain.
        proxy.send_on(&[1; 10]);
        assert!(again(&mut proxy, UNREAD * 10));
        let again = |proxy: &mut UnixProxy, times: u32| {
            (0..times).all(|_| {
                proxy.send_on(&[1; 10]);
                matches!(proxy.check(), Checked::Again)
            })
        };
        proxy.unread = 0;
        assert!(again(&mut proxy, UNREAD - 1));
        // One that reads, however slowly, has more time.
        proxy.rx_cnt = Wrapping(256 * 1024 + 1);
        proxy.credit_told(256 * 1024, 1);
        assert!(again(&mut proxy, UNREAD - 1));
        assert_eq!(told(&proxy), before);
        proxy.send_on(&[1; 10]);
        let Checked::End(update) = proxy.check() else {
            panic!("not told");
        };
        assert!(update.signal_queue && proxy.status == ProxyStatus::Closed);
        assert_eq!(told(&proxy), before + 1);
        assert!(matches!(proxy.check(), Checked::Over));
    }

    /// Without credit the proxy waits: it does not ask again for each answer that there
    /// is none. Credit that comes with the guest's data counts, too.
    #[test]
    fn an_answer_without_credit_changes_nothing() {
        let (mut proxy, _theirs) = proxy_that_waits_for_nothing();
        proxy.rx_cnt = Wrapping(256 * 1024);
        proxy.status = ProxyStatus::WaitingCreditUpdate;
        assert!(proxy.credit_told(256 * 1024, 0).polling.is_none());
        assert!(proxy.status == ProxyStatus::WaitingCreditUpdate);
        let update = proxy.credit_told(256 * 1024, 100);
        assert!(proxy.status == ProxyStatus::Connected && proxy.peer_avail_credit() == 100);
        assert_eq!(update.polling.unwrap().2, EventSet::IN);
        // An older counter, or a smaller buffer than what is on its way, is no credit.
        proxy.status = ProxyStatus::WaitingCreditUpdate;
        proxy.rx_cnt += 100;
        for (buf_alloc, fwd_cnt) in [(256 * 1024, 0), (256 * 1024, 100), (1000, 100), (0, 0)] {
            assert!(proxy.credit_told(buf_alloc, fwd_cnt).polling.is_none());
            assert_eq!((proxy.peer_avail_credit(), proxy.peer_fwd_cnt.0), (0, 100));
        }
        // The counter goes round.
        (proxy.peer_fwd_cnt, proxy.rx_cnt) = (Wrapping(u32::MAX - 9), Wrapping(90));
        assert!(proxy.credit_told(100, 40).polling.is_some());
        assert_eq!(proxy.peer_avail_credit(), 50);
        // What was over is.
        proxy.status = ProxyStatus::Closed;
        assert!(proxy.credit_told(256 * 1024, 200).polling.is_none());
        assert!(proxy.status == ProxyStatus::Closed);
    }

    /// It is the reaper that asks.
    #[test]
    fn the_reaper_tells_a_guest_that_does_not_read() {
        use super::super::reaper::{Later, ReaperThread};
        use crate::legacy::DummyIrqChip;
        use crate::virtio::InterruptTransport;
        let (mut proxy, theirs) = proxy_that_waits_for_nothing();
        proxy.status = ProxyStatus::WaitingCreditUpdate;
        drop(theirs);
        proxy.process_event(EventSet::HANG_UP);
        proxy.send_on(&[1; 10]);
        proxy.unread = UNREAD - 1;
        let map = HashMap::from([(1, Mutex::new(Box::new(proxy) as Box<dyn Proxy>))]);
        let map = Arc::new(std::sync::RwLock::new(map));
        let irq = InterruptTransport::new(DummyIrqChip::new().into(), "vsock".into()).unwrap();
        let (sender, receiver) = crossbeam_channel::unbounded();
        let epoll = utils::epoll::Epoll::new().unwrap();
        ReaperThread::new(receiver, map.clone(), epoll, irq).run();
        sender.send(Later::Check(1)).unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        let closed = |map: &HashMap<u64, Mutex<Box<dyn Proxy>>>| {
            let proxy = map.get(&1);
            proxy.is_none_or(|p| p.lock().unwrap().status() == ProxyStatus::Closed)
        };
        while !closed(&map.read().unwrap()) {
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// A pause of the VM is no time in which its guest could have read.
    #[test]
    fn a_pause_is_asked_for_once() {
        use super::super::reaper::ReaperThread;
        use crate::legacy::DummyIrqChip;
        use crate::virtio::InterruptTransport;
        let (mut proxy, theirs) = proxy_that_waits_for_nothing();
        proxy.status = ProxyStatus::WaitingCreditUpdate;
        drop(theirs);
        proxy.process_event(EventSet::HANG_UP);
        proxy.send_on(&[1; 10]);
        proxy.unread = UNREAD - 2;
        let map = HashMap::from([(1, Mutex::new(Box::new(proxy) as Box<dyn Proxy>))]);
        let map = Arc::new(std::sync::RwLock::new(map));
        let irq = InterruptTransport::new(DummyIrqChip::new().into(), "vsock".into()).unwrap();
        let (_sender, receiver) = crossbeam_channel::unbounded();
        let epoll = utils::epoll::Epoll::new().unwrap();
        let mut reaper = ReaperThread::new(receiver, map.clone(), epoll, irq);
        // It was due an hour ago.
        let ago = Instant::now().checked_sub(Duration::from_secs(3600));
        reaper.checks.insert(1, ago.unwrap());
        for _ in 0..3 {
            reaper.ask();
        }
        assert!(map.read().unwrap()[&1].lock().unwrap().status() != ProxyStatus::Closed);
    }

    /// Nothing is polled any more, or its end would be reported without pause.
    #[test]
    fn an_ended_connection_is_not_polled() {
        for how in 0..3 {
            let (mut proxy, _theirs) = proxy_that_waits_for_nothing();
            let update = match how {
                0 => proxy.shut(SHUTDOWN_MASK),
                1 => proxy.release(),
                _ => proxy.give_up(),
            };
            assert_eq!(update.polling.unwrap().2, EventSet::empty(), "{how}");
            assert!(proxy.status == ProxyStatus::Closed);
        }
    }

    /// The guest waits for credit once our window is full, whatever its own is.
    #[test]
    fn credit_comes_before_the_window_is_full() {
        let (mut proxy, _theirs) = proxy_that_waits_for_nothing();
        proxy.peer_buf_alloc = u32::MAX;
        let mut update = ProxyUpdate::default();
        proxy.give_credit(defs::CONN_TX_BUF_SIZE / 2, &mut update);
        assert!(update.signal_queue);
    }

    /// The host that closes with bytes on their way: they are dropped, with their
    /// credit. What the host wrote is read before the guest is told, if it still reads.
    #[test]
    fn a_host_that_closes_ends_the_connection() {
        let (mut proxy, theirs, _) = proxy_with_bytes_left();
        drop(theirs);
        let update = proxy.process_event(EventSet::OUT);
        assert!(proxy.status == ProxyStatus::Connected && proxy.pending.is_empty());
        assert_eq!(
            (proxy.tx_cnt.0 as usize, proxy.events()),
            (MANY, EventSet::IN)
        );
        assert!(matches!(update.remove_proxy, ProxyRemoval::Keep));
        proxy.send_on(&[1; 10]);
        assert_eq!(proxy.tx_cnt.0 as usize, MANY + 10);

        let (mut proxy, theirs, _) = proxy_with_bytes_left();
        proxy.shut(uapi::VSOCK_FLAGS_SHUTDOWN_RCV);
        drop(theirs);
        let told = proxy.rxq.lock().unwrap().len();
        let update = proxy.process_event(EventSet::OUT);
        assert!(proxy.status == ProxyStatus::Closed && proxy.pending.is_empty());
        assert!(update.signal_queue && proxy.events().is_empty());
        assert!(matches!(update.remove_proxy, ProxyRemoval::Deferred));
        assert_eq!(proxy.rxq.lock().unwrap().len(), told + 1);
    }
}

/// How a connection ends for the guest, with a real event loop and a real queue.
#[cfg(test)]
mod end_tests {
    use super::super::super::queue::tests::VirtQueue as Rings;
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};
    use utils::epoll::{ControlOperation, Epoll, EpollEvent};
    use vm_memory::{Bytes, GuestAddress};

    const BUFFERS: u16 = 16;
    /// Of one of the guest's buffers, with the header.
    const BUFFER: usize = 4096;

    /// What the host does with `bytes` before it closes.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Host {
        /// All is written and closed before the guest's side looks.
        Before,
        /// Meanwhile.
        Meanwhile,
        /// As `Before`, and the guest has sent something that nobody will read.
        Written,
        /// As `Written`, and more than the socket takes.
        WrittenMuch,
    }

    fn poll(epoll: &Epoll, update: &ProxyUpdate) {
        if let Some((id, fd, events)) = update.polling {
            let none = EpollEvent::default();
            let _ = epoll.ctl(ControlOperation::Delete, fd, &none);
            if !events.is_empty() {
                let event = EpollEvent::new(events, id);
                let _ = epoll.ctl(ControlOperation::Add, fd, &event);
            }
        }
    }

    /// The guest believes the last counter it gets. So a request for credit is in its
    /// queue before anyone else gets at the proxy, who could tell it a newer one.
    #[test]
    fn a_request_for_credit_keeps_its_place() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x40000)]).unwrap();
        let rings = Rings::new(GuestAddress(0), &mem, BUFFERS);
        rings.dtable[0].set(0x10000, BUFFER as u32, 2, 0);
        rings.avail.ring[0].set(0);
        rings.avail.idx.set(1);
        let queue = Arc::new(Mutex::new(rings.create_queue()));
        let rxq = Arc::new(Mutex::new(MuxerRxQ::new()));
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let mut proxy =
            UnixProxy::new_reverse(1, 3, 5000, 1024, ours.into(), mem.clone(), queue, rxq);
        proxy.switch_to_connected();
        proxy.peer_buf_alloc = 1000;
        proxy.rx_cnt = Wrapping(1000);
        proxy.tx_cnt = Wrapping(77);
        theirs.write_all(&[1; 10]).unwrap();

        let update = proxy.process_event(EventSet::IN);
        assert!(proxy.status == ProxyStatus::WaitingCreditUpdate);
        assert_eq!(rings.used.idx.get(), 1);
        let word = |o: u64| mem.read_obj::<u32>(GuestAddress(0x10000 + o)).unwrap();
        let op = (word(28) >> 16) as u16;
        assert_eq!((op, word(40)), (uapi::VSOCK_OP_CREDIT_REQUEST, 77));
        // (Nothing else may come that tells the guest of it.)
        assert!(update.signal_queue);
    }

    /// Returns what the guest got before the reset, and whether there was one.
    fn guest_gets(bytes: &[u8], host: Host) -> (Vec<u8>, bool) {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x40000)]).unwrap();
        let rings = Rings::new(GuestAddress(0), &mem, BUFFERS);
        let at = |n: usize| 0x10000 + (n * BUFFER) as u64;
        for n in 0..BUFFERS as usize {
            rings.dtable[n].set(at(n), BUFFER as u32, 2, 0);
            rings.avail.ring[n].set(n as u16);
        }
        rings.avail.idx.set(BUFFERS);
        let queue = Arc::new(Mutex::new(rings.create_queue()));
        let rxq = Arc::new(Mutex::new(MuxerRxQ::new()));

        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let mut proxy = UnixProxy::new_reverse(
            1,
            3,
            5000,
            1024,
            ours.into(),
            mem.clone(),
            queue,
            rxq.clone(),
        );
        proxy.peer_buf_alloc = 64 * 1024;
        proxy.switch_to_connected();
        let all = bytes.to_vec();
        let written = move |mut to: UnixStream| to.write_all(&all).unwrap();
        let mut writer = None;
        match host {
            Host::Meanwhile => writer = Some(std::thread::spawn(move || written(theirs))),
            Host::Before => written(theirs),
            Host::Written | Host::WrittenMuch => {
                theirs.write_all(bytes).unwrap();
                let much = if host == Host::Written { 10 } else { 1 << 20 };
                from_guest(&mut proxy, &vec![1; much]);
                let _ = theirs.set_nonblocking(true);
                let _ = theirs.read(&mut [0; 5]);
                drop(theirs);
            }
        }

        let epoll = Epoll::new().unwrap();
        let first = ProxyUpdate {
            polling: Some((1, proxy.fd.as_raw_fd(), events_of(&proxy))),
            ..Default::default()
        };
        poll(&epoll, &first);
        if host == Host::Written {
            // To a host that is gone by now.
            let update = from_guest(&mut proxy, &[1; 10]);
            poll(&epoll, &update);
        }
        let (mut got, mut reset, mut seen) = (Vec::new(), false, 0u16);
        let until = Instant::now() + Duration::from_secs(5);
        while !reset && Instant::now() < until {
            let mut events = vec![EpollEvent::default(); 4];
            // (On macOS the timeout is not used: 3 s.)
            let n = epoll.wait(4, 100, &mut events).unwrap();
            for event in &events[..n] {
                let update = proxy.process_event(event.event_set());
                poll(&epoll, &update);
            }
            while rings.used.idx.get() != seen {
                let used = rings.used.ring[(seen % BUFFERS) as usize].get();
                let head = at(used.id as usize);
                let word = |o: u64| mem.read_obj::<u32>(GuestAddress(head + o)).unwrap();
                let (len, op) = (word(24) as usize, (word(28) >> 16) as u16);
                match op {
                    uapi::VSOCK_OP_RW => {
                        assert!(!reset, "data behind the reset");
                        let mut part = vec![0; len];
                        mem.read_slice(&mut part, GuestAddress(head + 44)).unwrap();
                        got.extend(part);
                    }
                    uapi::VSOCK_OP_RST => reset = true,
                    _ => {}
                }
                let next = rings.avail.idx.get();
                rings.avail.ring[(next % BUFFERS) as usize].set(used.id as u16);
                rings.avail.idx.set(next.wrapping_add(1));
                seen = seen.wrapping_add(1);
            }
            // (What found no buffer.)
            while let Some(rx) = rxq.lock().unwrap().pop() {
                reset |= matches!(rx, super::super::muxer::MuxerRx::Reset { .. });
            }
            // The guest has read all of it, and says so when it is asked.
            let read = proxy.rx_cnt.0;
            poll(&epoll, &proxy.credit_told(64 * 1024, read));
        }
        if let Some(writer) = writer {
            // (It would wait for ever for a proxy that takes no more.)
            drop(proxy);
            let _ = writer.join();
        }
        (got, reset)
    }

    #[test]
    fn what_a_host_wrote_before_it_closed_arrives() {
        let (mut runs, mut short) = (0, Vec::new());
        for host in [
            Host::Before,
            Host::Meanwhile,
            Host::Written,
            Host::WrittenMuch,
        ] {
            for (size, rounds) in [
                (1, 200),
                (100, 200),
                (5000, 200),
                (100_000, 50),
                (3_000_000, 5),
            ] {
                // More than a socket takes at once can't be there before.
                if size > 5000 && host != Host::Meanwhile {
                    continue;
                }
                let bytes: Vec<u8> = (0..size).map(|n: usize| (n / 251 + n) as u8).collect();
                // (A few say it: each one that waits for its end takes seconds.)
                let lost = (0..rounds)
                    .filter(|_| guest_gets(&bytes, host) != (bytes.clone(), true))
                    .take(5)
                    .count();
                runs += rounds;
                if lost > 0 {
                    short.push(format!(
                        "{host:?}, {size} bytes: {lost} or more of {rounds}"
                    ));
                }
            }
        }
        assert!(short.is_empty(), "short, of {runs}: {short:#?}");
    }

    /// A guest that reads no more, and sends nothing, still learns that the host left.
    #[test]
    fn a_guest_that_reads_no_more_is_told_of_the_end() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let queue = Arc::new(Mutex::new(super::VirtQueue::new(16)));
        let rxq = Arc::new(Mutex::new(MuxerRxQ::new()));
        let mut proxy = UnixProxy::new_reverse(1, 3, 5000, 1024, ours.into(), mem, queue, rxq);
        proxy.switch_to_connected();
        let epoll = Epoll::new().unwrap();
        poll(&epoll, &proxy.shut(uapi::VSOCK_FLAGS_SHUTDOWN_RCV));
        let mut events = vec![EpollEvent::default(); 4];
        // That it can be written to is told once, not without pause.
        let mut told = 0;
        while epoll.wait(4, 100, &mut events).unwrap() > 0 {
            told += 1;
            proxy.process_event(events[0].event_set());
            assert!(told < 5 && proxy.status == ProxyStatus::Connected);
        }
        drop(theirs);
        assert!(epoll.wait(4, 5000, &mut events).unwrap() > 0);
        proxy.process_event(events[0].event_set());
        assert!(proxy.status == ProxyStatus::Closed);
        assert_eq!(proxy.rxq.lock().unwrap().len(), 1);
    }

    /// The rest of what a host wrote that is gone is there for a guest that reads it much
    /// later, also after a pause of the VM: then the reaper asks once, not once for each
    /// second of it.
    #[test]
    fn a_guest_that_reads_late_gets_it_all() {
        use super::super::proxy::Checked;
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x40000)]).unwrap();
        let rings = Rings::new(GuestAddress(0), &mem, BUFFERS);
        let at = |n: usize| 0x10000 + (n * BUFFER) as u64;
        for n in 0..BUFFERS as usize {
            rings.dtable[n].set(at(n), BUFFER as u32, 2, 0);
            rings.avail.ring[n].set(n as u16);
        }
        rings.avail.idx.set(BUFFERS);
        let queue = Arc::new(Mutex::new(rings.create_queue()));
        let rxq = Arc::new(Mutex::new(MuxerRxQ::new()));
        let mut proxy = UnixProxy::new_reverse(1, 3, 5000, 1024, ours.into(), mem, queue, rxq);
        // It has room for a part of it.
        proxy.peer_buf_alloc = 1000;
        proxy.switch_to_connected();
        theirs.write_all(&[7; 5000]).unwrap();
        drop(theirs);
        proxy.process_event(EventSet::IN | EventSet::HANG_UP);
        assert!(proxy.status == ProxyStatus::WaitingCreditUpdate && proxy.rx_cnt.0 == 1000);
        if !proxy.host_left {
            proxy.process_event(EventSet::OUT | EventSet::HANG_UP);
        }
        proxy.send_on(&[1; 10]);
        for _ in 0..10 {
            assert!(matches!(proxy.check(), Checked::Again));
        }
        let mut update = ProxyUpdate::default();
        while proxy.status != ProxyStatus::Closed {
            assert!(proxy.rx_cnt.0 <= 5000);
            proxy.credit_told(1000, proxy.rx_cnt.0);
            update = proxy.process_event(EventSet::IN);
        }
        assert_eq!(proxy.rx_cnt.0, 5000);
        assert!(matches!(update.remove_proxy, ProxyRemoval::Deferred));
    }

    fn events_of(proxy: &UnixProxy) -> EventSet {
        proxy.events()
    }

    fn from_guest(proxy: &mut UnixProxy, bytes: &[u8]) -> ProxyUpdate {
        proxy.send_on(bytes).1
    }
}
