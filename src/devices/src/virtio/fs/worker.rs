#[cfg(target_os = "macos")]
use crossbeam_channel::Sender;
#[cfg(target_os = "macos")]
use utils::worker_message::WorkerMessage;

use std::io;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::atomic::AtomicI32;
use std::sync::Arc;
use std::thread;

use utils::epoll::{ControlOperation, Epoll, EpollEvent, EventSet};
use utils::eventfd::EventFd;
use vm_memory::GuestMemoryMmap;

use super::super::{FsError, Queue};
use super::augment_fs::AugmentFs;
use super::defs::{HPQ_INDEX, REQ_INDEX};
use super::descriptor_utils::{Reader, Writer};
use super::inode_alloc::InodeAllocator;
use super::null_fs::NullFs;
use super::passthrough::{self, PassthroughFs};
use super::read_only::PassthroughFsRo;
use super::server::{self, Server};
use super::virtual_entry::VirtualDirEntry;
use crate::virtio::{InterruptTransport, VirtioShmRegion};

enum FsServer {
    ReadWrite(Server<AugmentFs<PassthroughFs>>),
    ReadOnly(Server<AugmentFs<PassthroughFsRo>>),
    Null(Server<AugmentFs<NullFs>>),
}

impl FsServer {
    fn handle_message(
        &self,
        r: Reader,
        w: Writer,
        allow_idmap: bool,
        shm_region: &Option<VirtioShmRegion>,
        exit_code: &Arc<AtomicI32>,
        #[cfg(target_os = "macos")] map_sender: &Option<Sender<WorkerMessage>>,
    ) -> super::Result<usize> {
        match self {
            FsServer::ReadWrite(s) => s.handle_message(
                r,
                w,
                allow_idmap,
                shm_region,
                exit_code,
                #[cfg(target_os = "macos")]
                map_sender,
            ),
            FsServer::ReadOnly(s) => s.handle_message(
                r,
                w,
                allow_idmap,
                shm_region,
                exit_code,
                #[cfg(target_os = "macos")]
                map_sender,
            ),
            FsServer::Null(s) => s.handle_message(
                r,
                w,
                allow_idmap,
                shm_region,
                exit_code,
                #[cfg(target_os = "macos")]
                map_sender,
            ),
        }
    }
}

pub struct FsWorker {
    queues: Vec<Queue>,
    queue_evts: Vec<Arc<EventFd>>,
    interrupt: InterruptTransport,
    mem: GuestMemoryMmap,
    allow_idmap: bool,
    shm_region: Option<VirtioShmRegion>,
    server: FsServer,
    stop_fd: EventFd,
    exit_code: Arc<AtomicI32>,
    #[cfg(target_os = "macos")]
    map_sender: Option<Sender<WorkerMessage>>,
    failed: usize,
}

/// Messages that could not be handled are in the log up to this many: the guest can send
/// any number.
const MAX_FAILED_SAID: usize = 20;

impl FsWorker {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        queues: Vec<Queue>,
        queue_evts: Vec<Arc<EventFd>>,
        interrupt: InterruptTransport,
        mem: GuestMemoryMmap,
        allow_idmap: bool,
        shm_region: Option<VirtioShmRegion>,
        passthrough_cfg: Option<passthrough::Config>,
        read_only: bool,
        virtual_entries: Vec<VirtualDirEntry>,
        audit: Option<super::audit::FsAudit>,
        workload_ran_file: Option<PathBuf>,
        stop_fd: EventFd,
        exit_code: Arc<AtomicI32>,
        #[cfg(target_os = "macos")] map_sender: Option<Sender<WorkerMessage>>,
    ) -> Result<Self, io::Error> {
        let inode_alloc = Arc::new(InodeAllocator::new());
        let server = match passthrough_cfg {
            Some(cfg) if read_only => {
                let inner = PassthroughFsRo::new(cfg, inode_alloc.clone())?;
                FsServer::ReadOnly(Server::new(
                    AugmentFs::new(inner, &inode_alloc, virtual_entries)
                        .with_audit(audit)
                        .with_workload_ran_file(workload_ran_file),
                ))
            }
            Some(cfg) => {
                let inner = PassthroughFs::new(cfg, inode_alloc.clone())?;
                FsServer::ReadWrite(Server::new(
                    AugmentFs::new(inner, &inode_alloc, virtual_entries)
                        .with_audit(audit)
                        .with_workload_ran_file(workload_ran_file),
                ))
            }
            None => FsServer::Null(Server::new(
                AugmentFs::new(NullFs, &inode_alloc, virtual_entries)
                    .with_workload_ran_file(workload_ran_file),
            )),
        };
        Ok(Self {
            queues,
            queue_evts,
            interrupt,
            mem,
            allow_idmap,
            shm_region,
            server,
            stop_fd,
            exit_code,
            #[cfg(target_os = "macos")]
            map_sender,
            failed: 0,
        })
    }

    pub fn run(self) -> thread::JoinHandle<()> {
        thread::Builder::new()
            .name("fs worker".into())
            .spawn(|| self.work())
            .unwrap()
    }

    fn work(mut self) {
        let virtq_hpq_ev_fd = self.queue_evts[HPQ_INDEX].as_raw_fd();
        let virtq_req_ev_fd = self.queue_evts[REQ_INDEX].as_raw_fd();
        let stop_ev_fd = self.stop_fd.as_raw_fd();

        let epoll = Epoll::new().unwrap();

        let _ = epoll.ctl(
            ControlOperation::Add,
            virtq_hpq_ev_fd,
            &EpollEvent::new(EventSet::IN, virtq_hpq_ev_fd as u64),
        );
        let _ = epoll.ctl(
            ControlOperation::Add,
            virtq_req_ev_fd,
            &EpollEvent::new(EventSet::IN, virtq_req_ev_fd as u64),
        );
        let _ = epoll.ctl(
            ControlOperation::Add,
            stop_ev_fd,
            &EpollEvent::new(EventSet::IN, stop_ev_fd as u64),
        );

        loop {
            let mut epoll_events = vec![EpollEvent::new(EventSet::empty(), 0); 32];
            match epoll.wait(epoll_events.len(), -1, epoll_events.as_mut_slice()) {
                Ok(ev_cnt) => {
                    for event in &epoll_events[0..ev_cnt] {
                        let source = event.fd();
                        let event_set = event.event_set();
                        match event_set {
                            EventSet::IN if source == virtq_hpq_ev_fd => {
                                self.handle_event(HPQ_INDEX);
                            }
                            EventSet::IN if source == virtq_req_ev_fd => {
                                self.handle_event(REQ_INDEX);
                            }
                            EventSet::IN if source == stop_ev_fd => {
                                debug!("stopping worker thread");
                                let _ = self.stop_fd.read();
                                return;
                            }
                            _ => {
                                log::warn!(
                                    "Received unknown event: {event_set:?} from fd: {source:?}"
                                );
                            }
                        }
                    }
                }
                Err(e) => {
                    debug!("failed to consume muxer epoll event: {e}");
                }
            }
        }
    }

    fn handle_event(&mut self, queue_index: usize) {
        debug!("Fs: queue event: {queue_index}");
        if let Err(e) = self.queue_evts[queue_index].read() {
            error!("Failed to get queue event: {e:?}");
        }

        self.process_all(queue_index);
    }

    fn process_all(&mut self, queue_index: usize) {
        let mut more = false;
        loop {
            self.queues[queue_index]
                .disable_notification(&self.mem)
                .unwrap();

            let found = self.process_queue(queue_index);

            // An entry that is no request stays in the queue. Wait for the next event, or
            // it would be looked at for ever.
            if more && !found {
                if self.failed < MAX_FAILED_SAID {
                    self.failed += 1;
                    warn!("Fs: queue {queue_index} has an invalid entry");
                }
                let _ = self.queues[queue_index].enable_notification(&self.mem);
                break;
            }
            more = self.queues[queue_index]
                .enable_notification(&self.mem)
                .unwrap();
            if !more {
                break;
            }
        }
    }

    /// Returns whether there was a request.
    fn process_queue(&mut self, queue_index: usize) -> bool {
        let mut found = false;
        let queue = &mut self.queues[queue_index];
        while let Some(head) = queue.pop(&self.mem) {
            found = true;
            let reader = Reader::new(&self.mem, head.clone());
            let writer = Writer::new(&self.mem, head.clone());
            let len = match (reader, writer) {
                (Ok(reader), Ok(writer)) => self.server.handle_message(
                    reader,
                    writer,
                    self.allow_idmap,
                    &self.shm_region,
                    &self.exit_code,
                    #[cfg(target_os = "macos")]
                    &self.map_sender,
                ),
                (Err(e), _) => Err(FsError::QueueReader(e)),
                (_, Err(e)) => Err(FsError::QueueWriter(e)),
            };
            let len = len.unwrap_or_else(|e| {
                if self.failed < MAX_FAILED_SAID {
                    self.failed += 1;
                    error!("error handling message {}: {e:?}", self.failed);
                }
                let reader = Reader::new(&self.mem, head.clone());
                let writer = Writer::new(&self.mem, head.clone());
                match (reader, writer) {
                    (Ok(r), Ok(w)) => server::reply_failed(r, w),
                    _ => 0,
                }
            });

            if let Err(e) = queue.add_used(&self.mem, head.index, len as u32) {
                error!("failed to add used elements to the queue: {e:?}");
            }

            if queue.needs_notification(&self.mem).unwrap() {
                self.interrupt.signal_used_queue();
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::queue::tests::VirtQueue;
    use super::*;
    use crate::legacy::DummyIrqChip;
    use std::path::Path;
    use vm_memory::{Bytes, GuestAddress};

    const NEXT: u16 = 1;
    const WRITE: u16 = 2;
    const HEADER: u64 = 0x1000;
    const REPLY: u64 = 0x2000;

    /// One request in the queue: descriptors (address, length, flags), and its place.
    fn reply(descriptors: &[(u64, u32, u16)], head: u16, request: &[u32]) -> (u16, Vec<i32>) {
        reply_of((None, false), None, descriptors, head, request)
    }

    /// The same by the server of a folder (none: `NullFs`), read-only or not.
    fn reply_of(
        (folder, read_only): (Option<&Path>, bool),
        workload_ran_file: Option<PathBuf>,
        descriptors: &[(u64, u32, u16)],
        head: u16,
        request: &[u32],
    ) -> (u16, Vec<i32>) {
        let folder = folder.map(|dir| passthrough::Config {
            root_dir: dir.to_str().unwrap().into(),
            ..Default::default()
        });
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
        for (i, (addr, len, flags)) in descriptors.iter().enumerate() {
            vq.dtable[i].set(*addr, *len, *flags, i as u16 + 1);
        }
        for (i, word) in request.iter().enumerate() {
            let at = GuestAddress(HEADER + 4 * i as u64);
            mem.write_obj(*word, at).unwrap();
        }
        vq.avail.ring[0].set(head);
        vq.avail.idx.set(1);
        let interrupt = InterruptTransport::new(DummyIrqChip::new().into(), "fs".into());
        let queues = vec![vq.create_queue()];
        let mut worker = FsWorker::new(
            queues,
            Vec::new(),
            interrupt.unwrap(),
            mem.clone(),
            false,
            None,
            folder,
            read_only,
            Vec::new(),
            None,
            workload_ran_file,
            EventFd::new(0).unwrap(),
            Arc::default(),
            #[cfg(target_os = "macos")]
            None,
        )
        .unwrap();
        worker.process_all(0);
        let out = (0..4).map(|i| mem.read_obj(GuestAddress(REPLY + 4 * i)).unwrap());
        (vq.used.idx.get(), out.collect())
    }

    #[test]
    fn a_malformed_request_gets_an_error_and_the_next_one_its_turn() {
        // FUSE_READ of 4 bytes, by its header: length, opcode, unique, inode, ...
        let mut read = vec![80, 15, 7, 0, 1, 0, 0, 0, 0, 0];
        read.extend([0, 0, 0, 0, 4, 0, 0, 0, 0, 0]);
        let request = (HEADER, 80, NEXT);
        let eio = [16, -5, 7, 0];

        // A message that is cut short, or of no kind that there is.
        assert_eq!(
            reply(&[(HEADER, 44, NEXT), (REPLY, 64, WRITE)], 0, &read),
            (1, eio.to_vec())
        );
        // No room for a reply.
        assert_eq!(reply(&[request, (REPLY, 8, WRITE)], 0, &read).0, 1);
        assert_eq!(reply(&[(HEADER, 80, 0)], 0, &read).0, 1);
        // Memory that the guest does not have, and descriptors that are none.
        assert_eq!(reply(&[request, (0x100_0000, 64, WRITE)], 0, &read).0, 1);
        assert_eq!(
            reply(&[(0x100_0000, 80, NEXT), (REPLY, 64, WRITE)], 0, &read).0,
            1
        );
        // An entry that is no request: the server does not look at it for ever.
        assert_eq!(reply(&[request, (REPLY, 64, WRITE)], 99, &read).0, 0);
    }

    /// The init's ioctl on `/`: FUSE_IOCTL, by its header and `fuse_ioctl_in`.
    fn say_it_ran(server: (Option<&Path>, bool), file: Option<&Path>) -> Vec<i32> {
        let mut ioctl = vec![72, 39, 7, 0, 1, 0, 0, 0, 0, 0];
        ioctl.extend([0, 0, 0, 0x7603, 0, 0, 0, 0]);
        let descriptors = [(HEADER, 72, NEXT), (REPLY, 64, WRITE)];
        let (used, out) = reply_of(server, file.map(Into::into), &descriptors, 0, &ioctl);
        assert_eq!(used, 1);
        out
    }

    #[test]
    fn every_root_server_says_that_the_workload_ran() {
        let dir = std::env::temp_dir().join(format!("krun-ran-{}", std::process::id()));
        let share = dir.join("share");
        std::fs::create_dir_all(&share).unwrap();
        let ok = vec![32, 0, 7, 0];
        let servers = [(Some(&*share), false), (Some(&*share), true), (None, false)];
        for (n, server) in servers.into_iter().enumerate() {
            let file = dir.join(format!("ran-{n}"));
            assert_eq!(say_it_ran(server, Some(&file)), ok, "{server:?}");
            assert_eq!(std::fs::read(&file).unwrap(), b"1", "{server:?}");
            // Nobody asked for it: no error for the init to print.
            assert_eq!(say_it_ran(server, None), ok, "{server:?}");
        }
        // Nothing of it is in the guest's folder.
        assert_eq!(std::fs::read_dir(&share).unwrap().count(), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_sign_is_written_to_no_file_that_is_there() {
        let dir = std::env::temp_dir().join(format!("krun-ran-link-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (link, to, there) = (dir.join("link"), dir.join("to"), dir.join("there"));
        std::os::unix::fs::symlink(&to, &link).unwrap();
        std::fs::write(&there, "the user's").unwrap();
        for file in [&link, &there] {
            let eexist = vec![16, -libc::EEXIST, 7, 0];
            assert_eq!(say_it_ran((None, false), Some(file)), eexist);
        }
        assert!(!to.exists());
        assert_eq!(std::fs::read(&there).unwrap(), b"the user's");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
