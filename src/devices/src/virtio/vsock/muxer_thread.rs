use std::collections::HashMap;
use std::os::unix::io::RawFd;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;

use super::super::Queue as VirtQueue;
use super::muxer::{drain_rxq, ProxyMap};
use super::muxer_rxq::MuxerRxQ;
use super::proxy::{NewProxyType, Proxy, ProxyRemoval, ProxyUpdate};
use super::tsi_stream::TsiStreamProxy;

use crate::virtio::vsock::defs;
use crate::virtio::vsock::reaper::Later;
use crate::virtio::vsock::unix::{UnixAcceptorProxy, UnixProxy};
use crate::virtio::InterruptTransport;
use crossbeam_channel::Sender;
use rand::{rng, rngs::ThreadRng, Rng};
use utils::epoll::{ControlOperation, Epoll, EpollEvent, EventSet};
use vm_memory::GuestMemoryMmap;

pub struct MuxerThread {
    cid: u64,
    pub epoll: Epoll,
    rxq: Arc<Mutex<MuxerRxQ>>,
    proxy_map: ProxyMap,
    mem: GuestMemoryMmap,
    queue: Arc<Mutex<VirtQueue>>,
    interrupt: InterruptTransport,
    reaper_sender: Sender<Later>,
    unix_ipc_port_map: HashMap<u32, (PathBuf, bool)>,
}

impl MuxerThread {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cid: u64,
        epoll: Epoll,
        rxq: Arc<Mutex<MuxerRxQ>>,
        proxy_map: ProxyMap,
        mem: GuestMemoryMmap,
        queue: Arc<Mutex<VirtQueue>>,
        interrupt: InterruptTransport,
        reaper_sender: Sender<Later>,
        unix_ipc_port_map: HashMap<u32, (PathBuf, bool)>,
    ) -> Self {
        MuxerThread {
            cid,
            epoll,
            rxq,
            proxy_map,
            mem,
            queue,
            interrupt,
            reaper_sender,
            unix_ipc_port_map,
        }
    }

    pub fn run(self) {
        thread::Builder::new()
            .name("vsock muxer".into())
            .spawn(|| self.work())
            .unwrap();
    }

    pub fn update_polling(&self, id: u64, fd: RawFd, evset: EventSet) {
        debug!("update_polling id={id} fd={fd:?} evset={evset:?}");
        let _ = self
            .epoll
            .ctl(ControlOperation::Delete, fd, &EpollEvent::default());
        if !evset.is_empty() {
            let _ = self
                .epoll
                .ctl(ControlOperation::Add, fd, &EpollEvent::new(evset, id));
        }
    }

    fn process_proxy_update(&self, id: u64, update: ProxyUpdate, thread_rng: &mut ThreadRng) {
        if let Some(polling) = update.polling {
            self.update_polling(polling.0, polling.1, polling.2);
        }

        if update.check_later {
            let _ = self.reaper_sender.send(Later::Check(id));
        }

        match update.remove_proxy {
            ProxyRemoval::Keep => {}
            ProxyRemoval::Immediate => {
                warn!("immediately removing proxy: {id}");
                self.proxy_map.write().unwrap().remove(&id);
            }
            ProxyRemoval::Deferred => {
                warn!("deferring proxy removal: {id}");
                if self.reaper_sender.send(Later::Remove(id)).is_err() {
                    self.proxy_map.write().unwrap().remove(&id);
                }
            }
        }

        let mut should_signal = update.signal_queue;

        if let Some((peer_port, accept_fd, family, proxy_type)) = update.new_proxy {
            let local_port: u32 = thread_rng.random_range(1024..u32::MAX);
            let new_id: u64 = ((peer_port as u64) << 32) | (local_port as u64);
            let new_proxy: Box<dyn Proxy> = match proxy_type {
                NewProxyType::Tcp => Box::new(TsiStreamProxy::new_reverse(
                    new_id,
                    self.cid,
                    id,
                    family,
                    local_port,
                    peer_port,
                    accept_fd,
                    self.mem.clone(),
                    self.queue.clone(),
                    self.rxq.clone(),
                )),
                NewProxyType::Unix => Box::new(UnixProxy::new_reverse(
                    new_id,
                    self.cid,
                    local_port,
                    peer_port,
                    accept_fd,
                    self.mem.clone(),
                    self.queue.clone(),
                    self.rxq.clone(),
                )),
            };
            self.proxy_map
                .write()
                .unwrap()
                .insert(new_id, Mutex::new(new_proxy));
            if let Some(proxy) = self.proxy_map.read().unwrap().get(&new_id) {
                proxy.lock().unwrap().push_op_request();
            };
            should_signal = true;
        }

        if should_signal {
            debug!("signal IRQ");
            self.interrupt.signal_used_queue();
        }
    }

    fn create_lisening_ipc_sockets(&self) {
        for (port, (path, do_listen)) in &self.unix_ipc_port_map {
            if !do_listen {
                continue;
            }
            let id = ((*port as u64) << 32) | (defs::TSI_PROXY_PORT as u64);
            let proxy = match UnixAcceptorProxy::new(id, path, *port) {
                Ok(proxy) => proxy,
                Err(e) => {
                    warn!("Failed to create listening proxy at {path:?}: {e:?}");
                    continue;
                }
            };
            self.proxy_map
                .write()
                .unwrap()
                .insert(id, Mutex::new(Box::new(proxy)));
            if let Some(proxy) = self.proxy_map.read().unwrap().get(&id) {
                self.update_polling(id, proxy.lock().unwrap().as_raw_fd(), EventSet::IN);
            };
        }
    }

    fn work(self) {
        let mut thread_rng = rng();
        self.create_lisening_ipc_sockets();
        loop {
            if drain_rxq(self.cid, &self.rxq, &self.queue, &self.mem) {
                self.interrupt.signal_used_queue();
            }

            let mut epoll_events = vec![EpollEvent::new(EventSet::empty(), 0); 32];
            match self
                .epoll
                .wait(epoll_events.len(), -1, epoll_events.as_mut_slice())
            {
                Ok(ev_cnt) => {
                    for ev in &epoll_events[0..ev_cnt] {
                        debug!("Event: ev.data={} ev.fd={}", ev.data(), ev.fd());
                        let evset = EventSet::from_bits(ev.events).unwrap();
                        let id = ev.data();

                        let update = self.proxy_map.read().unwrap().get(&id).map(|proxy_lock| {
                            let mut proxy = proxy_lock.lock().unwrap();
                            let mut update = proxy.process_event(evset);
                            // While it is locked: later, it could undo what the
                            // device's thread has asked for since.
                            if let Some((id, fd, evset)) = update.polling.take() {
                                self.update_polling(id, fd, evset);
                            }
                            update
                        });

                        if let Some(update) = update {
                            self.process_proxy_update(id, update, &mut thread_rng);
                        }
                    }
                }
                Err(e) => {
                    debug!("failed to consume muxer epoll event: {e}");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::queue::tests::VirtQueue as Rings;
    use super::super::muxer::{push_packet, MuxerRx};
    use super::*;
    use vm_memory::{Bytes, GuestAddress};

    const BUFFER: u32 = 4096;

    /// The guest port of the packet in buffer `n` (`dst_port` of its header).
    fn port_in(mem: &GuestMemoryMmap, n: u64) -> u32 {
        mem.read_obj(GuestAddress(0x10000 + n * BUFFER as u64 + 20))
            .unwrap()
    }

    /// What waits because the guest has no buffer goes in its order once it has some,
    /// however often there was none: a reset does not overtake the answer before it.
    #[test]
    fn what_waited_for_a_buffer_goes_in_its_order() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x20000)]).unwrap();
        let rings = Rings::new(GuestAddress(0), &mem, 16);
        for n in 0..4 {
            rings.dtable[n].set(0x10000 + n as u64 * BUFFER as u64, BUFFER, 2, 0);
            rings.avail.ring[n].set(n as u16);
        }
        let queue = Mutex::new(rings.create_queue());
        let rxq = Mutex::new(MuxerRxQ::new());
        for peer_port in 1..=4 {
            rxq.lock().unwrap().push(MuxerRx::Reset {
                local_port: 5000,
                peer_port,
            });
        }

        assert!(!drain_rxq(3, &rxq, &queue, &mem));
        rings.avail.idx.set(1);
        assert!(drain_rxq(3, &rxq, &queue, &mem));
        assert!(!drain_rxq(3, &rxq, &queue, &mem));
        assert_eq!(rxq.lock().unwrap().len(), 3);
        rings.avail.idx.set(4);
        assert!(drain_rxq(3, &rxq, &queue, &mem));
        assert_eq!([0, 1, 2, 3].map(|n| port_in(&mem, n)), [1, 2, 3, 4]);
        assert!(rxq.lock().unwrap().is_empty());
        assert!(!drain_rxq(3, &rxq, &queue, &mem));
    }

    /// A packet that waits for a buffer is not overtaken by one that comes when there is
    /// one: the guest believes the last counter it gets, and with an older one it may
    /// have no room to send, for good.
    #[test]
    fn what_waits_is_not_overtaken() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x20000)]).unwrap();
        let rings = Rings::new(GuestAddress(0), &mem, 16);
        for n in 0..3 {
            rings.dtable[n].set(0x10000 + n as u64 * BUFFER as u64, BUFFER, 2, 0);
            rings.avail.ring[n].set(n as u16);
        }
        let queue = Arc::new(Mutex::new(rings.create_queue()));
        let rxq = Arc::new(Mutex::new(MuxerRxQ::new()));
        let (local_port, peer_port) = (5000, 1024);
        let request = MuxerRx::CreditRequest {
            local_port,
            peer_port,
            fwd_cnt: 100,
        };
        let update = |fwd_cnt| MuxerRx::CreditUpdate {
            local_port,
            peer_port,
            fwd_cnt,
        };
        push_packet(3, request, &rxq, &queue, &mem);
        rings.avail.idx.set(3);
        push_packet(3, update(200), &rxq, &queue, &mem);
        push_packet(3, update(300), &rxq, &queue, &mem);
        let told = |n: u64| -> u32 {
            mem.read_obj(GuestAddress(0x10000 + n * BUFFER as u64 + 40))
                .unwrap()
        };
        assert_eq!([0, 1, 2].map(told), [100, 200, 300]);
        assert!(rxq.lock().unwrap().is_empty());
    }
}
