//! The export thread of `-M`: the flows that expire are handed to one thread that sends them.
//!
//! Original: `sender.c` (`send_threaded()`, `threaded_send()` and `wait_for_export_threads()`).
//!
//! C starts a detached thread for every export and copies each flow for it.  Here one thread
//! lives as long as the program and owns the sockets.  The flows that expire have already been
//! taken out of the flow table, so they are moved to the thread (`Vec<Flow>`) and not copied.
//! The batches are sent in the order in which they are handed over, so the datagrams are the
//! same as without `-M`.  The queue holds a few batches; when it is full the caller waits, as
//! it waits for a slow send without `-M`.
//!
//! The counters of the export are kept by the thread in its own copy of the parameters and are
//! published to the main thread with atomic stores once per batch.  There is no lock.
use crate::common::{Flow, FlowTrackParameters, TimeVal};
use crate::exporter::{Destination, NetflowTarget, SendParameter, send_flows};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;

/// The number of batches that wait for the thread.
const QUEUE_BATCHES: usize = 16;

/// The flows to send and the values of the parameters that change while the program runs and
/// that the export reads: the times are those of the moment of the expiry, as without `-M`.
struct Batch {
    flows: Vec<Flow>,
    ifidx: u16,
    verbose: bool,
    system_boot_time: TimeVal,
    last_packet_time: TimeVal,
}

enum Message {
    Batch(Batch),
    Stop,
}

/// The counters that the thread publishes (it is the only one that writes them).
#[derive(Default)]
struct Counters {
    flows_exported: AtomicU64,
    flows_dropped: AtomicU64,
    packets_sent: AtomicU64,
    records_sent: AtomicU64,
}

pub struct ExportWorker {
    tx: SyncSender<Message>,
    handle: Mutex<Option<JoinHandle<()>>>,
    counters: Arc<Counters>,
}

impl ExportWorker {
    /// Starts the thread.  It owns `destinations`; `param` is the copy of the parameters that the
    /// export reads (the address of `-e`, the track level, ...).
    pub fn spawn(
        destinations: Vec<Destination>,
        version: u32,
        is_loadbalance: bool,
        param: &FlowTrackParameters,
    ) -> ExportWorker {
        let (tx, rx) = sync_channel::<Message>(QUEUE_BATCHES);
        let counters = Arc::new(Counters::default());
        let published = Arc::clone(&counters);
        let mut param = param.clone();
        let target = NetflowTarget {
            destinations,
            version,
            is_loadbalance,
        };
        let handle = std::thread::spawn(move || {
            while let Ok(Message::Batch(batch)) = rx.recv() {
                param.system_boot_time = batch.system_boot_time;
                param.last_packet_time = batch.last_packet_time;
                let flow_refs: Vec<&Flow> = batch.flows.iter().collect();
                let sp = SendParameter {
                    flows: &flow_refs,
                    target: &target,
                    ifidx: batch.ifidx,
                    param: &mut param,
                    verbose: batch.verbose,
                };
                // As in the expiry without -M: a failure counts two for each flow.
                if send_flows(sp) <= 0 {
                    param.flows_dropped += batch.flows.len() as u64 * 2;
                }
                published
                    .flows_exported
                    .store(param.flows_exported, Ordering::Relaxed);
                published
                    .flows_dropped
                    .store(param.flows_dropped, Ordering::Relaxed);
                published
                    .packets_sent
                    .store(param.packets_sent, Ordering::Relaxed);
                published
                    .records_sent
                    .store(param.records_sent, Ordering::Relaxed);
            }
        });
        ExportWorker {
            tx,
            handle: Mutex::new(Some(handle)),
            counters,
        }
    }

    /// Hands the flows over.  Returns false when the thread is gone; the flows are lost then.
    pub fn submit(
        &self,
        flows: Vec<Flow>,
        ifidx: u16,
        verbose: bool,
        param: &FlowTrackParameters,
    ) -> bool {
        let batch = Batch {
            flows,
            ifidx,
            verbose,
            system_boot_time: param.system_boot_time,
            last_packet_time: param.last_packet_time,
        };
        self.tx.send(Message::Batch(batch)).is_ok()
    }

    /// Writes the counters of the export into `param` (the thread is the only one that counts
    /// them, so they are set and not added).
    pub fn merge_counters(&self, param: &mut FlowTrackParameters) {
        param.flows_exported = self.counters.flows_exported.load(Ordering::Relaxed);
        param.flows_dropped = self.counters.flows_dropped.load(Ordering::Relaxed);
        param.packets_sent = self.counters.packets_sent.load(Ordering::Relaxed);
        param.records_sent = self.counters.records_sent.load(Ordering::Relaxed);
    }

    /// Waits until everything that was handed over is sent, and stops the thread.
    ///
    /// Original: `wait_for_export_threads()` in `sender.c`.
    pub fn finish(&self) {
        let handle = self.handle.lock().ok().and_then(|mut h| h.take());
        if let Some(handle) = handle {
            let _ = self.tx.send(Message::Stop);
            let _ = handle.join();
        }
    }
}

static WORKER: OnceLock<ExportWorker> = OnceLock::new();

/// Starts the export thread of the program (`-M`).  The destinations are moved out of `targets`:
/// from now on only the thread sends.  Call it after the fork of a daemon (a thread does not
/// survive a fork).
pub fn start(targets: &mut NetflowTarget, param: &FlowTrackParameters) {
    let destinations = std::mem::take(&mut targets.destinations);
    let worker = ExportWorker::spawn(destinations, targets.version, targets.is_loadbalance, param);
    let _ = WORKER.set(worker);
}

/// The export thread, when `-M` started it.
pub fn worker() -> Option<&'static ExportWorker> {
    WORKER.get()
}

/// Waits for the export thread and takes over its counters; nothing happens without `-M`.
pub fn finish(param: &mut FlowTrackParameters) {
    if let Some(worker) = WORKER.get() {
        worker.finish();
        worker.merge_counters(param);
    }
}

/// Takes over the counters of the export thread (see `ExportWorker::merge_counters()`); nothing
/// happens without `-M`.
pub fn merge_counters(param: &mut FlowTrackParameters) {
    if let Some(worker) = WORKER.get() {
        worker.merge_counters(param);
    }
}
