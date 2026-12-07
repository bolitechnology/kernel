// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright 2026 Boli and contributors.
//! GPU search backend (feature `gpu`, OpenCL). The device runs the per-trial work of the CPU path's hot loop: the two
//! BIP143 digests z_0 and z_1 from precomputed midstates and a slightly wide position-1 test on their top 64 bits. Every
//! trial it reports is repeated exactly on the CPU (`Table::hit`), and a real position-1 hit then takes the same slow path
//! as the CPU search (all digests, `evaluate`). The nonce walk is the CPU walk, so for one seed the GPU backend and the
//! one-thread CPU search find the same nonce. Written from the paper and from search.rs; see NOTICE.

use crate::predicate::challenge;
use crate::search::*;
use crate::sighash::Prepared;
use crate::u256;
use opencl3::command_queue::CommandQueue;
use opencl3::context::Context;
use opencl3::device::{get_all_devices, Device, CL_DEVICE_TYPE_GPU};
use opencl3::kernel::{ExecuteKernel, Kernel};
use opencl3::memory::{Buffer, CL_MEM_READ_ONLY, CL_MEM_READ_WRITE};
use opencl3::program::Program;
use opencl3::types::{cl_uint, cl_ulong, CL_BLOCKING};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const KERNEL: &str = include_str!("gpu_kernel.cl");
/// Reported trials a dispatch can hold. A dispatch that reports more is run again in two halves.
const HIT_CAP: usize = 1 << 16;
/// The top-64-bit test ignores borrows from the low 192 bits, the two reductions mod q and the doubling carry. Together
/// they move the top 64 bits of the challenge by at most 4 down or 2 up, and the window edge by at most 2; 8 covers both.
const SLACK: u64 = 8;

#[derive(Clone, Debug)]
pub struct GpuOptions {
    /// Index among the OpenCL GPU devices (see `devices`).
    pub device: usize,
    /// log2 of the trials per dispatch. Smaller dispatches leave gaps for other users of the GPU.
    pub batch_log2: u32,
    /// Sleep this long after every dispatch (0 = none), to share the device.
    pub pause_ms: u64,
}
impl Default for GpuOptions { fn default() -> Self { GpuOptions { device: 0, batch_log2: 26, pause_ms: 0 } } }

fn e<T: std::fmt::Display>(what: &str) -> impl Fn(T) -> String + '_ { move |x| format!("OpenCL {what}: {x}") }

/// Names of the OpenCL GPU devices, in the order `GpuOptions::device` indexes them.
pub fn devices() -> Result<Vec<String>, String> {
    let ids = get_all_devices(CL_DEVICE_TYPE_GPU).map_err(e("devices"))?;
    Ok(ids.into_iter().map(|id| { let d = Device::new(id); format!("{} ({})", d.name().unwrap_or_default().trim(), d.version().unwrap_or_default().trim()) }).collect())
}

/// A compiled kernel and its buffers for one job (one vault and spend template).
pub struct Scanner<'a> {
    job: &'a Job,
    pub device_name: String,
    queue: CommandQueue,
    kernel: Kernel,
    params: Buffer<cl_uint>,
    xs: Buffer<cl_ulong>,
    bitmap: Buffer<cl_uint>,
    count: Buffer<cl_uint>,
    hits: Buffer<cl_uint>,
    nx: cl_uint,
    radius: cl_ulong,
    radius2: cl_ulong,
    /// The nSequence the device's parameters are loaded for, with the CPU-side midstates for the exact re-check.
    loaded: Option<(u32, Vec<Prepared>)>,
    _context: Context,
}

impl<'a> Scanner<'a> {
    pub fn new(job: &'a Job, device: usize) -> Result<Scanner<'a>, String> {
        let ids = get_all_devices(CL_DEVICE_TYPE_GPU).map_err(e("devices"))?;
        let id = *ids.get(device).ok_or(format!("no OpenCL GPU device {device} ({} found)", ids.len()))?;
        let dev = Device::new(id);
        let device_name = dev.name().map_err(e("device name"))?.trim().to_string();
        let context = Context::from_device(&dev).map_err(e("context"))?;
        let queue = CommandQueue::create_default_with_properties(&context, 0, 0).map_err(e("queue"))?;
        // The message layout is fixed by the script contexts, so it is compiled in.
        let prep = job.prepared(SEQUENCE_BASE, 2);
        let opts = format!("-DNT0={} -DLTW0={} -DLTS0={} -DNT1={} -DLTW1={} -DLTS1={}",
            prep[0].ntail, prep[0].lt_off / 4, prep[0].lt_off % 4, prep[1].ntail, prep[1].lt_off / 4, prep[1].lt_off % 4);
        let program = Program::create_and_build_from_source(&context, KERNEL, &opts).map_err(e("build"))?;
        let kernel = Kernel::create(&program, "scan").map_err(e("kernel"))?;

        // Table: top 64 bits of every +-s_j (already sorted), and the window half-width of position 1 in the same unit.
        let xs_host: Vec<cl_ulong> = job.table.sorted.iter().map(|en| en.x[0]).collect();
        let radius = job.table.windows[0].hi[0].saturating_add(1 + SLACK).min(u64::MAX / 2);
        let radius2 = radius * 2;
        let mut bits = vec![0u32; 2048];
        for &x in &xs_host {
            let first = x.wrapping_sub(radius) >> 48;
            let steps = if radius >= 1 << 62 { 65535 } else { ((x.wrapping_add(radius) >> 48).wrapping_sub(first)) & 0xffff };
            for k in 0..=steps { let t = ((first + k) & 0xffff) as usize; bits[t >> 5] |= 1 << (t & 31); }
        }
        unsafe {
            let mut params = Buffer::<cl_uint>::create(&context, CL_MEM_READ_ONLY, 80, ptr::null_mut()).map_err(e("buffer"))?;
            let mut xs = Buffer::<cl_ulong>::create(&context, CL_MEM_READ_ONLY, xs_host.len(), ptr::null_mut()).map_err(e("buffer"))?;
            let mut bitmap = Buffer::<cl_uint>::create(&context, CL_MEM_READ_ONLY, 2048, ptr::null_mut()).map_err(e("buffer"))?;
            let count = Buffer::<cl_uint>::create(&context, CL_MEM_READ_WRITE, 1, ptr::null_mut()).map_err(e("buffer"))?;
            let hits = Buffer::<cl_uint>::create(&context, CL_MEM_READ_WRITE, HIT_CAP, ptr::null_mut()).map_err(e("buffer"))?;
            queue.enqueue_write_buffer(&mut xs, CL_BLOCKING, 0, &xs_host, &[]).map_err(e("write"))?;
            queue.enqueue_write_buffer(&mut bitmap, CL_BLOCKING, 0, &bits, &[]).map_err(e("write"))?;
            queue.enqueue_write_buffer(&mut params, CL_BLOCKING, 0, &[0u32; 80], &[]).map_err(e("write"))?;
            Ok(Scanner { job, device_name, queue, kernel, params, xs, bitmap, count, hits, nx: xs_host.len() as cl_uint, radius, radius2, loaded: None, _context: context })
        }
    }

    fn load(&mut self, seq: u32) -> Result<(), String> {
        if self.loaded.as_ref().map_or(false, |l| l.0 == seq) { return Ok(()); }
        let prep = self.job.prepared(seq, 2);
        let mut p = [0u32; 80];
        for (c, pr) in prep.iter().enumerate() {
            p[c * 40..c * 40 + 8].copy_from_slice(&pr.mid);
            for w in 0..16 * pr.ntail {
                let b = &pr.tail[w / 16][(w % 16) * 4..(w % 16) * 4 + 4];
                p[c * 40 + 8 + w] = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
            }
        }
        unsafe { self.queue.enqueue_write_buffer(&mut self.params, CL_BLOCKING, 0, &p, &[]).map_err(e("write"))?; }
        self.loaded = Some((seq, prep));
        Ok(())
    }

    /// Runs the kernel over `len` nLockTime values from `lt_start` for one nSequence. Returns the reported offsets in
    /// ascending order, or None if the device reported more than the hit buffer holds.
    pub fn coarse(&mut self, seq: u32, lt_start: u32, len: usize) -> Result<Option<Vec<u32>>, String> {
        self.load(seq)?;
        let cap = HIT_CAP as cl_uint;
        let mut n = [0u32; 1];
        unsafe {
            self.queue.enqueue_write_buffer(&mut self.count, CL_BLOCKING, 0, &[0u32], &[]).map_err(e("write"))?;
            let ev = ExecuteKernel::new(&self.kernel)
                .set_arg(&self.params).set_arg(&self.xs).set_arg(&self.nx).set_arg(&self.radius).set_arg(&self.radius2)
                .set_arg(&self.bitmap).set_arg(&lt_start).set_arg(&self.count).set_arg(&self.hits).set_arg(&cap)
                .set_global_work_size(len).enqueue_nd_range(&self.queue).map_err(e("enqueue"))?;
            self.queue.enqueue_read_buffer(&self.count, CL_BLOCKING, 0, &mut n, &[ev.get()]).map_err(e("read"))?;
            if n[0] as usize > HIT_CAP { return Ok(None); }
            let mut out = vec![0u32; n[0] as usize];
            if !out.is_empty() { self.queue.enqueue_read_buffer(&self.hits, CL_BLOCKING, 0, &mut out, &[]).map_err(e("read"))?; }
            out.sort_unstable();
            Ok(Some(out))
        }
    }

    /// The exact position-1 test of the CPU path for one nonce of the loaded nSequence.
    fn exact(&self, lt: u32) -> bool {
        let prep = &self.loaded.as_ref().unwrap().1;
        let z0 = u256::from_words(&prep[0].hash_words(lt));
        let z1 = u256::from_words(&prep[1].hash_words(lt));
        self.job.table.hit(&challenge(&z0, &z1), 0)
    }

    /// Position-1 hits (exact) among the walk's trials [n0, n0 + len), which must share one nSequence. Splits the range
    /// when the device reports more trials than one dispatch can hold. Also returns the device's report count.
    pub fn first_hits(&mut self, n0: u64, len: u64) -> Result<(Vec<u64>, u64), String> {
        let (seq, lt0) = nonce_of(n0);
        assert_eq!(nonce_of(n0 + len - 1).0, seq, "range crosses an nSequence boundary");
        match self.coarse(seq, lt0, len as usize)? {
            Some(c) => { let n = c.len() as u64; Ok((c.into_iter().filter(|&i| self.exact(lt0 + i)).map(|i| n0 + i as u64).collect(), n)) }
            None => {
                if len == 1 { return Err("hit buffer overflow on a single trial".into()); }
                let half = len / 2;
                let (mut a, na) = self.first_hits(n0, half)?;
                let (b, nb) = self.first_hits(n0 + half, len - half)?;
                a.extend(b);
                Ok((a, na + nb))
            }
        }
    }
}

/// The search on a GPU. Same contract as `search::solve`; `o.threads`, `o.midstate`, `o.sorted` and `o.lazy` do not apply.
pub fn solve_gpu(job: &Job, o: &Options, g: &GpuOptions, cancel: &AtomicBool, progress: &(dyn Fn(Progress) + Sync)) -> Result<Solved, SolveError> {
    let start = Instant::now();
    let mut sc = Scanner::new(job, g.device).map_err(SolveError::Invalid)?;
    let span = 1u64 << LOCKTIME_SPAN_LOG2;
    let mut batch = 1u64 << g.batch_log2.clamp(10, 30);
    let mut n = walk_start(o.seed);
    let mut trials = 0u64;
    let mut last = Instant::now();
    loop {
        if cancel.load(Ordering::Relaxed) { return Err(SolveError::Cancelled { trials }); }
        if o.max_trials != 0 && trials >= o.max_trials { return Err(SolveError::Exhausted { trials }); }
        let mut len = batch.min(span - (n & (span - 1)));
        if o.max_trials != 0 { len = len.min(o.max_trials - trials); }
        let (seq, lt0) = nonce_of(n);
        let coarse = match sc.coarse(seq, lt0, len as usize).map_err(SolveError::Invalid)? {
            Some(c) => c,
            None => { batch = (batch / 2).max(1); continue; } // too many reports for one dispatch: smaller dispatches from here on
        };
        for i in coarse {
            let lt = lt0 + i;
            if sc.exact(lt) && verify_candidate(job, seq, lt).is_some() {
                return finish(job, seq, lt, trials + i as u64 + 1, start.elapsed());
            }
        }
        trials += len;
        n += len;
        if last.elapsed() >= Duration::from_millis(250) {
            last = Instant::now();
            progress(Progress { trials, elapsed: start.elapsed(), rate: trials as f64 / start.elapsed().as_secs_f64() });
        }
        if g.pause_ms > 0 { std::thread::sleep(Duration::from_millis(g.pause_ms)); }
    }
}
