// SPDX-License-Identifier: MIT OR Apache-2.0
//! measured-runtime: the measured runtime for a guard component and the verifier module.
//!
//!   measured-runtime measure --guard G --verifier V
//!   measured-runtime run     --guard G --verifier V [--expect MEASUREMENT]      (JSON lines on stdin and stdout)
//!   measured-runtime attest  --guard G --verifier V --tcti T --state DIR --context JSON [--pcr 15]
//!
//! The guard is a WebAssembly component and the verifier a core module. Both are instantiated with an empty
//! linker: a module that imports anything (WASI included) does not start. Each call gets a fresh instance, a
//! memory cap and a fuel budget. `attest` extends the measurement into a TPM PCR and returns a quote over it.
//! The TPM is reached through tpm2-tools with the TCTI the caller names; a hardware device is refused unless
//! `--allow-hardware-tpm` is given.

use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use wasmtime::component::{Component, Linker as ComponentLinker};
use wasmtime::{Config, Engine, Instance, Module, Store, StoreLimits, StoreLimitsBuilder};

const RUNTIME: &str = concat!("measured-runtime/", env!("CARGO_PKG_VERSION"));
const MEMORY_CAP: usize = 256 * 1024 * 1024;
const FUEL: u64 = 20_000_000_000;
/// Where the attestation key is kept in the TPM (owner hierarchy, persistent).
const AK_HANDLE: &str = "0x8101b011";
const MAX_INPUT: usize = 8 * 1024 * 1024;

type Res<T> = Result<T, String>;
fn err<E: std::fmt::Display>(what: &str) -> impl Fn(E) -> String + '_ {
    move |e| format!("{what}: {e}")
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn sha256(b: &[u8]) -> Vec<u8> {
    Sha256::digest(b).to_vec()
}

struct Measured {
    guard: Vec<u8>,
    verifier: Vec<u8>,
    guard_sha256: String,
    verifier_sha256: String,
    /// SHA-256 over a fixed label and both hashes: the value extended into the PCR.
    value: Vec<u8>,
}

fn measure(guard: &Path, verifier: &Path) -> Res<Measured> {
    let g = std::fs::read(guard).map_err(err("guard"))?;
    let v = std::fs::read(verifier).map_err(err("verifier"))?;
    let (gh, vh) = (hex(&sha256(&g)), hex(&sha256(&v)));
    let value = sha256(format!("runtime-measurement/2\n{gh}\n{vh}\n").as_bytes());
    Ok(Measured { guard: g, verifier: v, guard_sha256: gh, verifier_sha256: vh, value })
}

fn measurement_json(m: &Measured) -> Value {
    json!({ "runtime": RUNTIME, "guard_sha256": m.guard_sha256, "verifier_sha256": m.verifier_sha256, "value": hex(&m.value) })
}

struct Limits(StoreLimits);

struct Sandbox {
    engine: Engine,
    guard: Component,
    verifier_bytes: Vec<u8>,
    verifier: std::sync::OnceLock<Module>,
}

impl Sandbox {
    fn new(m: &Measured) -> Res<Sandbox> {
        let mut config = Config::new();
        config.consume_fuel(true);
        let engine = Engine::new(&config).map_err(err("engine"))?;
        let guard = Component::from_binary(&engine, &m.guard).map_err(err("the guard is not a component"))?;
        Ok(Sandbox { engine, guard, verifier_bytes: m.verifier.clone(), verifier: std::sync::OnceLock::new() })
    }

    /// The verifier module, compiled at first use. A module that imports anything is refused.
    fn verifier_module(&self) -> Res<&Module> {
        if self.verifier.get().is_none() {
            let module = Module::from_binary(&self.engine, &self.verifier_bytes).map_err(err("the verifier is not a module"))?;
            if module.imports().count() != 0 {
                return Err("the verifier imports something; it must import nothing".into());
            }
            let _ = self.verifier.set(module);
        }
        Ok(self.verifier.get().expect("set above"))
    }

    fn store(&self) -> Res<Store<Limits>> {
        let limits = StoreLimitsBuilder::new().memory_size(MEMORY_CAP).instances(4).memories(4).tables(8).trap_on_grow_failure(false).build();
        let mut store = Store::new(&self.engine, Limits(limits));
        store.limiter(|s| &mut s.0);
        store.set_fuel(FUEL).map_err(err("fuel"))?;
        Ok(store)
    }

    /// A fresh instance of the guard component with nothing to import.
    fn guard(&self, kind: &str, input: &str) -> Res<String> {
        let mut store = self.store()?;
        let linker = ComponentLinker::<Limits>::new(&self.engine);
        let instance = linker.instantiate(&mut store, &self.guard).map_err(err("the guard did not start"))?;
        let run = instance.get_typed_func::<(&str, &str), (String,)>(&mut store, "run").map_err(err("the guard has no run"))?;
        let (out,) = run.call(&mut store, (kind, input)).map_err(err("the guard stopped"))?;
        Ok(out)
    }

    /// A fresh instance of the verifier module (ABI: pc_alloc, pc_run, pc_result_len, pc_free).
    fn verifier(&self, kind: &str, input: &str) -> Res<String> {
        let mut store = self.store()?;
        let instance = Instance::new(&mut store, self.verifier_module()?, &[]).map_err(err("the verifier did not start"))?;
        let memory = instance.get_memory(&mut store, "memory").ok_or("the verifier exports no memory")?;
        let alloc = instance.get_typed_func::<u32, u32>(&mut store, "pc_alloc").map_err(err("pc_alloc"))?;
        let run = instance.get_typed_func::<(u32, u32, u32, u32), u32>(&mut store, "pc_run").map_err(err("pc_run"))?;
        let len = instance.get_typed_func::<u32, u32>(&mut store, "pc_result_len").map_err(err("pc_result_len"))?;
        let put = |store: &mut Store<Limits>, bytes: &[u8]| -> Res<u32> {
            let p = alloc.call(&mut *store, bytes.len() as u32).map_err(err("the verifier stopped"))?;
            memory.write(&mut *store, p as usize, bytes).map_err(err("write"))?;
            Ok(p)
        };
        let kp = put(&mut store, kind.as_bytes())?;
        let ip = put(&mut store, input.as_bytes())?;
        let rp = run.call(&mut store, (kp, kind.len() as u32, ip, input.len() as u32)).map_err(err("the verifier stopped"))?;
        let total = len.call(&mut store, rp).map_err(err("the verifier stopped"))? as usize;
        if total < 4 {
            return Err("the verifier returned a malformed result".into());
        }
        let mut out = vec![0u8; total - 4];
        memory.read(&store, rp as usize + 4, &mut out).map_err(err("read"))?;
        String::from_utf8(out).map_err(err("the verifier's answer is not UTF-8"))
    }
}

fn serve(sandbox: &Sandbox, m: &Measured) -> Res<()> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = line.map_err(err("stdin"))?;
        if line.trim().is_empty() {
            continue;
        }
        let answer = (|| -> Res<Value> {
            if line.len() > MAX_INPUT {
                return Err("the request is too large".into());
            }
            let req: Value = serde_json::from_str(&line).map_err(err("the request is not JSON"))?;
            let kind = req.get("kind").and_then(Value::as_str).ok_or("kind is a string")?;
            let input = req.get("input").and_then(Value::as_str).ok_or("input is JSON text in a string")?;
            let output = match req.get("target").and_then(Value::as_str) {
                Some("guard") => sandbox.guard(kind, input)?,
                Some("verifier") => sandbox.verifier(kind, input)?,
                _ => return Err("target is guard or verifier".into()),
            };
            Ok(json!({ "ok": true, "output": output, "input_sha256": hex(&sha256(input.as_bytes())), "output_sha256": hex(&sha256(output.as_bytes())), "measurement": hex(&m.value) }))
        })()
        .unwrap_or_else(|e| json!({ "ok": false, "error": e }));
        writeln!(stdout, "{answer}").map_err(err("stdout"))?;
        stdout.flush().map_err(err("stdout"))?;
    }
    Ok(())
}

fn tpm(tcti: &str, tool: &str, args: &[&str]) -> Res<Vec<u8>> {
    let out = Command::new(tool).args(args).env("TPM2TOOLS_TCTI", tcti).output().map_err(err(tool))?;
    if !out.status.success() {
        return Err(format!("{tool} failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(out.stdout)
}

/// The PCR after the events in the log: start at zero, then SHA-256(previous || event) for each.
fn replay(events: &[String]) -> Res<Vec<u8>> {
    let mut v = vec![0u8; 32];
    for e in events {
        let bytes: Vec<u8> = (0..e.len() / 2).map(|i| u8::from_str_radix(&e[2 * i..2 * i + 2], 16)).collect::<Result<_, _>>().map_err(err("event log"))?;
        v = sha256(&[v, bytes].concat());
    }
    Ok(v)
}

fn attest(m: &Measured, tcti: &str, state: &Path, pcr: u32, context: &str) -> Res<Value> {
    let context: Value = serde_json::from_str(context).map_err(err("--context is JSON"))?;
    // The qualifying data of the quote is the hash of the context text exactly as serde_json writes it (keys sorted).
    let context_text = context.to_string();
    let qualifying = hex(&sha256(context_text.as_bytes()));
    std::fs::create_dir_all(state).map_err(err("state"))?;
    let p = |n: &str| -> String { state.join(n).to_string_lossy().into_owned() };
    // The attestation key is made once and kept in the TPM at a persistent handle. Transient objects are flushed after
    // every step: there is no resource manager between this launcher and the TPM.
    let flush = || tpm(tcti, "tpm2_flushcontext", &["-t"]);
    if !state.join("ak.pem").exists() {
        flush()?;
        tpm(tcti, "tpm2_createek", &["-c", &p("ek.ctx"), "-G", "ecc", "-u", &p("ek.pub")])?;
        flush()?;
        tpm(tcti, "tpm2_createak", &["-C", &p("ek.ctx"), "-c", &p("ak.ctx"), "-G", "ecc", "-g", "sha256", "-s", "ecdsa", "-u", &p("ak.pub.pem"), "-f", "pem", "-n", &p("ak.name")])?;
        flush()?;
        tpm(tcti, "tpm2_evictcontrol", &["-C", "o", "-c", &p("ak.ctx"), AK_HANDLE])?;
        flush()?;
        std::fs::rename(state.join("ak.pub.pem"), state.join("ak.pem")).map_err(err("ak.pem"))?;
    }
    // The event log lists what this launcher extended since the TPM was reset. It must live where a reboot clears it.
    let log_path = state.join(format!("pcr{pcr}.log"));
    let mut events: Vec<String> = std::fs::read_to_string(&log_path).unwrap_or_default().lines().map(str::to_string).filter(|l| !l.is_empty()).collect();
    let value = hex(&m.value);
    if events.last() != Some(&value) {
        tpm(tcti, "tpm2_pcrextend", &[&format!("{pcr}:sha256={value}")])?;
        events.push(value);
        std::fs::write(&log_path, events.join("\n") + "\n").map_err(err("event log"))?;
    }
    flush()?;
    tpm(tcti, "tpm2_quote", &["-c", AK_HANDLE, "-l", &format!("sha256:{pcr}"), "-q", &qualifying, "-g", "sha256", "-m", &p("quote.msg"), "-s", &p("quote.sig"), "-f", "plain"])?;
    flush()?;
    let b64 = |n: &str| -> Res<String> { Ok(base64::engine::general_purpose::STANDARD.encode(std::fs::read(state.join(n)).map_err(err(n))?)) };
    let expected = replay(&events)?;
    Ok(json!({
        "format": "runtime-attestation/2",
        "measurement": measurement_json(m),
        "context": context,
        "tpm": {
            "pcr": pcr, "bank": "sha256", "event_log": events, "pcr_value": hex(&expected),
            "quote": b64("quote.msg")?, "signature": b64("quote.sig")?, "signature_format": "ecdsa-der",
            "ak_public_pem": std::fs::read_to_string(state.join("ak.pem")).map_err(err("ak.pem"))?,
            "tcti": tcti.split(':').next().unwrap_or(""),
        },
    }))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let flag = |name: &str| -> Option<String> { args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned() };
    let need = |name: &str| -> Res<String> { flag(name).ok_or(format!("{name} is needed")) };
    let result = (|| -> Res<()> {
        let command = args.get(1).map(String::as_str).unwrap_or("");
        if !["measure", "run", "attest"].contains(&command) {
            return Err("usage: measured-runtime measure|run|attest --guard G --verifier V ...".into());
        }
        let m = measure(&PathBuf::from(need("--guard")?), &PathBuf::from(need("--verifier")?))?;
        if let Some(expect) = flag("--expect") {
            if expect != hex(&m.value) {
                return Err(format!("the measurement is {}, not the expected {expect}", hex(&m.value)));
            }
        }
        // The modules must load in the sandbox before anything is measured into a TPM or served.
        let sandbox = Sandbox::new(&m)?;
        match command {
            "measure" => {
                sandbox.verifier_module()?;
                println!("{}", measurement_json(&m))
            }
            "run" => serve(&sandbox, &m)?,
            _ => {
                let tcti = need("--tcti")?;
                if (tcti.starts_with("device") || tcti.starts_with("tabrmd")) && !args.iter().any(|a| a == "--allow-hardware-tpm") {
                    return Err("this TCTI reaches a hardware TPM; pass --allow-hardware-tpm to use it".into());
                }
                sandbox.verifier_module()?;
                let pcr: u32 = flag("--pcr").unwrap_or("15".into()).parse().map_err(err("--pcr"))?;
                if pcr > 23 {
                    return Err("--pcr is 0 to 23".into());
                }
                println!("{}", attest(&m, &tcti, &PathBuf::from(need("--state")?), pcr, &need("--context")?)?);
            }
        }
        Ok(())
    })();
    if let Err(e) = result {
        eprintln!("measured-runtime: {e}");
        std::process::exit(1);
    }
}
