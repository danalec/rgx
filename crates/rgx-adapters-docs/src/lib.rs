// SPDX-License-Identifier: AGPL-3.0-only

//! External-tool adapters (`soffice` for `.pub`, `tesseract` + optional `pdftoppm`/`pdftocairo` for `*.ocr.*`).
//! Each adapter probes `PATH` lazily in `available()` and skips cleanly when absent.

use rgx_core::Adapter;
#[cfg(any(feature = "soffice", feature = "ocr"))]
use rgx_core::{Context, Outcome, Result, bail};
#[cfg(any(feature = "soffice", feature = "ocr"))]
use std::io::Read;
#[cfg(feature = "ocr")]
use std::io::Write;
#[cfg(any(feature = "soffice", feature = "ocr"))]
use std::process::{Command, Stdio};
#[cfg(any(feature = "soffice", feature = "ocr"))]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(any(feature = "soffice", feature = "ocr"))]
use std::thread;
#[cfg(any(feature = "soffice", feature = "ocr"))]
use std::time::{Duration, Instant};

#[cfg(any(feature = "soffice", feature = "ocr", test))]
fn is_sensitive_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    const PREFIXES: &[&str] = &[
        "OPENAI_",
        "ANTHROPIC_",
        "GEMINI_",
        "AWS_",
        "AZURE_",
        "GHYDRA_",
        "AHK_MCP_",
        "RGX_MCP_",
    ];
    if PREFIXES.iter().any(|p| upper.starts_with(p)) {
        return true;
    }
    if matches!(
        upper.as_str(),
        "GOOGLE_API_KEY" | "GITHUB_TOKEN" | "GH_TOKEN" | "NPM_TOKEN"
    ) {
        return true;
    }
    const SUFFIXES: &[&str] = &[
        "_TOKEN",
        "_SECRET",
        "_API_KEY",
        "_ACCESS_KEY",
        "_PRIVATE_KEY",
        "_PASSWORD",
        "_PASSWD",
    ];
    SUFFIXES.iter().any(|s| upper.ends_with(s))
}

#[cfg(any(feature = "soffice", feature = "ocr"))]
fn sanitize_command_env(cmd: &mut Command) {
    let disabled = std::env::var("RGX_NO_SANITIZE_ENV")
        .map(|v| {
            let t = v.trim();
            t == "1" || t.eq_ignore_ascii_case("true")
        })
        .unwrap_or(false);
    if disabled {
        return;
    }
    for (k, _) in std::env::vars_os() {
        if let Some(s) = k.to_str()
            && is_sensitive_env_name(s)
        {
            cmd.env_remove(&k);
        }
    }
}
/// Per-invocation subprocess wall-clock timeout.
#[cfg(any(feature = "soffice", feature = "ocr"))]
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Hard cap on stdout/stderr read from an external tool subprocess.
#[cfg(any(feature = "soffice", feature = "ocr"))]
const MAX_PROC_OUT: u64 = 32 << 20;

#[cfg(feature = "soffice")]
struct TempFileGuard(std::path::PathBuf);
#[cfg(feature = "soffice")]
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(any(feature = "soffice", feature = "ocr"))]
struct TempDirGuard(std::path::PathBuf);
#[cfg(any(feature = "soffice", feature = "ocr"))]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn adapters() -> Vec<Box<dyn Adapter>> {
    vec![
        #[cfg(feature = "soffice")]
        Box::new(Soffice),
        #[cfg(feature = "ocr")]
        Box::new(ocr()),
    ]
}

/// Adapter that pipes bytes to a tool's stdin and captures stdout.
#[cfg(feature = "ocr")]
pub struct ProcAdapter {
    name: &'static str,
    /// candidate binary names, first hit on PATH wins
    binaries: &'static [&'static str],
    /// argv built from the original path (informational — data goes via stdin)
    args: fn(&str) -> Vec<String>,
    exts: &'static [&'static str],
    /// optional post-processing of captured stdout
    post: fn(Vec<u8>) -> Vec<u8>,
    /// Optional input splitter (e.g. extracting/rasterising PDF pages before OCR).
    preprocess: fn(&[u8], Option<&str>) -> Option<Prepared>,
    /// wall-clock budget per invocation; a run that exceeds it is killed
    timeout: Duration,
    /// Optional rasteriser override for tests (`None` probes `PATH` lazily).
    rasteriser_override: Option<Option<&'static str>>,
}

/// Preprocessed OCR inputs and diagnostic notes.
#[cfg(feature = "ocr")]
pub struct Prepared {
    /// The payloads the tool will be run on, one invocation each.
    pub inputs: Vec<Vec<u8>>,
    /// Unsupported page filters skipped before OCR, with reasons.
    pub skipped: Vec<String>,
    /// Diagnostic notes emitted into the extracted output.
    pub notes: Vec<String>,
}

#[cfg(any(feature = "soffice", feature = "ocr"))]
fn which(binary: &str) -> bool {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    // Cache `PATH` lookups across files.
    static CACHE: OnceLock<Mutex<HashMap<String, bool>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(&hit) = cache.lock().unwrap().get(binary) {
        return hit;
    }
    let found = which_uncached(binary);
    cache.lock().unwrap().insert(binary.to_string(), found);
    found
}

#[cfg(any(feature = "soffice", feature = "ocr"))]
fn which_uncached(binary: &str) -> bool {
    if binary.contains('/') || binary.contains('\\') {
        return std::path::Path::new(binary).exists();
    }
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    // On WSL2, skip `/mnt/*` 9p entries unless `RGX_WSL_SEARCH_WIN_PATH` is set.
    #[cfg(target_os = "linux")]
    let skip_wsl_mnt = std::env::var_os("WSL_DISTRO_NAME").is_some()
        && std::env::var_os("RGX_WSL_SEARCH_WIN_PATH").is_none();
    std::env::split_paths(&path_var).any(|dir| {
        #[cfg(target_os = "linux")]
        if skip_wsl_mnt && dir.starts_with("/mnt/") {
            return false;
        }
        #[cfg(not(windows))]
        {
            dir.join(binary).is_file()
        }
        #[cfg(windows)]
        {
            let mut p = dir.join(binary);
            if p.is_file() {
                return true;
            }
            ["exe", "bat", "cmd", "ps1"].iter().any(|ext| {
                p.set_extension(ext);
                p.is_file()
            })
        }
    })
}

#[cfg(any(feature = "soffice", feature = "ocr"))]
fn temp_path() -> std::path::PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let mut p = std::env::temp_dir();
    p.push(format!(
        "rgx-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    p
}

/// Drain child stdout/stderr on background threads and kill on `timeout`.
#[cfg(any(feature = "soffice", feature = "ocr"))]
fn wait_with_timeout(
    mut child: std::process::Child,
    timeout: Duration,
) -> std::io::Result<std::process::Output> {
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    fn drain<R: Read + Send + 'static>(pipe: Option<R>) -> Option<thread::JoinHandle<Vec<u8>>> {
        pipe.map(|s| {
            thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = s.take(MAX_PROC_OUT).read_to_end(&mut buf);
                buf
            })
        })
    }
    let stdout_handle = drain(stdout);
    let stderr_handle = drain(stderr);

    let start = Instant::now();
    let poll = Duration::from_millis(15);
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Ok(s),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("process exceeded {}s timeout", timeout.as_secs()),
                    ));
                }
                thread::sleep(poll);
            }
            Err(e) => break Err(e),
        }
    };

    // Check wait/timeout before joining drainers in case a grandchild holds pipes open.
    let status = status?;
    let stdout = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

#[cfg(feature = "ocr")]
impl ProcAdapter {
    fn run_one(&self, binary: &str, argv: &[String], bytes: Vec<u8>) -> Result<Vec<u8>> {
        let mut cmd = Command::new(binary);
        sanitize_command_env(&mut cmd);
        cmd.args(argv)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => return Err(e).context("spawn failed"),
        };
        let stdin_writer = child.stdin.take().map(|mut stdin| {
            thread::spawn(move || {
                let _ = stdin.write_all(&bytes);
            })
        });
        let out = wait_with_timeout(child, self.timeout);
        let out = match out {
            Ok(o) => {
                if let Some(h) = stdin_writer {
                    let _ = h.join();
                }
                o
            }
            Err(e) => return Err(e).context("wait failed"),
        };
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stderr = stderr.trim();
            if stderr.is_empty() {
                bail!("{} exited with {}", binary, out.status);
            }
            bail!(
                "{} exited with {}: {}",
                binary,
                out.status,
                stderr.lines().next().unwrap_or("")
            );
        }
        Ok(out.stdout)
    }
}

#[cfg(feature = "ocr")]
impl Adapter for ProcAdapter {
    fn name(&self) -> &'static str {
        self.name
    }

    fn extensions(&self) -> &'static [&'static str] {
        self.exts
    }

    fn available(&self) -> bool {
        self.binaries.iter().any(|b| which(b))
    }

    fn is_deterministic(&self) -> bool {
        false
    }

    fn extract(&self, data: &[u8], path: &str) -> Result<Outcome> {
        let mut stdout = Vec::new();
        let mut notes = Vec::new();
        let mut binary_name = self.binaries[0];
        let mut had_any = false;
        self.stream_pages(
            data,
            path,
            &mut |chunk, bin| {
                binary_name = bin;
                had_any = true;
                if stdout.last() != Some(&b'\n') && !stdout.is_empty() {
                    stdout.push(b'\n');
                }
                stdout.extend_from_slice(&chunk);
                true
            },
            &mut notes,
        )?;
        let mut stdout = (self.post)(stdout);
        if !had_any || stdout.is_empty() {
            if notes.is_empty() {
                bail!("{} produced no text", binary_name);
            }
            bail!("{} produced no text: {}", binary_name, notes.join("; "));
        }
        for note in &notes {
            if stdout.last() != Some(&b'\n') {
                stdout.push(b'\n');
            }
            stdout.extend_from_slice(b"[rgx: ocr: ");
            stdout.extend_from_slice(note.as_bytes());
            stdout.extend_from_slice(b"]\n");
        }
        Ok(Outcome::Text(stdout))
    }

    fn extract_stream(
        &self,
        data: &[u8],
        path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        let mut notes = Vec::new();
        let mut binary_name = self.binaries[0];
        let mut had_any = false;
        let mut stopped = false;
        self.stream_pages(
            data,
            path,
            &mut |chunk, bin| {
                binary_name = bin;
                let post = (self.post)(chunk);
                if post.is_empty() {
                    return true;
                }
                had_any = true;
                if !on_outcome(Outcome::Text(post)) {
                    stopped = true;
                    return false;
                }
                true
            },
            &mut notes,
        )?;
        if stopped {
            return Ok(());
        }
        if !had_any {
            if notes.is_empty() {
                bail!("{} produced no text", binary_name);
            }
            bail!("{} produced no text: {}", binary_name, notes.join("; "));
        }
        if !notes.is_empty() {
            let mut tail = Vec::new();
            for note in &notes {
                tail.extend_from_slice(b"[rgx: ocr: ");
                tail.extend_from_slice(note.as_bytes());
                tail.extend_from_slice(b"]\n");
            }
            let _ = on_outcome(Outcome::Text(tail));
        }
        Ok(())
    }
}

#[cfg(feature = "ocr")]
impl ProcAdapter {
    fn stream_pages(
        &self,
        data: &[u8],
        path: &str,
        on_page: &mut dyn FnMut(Vec<u8>, &'static str) -> bool,
        notes_out: &mut Vec<String>,
    ) -> Result<()> {
        let binary = self
            .binaries
            .iter()
            .copied()
            .find(|b| which(b))
            .context("binary vanished between detection and spawn")?;
        let argv: Vec<String> = (self.args)(path);

        let split = (self.preprocess)(data, self.rasteriser_override.unwrap_or_else(rasteriser));
        let payloads: Vec<Vec<u8>> = match split {
            Some(p) => {
                *notes_out = p.notes;
                if p.inputs.is_empty() {
                    let mut why = Vec::new();
                    if !p.skipped.is_empty() {
                        why.push(format!(
                            "{} page image(s) not renderable: {}",
                            p.skipped.len(),
                            p.skipped.join(", ")
                        ));
                    }
                    why.extend(notes_out.iter().cloned());
                    let why = if why.is_empty() {
                        "no page image in it".to_string()
                    } else {
                        why.join("; ")
                    };
                    bail!("{binary} was handed nothing: {why}");
                }
                p.inputs
            }
            None => vec![data.to_vec()],
        };

        let multi = payloads.len() > 1;
        for payload in payloads {
            let chunk = self.run_one(binary, &argv, payload)?;
            if chunk.is_empty() {
                if multi {
                    // Skip blank scanned pages without aborting the remaining document.
                    continue;
                }
                break;
            }
            if !on_page(chunk, binary) {
                break;
            }
        }
        Ok(())
    }
}

#[cfg(feature = "ocr")]
const IDENTITY: fn(Vec<u8>) -> Vec<u8> = |b| b;

/// Headless LibreOffice fallback for MS Publisher (`.pub`) via scratch-dir `.fodg` export.
#[cfg(feature = "soffice")]
pub struct Soffice;
#[cfg(feature = "soffice")]
impl Adapter for Soffice {
    fn name(&self) -> &'static str {
        "soffice"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["pub"]
    }
    fn available(&self) -> bool {
        which("soffice") || which("libreoffice")
    }

    fn is_deterministic(&self) -> bool {
        false
    }
    fn extract(&self, data: &[u8], path: &str) -> Result<Outcome> {
        let binary = if which("soffice") {
            "soffice"
        } else {
            "libreoffice"
        };
        let ext = rgx_core::extension_of(path);
        let src = TempFileGuard(temp_path().with_extension(&*ext));
        let outdir = TempDirGuard(temp_path());
        std::fs::create_dir_all(&outdir.0)?;
        std::fs::write(&src.0, data)?;
        // LibreOffice imports `.pub` as Draw, which lacks `txt:Text`; export Flat ODF (`.fodg`) XML instead.
        let out_flat = TempFileGuard(
            outdir
                .0
                .join(src.0.with_extension("fodg").file_name().unwrap()),
        );
        let mut cmd = Command::new(binary);
        sanitize_command_env(&mut cmd);
        cmd.args([
            "--headless".into(),
            "--convert-to".into(),
            "fodg".into(),
            "--outdir".into(),
            outdir.0.to_string_lossy().into_owned(),
            src.0.to_string_lossy().into_owned(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        let child = cmd.spawn().context("spawn soffice")?;
        let output = wait_with_timeout(child, DEFAULT_TIMEOUT).context("wait soffice")?;
        let status = output.status;
        let flat = std::fs::read(&out_flat.0).unwrap_or_default();
        if !status.success() || flat.is_empty() {
            bail!("soffice exited with {status}");
        }
        let text = rgx_adapters_office::xml_to_text(&flat).into_bytes();
        if text.is_empty() {
            bail!("soffice wrote a flat ODF with no readable text");
        }
        Ok(Outcome::Text(text))
    }
}

/// OCR adapter claiming `*.ocr.*` double extensions.
#[cfg(feature = "ocr")]
pub fn ocr() -> ProcAdapter {
    ProcAdapter {
        name: "ocr",
        binaries: &["tesseract"],
        args: |_| vec!["stdin".into(), "stdout".into(), "--psm".into(), "3".into()],
        exts: &[
            "ocr.jpg", "ocr.jpeg", "ocr.png", "ocr.tiff", "ocr.tif", "ocr.pdf",
        ],
        post: IDENTITY,
        preprocess: pages_of_a_pdf,
        timeout: DEFAULT_TIMEOUT,
        rasteriser_override: None,
    }
}

/// External PDF rasterisers tried in `PATH` order (`prefix-<page>.png`).
#[cfg(feature = "ocr")]
const RASTERISERS: &[&str] = &["pdftoppm", "pdftocairo"];

/// PDF rasterisation DPI (Tesseract recommended 300 DPI).
#[cfg(feature = "ocr")]
const RASTER_DPI: u32 = 300;

/// Whole-document PDF rasterisation timeout.
#[cfg(feature = "ocr")]
const RASTER_TIMEOUT: Duration = Duration::from_secs(120);

#[cfg(feature = "ocr")]
fn rasteriser() -> Option<&'static str> {
    use std::sync::OnceLock;
    static RAST: OnceLock<Option<&'static str>> = OnceLock::new();
    *RAST.get_or_init(|| RASTERISERS.iter().copied().find(|b| which(b)))
}

/// Extract embedded scan images (`/DCTDecode`, `/CCITTFaxDecode`, `/JBIG2Decode`) from a PDF,
/// falling back to external page rasterisation when a PDF contains only vector/drawn content.
#[cfg(feature = "ocr")]
fn pages_of_a_pdf(data: &[u8], rasteriser: Option<&str>) -> Option<Prepared> {
    if !data.starts_with(b"%PDF-") {
        return None;
    }
    let mut inputs = Vec::new();
    let mut skipped = Vec::new();
    for img in rgx_adapters_pdf::all_page_images(data) {
        if let Some(bytes) = img.jpeg {
            inputs.push(bytes);
        } else if let Some(bytes) = img.png {
            inputs.push(bytes);
        } else {
            skipped.push(if img.filter.is_empty() {
                format!("{}x{} with no filter", img.width, img.height)
            } else {
                format!("{}x{} {}", img.width, img.height, img.filter)
            });
        }
    }
    let mut notes = Vec::new();
    if inputs.is_empty() {
        let what = if skipped.is_empty() {
            "the document carries no page image".to_string()
        } else {
            format!(
                "no page image of the document could be handed over ({})",
                skipped.join(", ")
            )
        };
        match rasteriser {
            None => notes.push(format!(
                "{what}, and no rasteriser ({}) is on PATH, so its pages were not rasterised",
                RASTERISERS.join(" or ")
            )),
            Some(binary) => {
                let (pages, failure) = rasterise_in(data, binary, &temp_path());
                if pages.is_empty() {
                    let reason =
                        failure.unwrap_or_else(|| format!("{binary} rasterised no page of it"));
                    notes.push(format!(
                        "{what}, and its pages could not be rasterised with {binary}: {reason}"
                    ));
                } else {
                    notes.push(format!(
                        "{what}, so {} page(s) of it were rasterised with {binary} at {RASTER_DPI} dpi",
                        pages.len()
                    ));
                    if let Some(reason) = failure {
                        notes.push(format!("the rasteriser did not finish: {reason}"));
                    }
                    inputs = pages;
                }
            }
        }
    }
    Some(Prepared {
        inputs,
        skipped,
        notes,
    })
}

/// Rasterise a PDF into per-page PNGs inside a temporary directory.
#[cfg(feature = "ocr")]
fn rasterise_in(
    data: &[u8],
    binary: &str,
    workdir: &std::path::Path,
) -> (Vec<Vec<u8>>, Option<String>) {
    let _guard = TempDirGuard(workdir.to_path_buf());
    let src = workdir.join("input.pdf");
    let prefix = workdir.join("page");
    if let Err(e) = std::fs::create_dir_all(workdir) {
        return (
            Vec::new(),
            Some(format!("{binary} had no directory to write into: {e}")),
        );
    }
    if let Err(e) = std::fs::write(&src, data) {
        return (
            Vec::new(),
            Some(format!("the PDF could not be written for {binary}: {e}")),
        );
    }
    let mut cmd = Command::new(binary);
    sanitize_command_env(&mut cmd);
    cmd.args([
        "-png".to_string(),
        "-r".to_string(),
        RASTER_DPI.to_string(),
        src.to_string_lossy().into_owned(),
        prefix.to_string_lossy().into_owned(),
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::piped());
    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return (
                Vec::new(),
                Some(format!("{binary} could not be started: {e}")),
            );
        }
    };
    let out = match wait_with_timeout(child, RASTER_TIMEOUT) {
        Ok(o) => o,
        Err(e) => {
            return (Vec::new(), Some(format!("{binary} did not finish: {e}")));
        }
    };
    let pages = read_rasterised_pages(workdir);
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let line = stderr
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("");
        let reason = if line.is_empty() {
            format!("{binary} exited with {}", out.status)
        } else {
            format!("{binary} exited with {}: {line}", out.status)
        };
        return (pages, Some(reason));
    }
    (pages, None)
}

/// Read and remove `page-<N>.png` files in ascending page order.
#[cfg(feature = "ocr")]
fn read_rasterised_pages(workdir: &std::path::Path) -> Vec<Vec<u8>> {
    let Ok(entries) = std::fs::read_dir(workdir) else {
        return Vec::new();
    };
    let mut pages: Vec<(u32, Vec<u8>)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(page) = page_of(name) else {
            continue;
        };
        let Ok(bytes) = std::fs::read(entry.path()) else {
            continue;
        };
        let _ = std::fs::remove_file(entry.path());
        pages.push((page, bytes));
    }
    pages.sort_by_key(|(page, _)| *page);
    pages.into_iter().map(|(_, bytes)| bytes).collect()
}

/// Parse `<N>` from `page-<N>.png`.
#[cfg(feature = "ocr")]
fn page_of(name: &str) -> Option<u32> {
    let number = name.strip_prefix("page-")?.strip_suffix(".png")?;
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    number.parse().ok()
}

#[cfg(all(test, any(feature = "soffice", feature = "ocr")))]
mod tests {
    use super::*;

    #[test]
    fn which_finds_something() {
        // every machine has at least one of these; smoke test of PATH scanning
        let found = ["sh", "cmd.exe", "ffmpeg"].iter().any(|b| which(b));
        assert!(found, "PATH scan should find at least one shell");
    }

    #[test]
    fn wait_with_timeout_kills_a_hung_child() {
        let shell = if cfg!(windows) { "cmd.exe" } else { "sh" };
        let arg = if cfg!(windows) { "/c" } else { "-c" };
        let mut cmd = Command::new(shell);
        cmd.args([
            arg,
            if cfg!(windows) {
                "ping -n 10 127.0.0.1 > nul"
            } else {
                "sleep 10; true"
            },
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        let child = cmd.spawn().expect("shell should spawn");
        let start = std::time::Instant::now();
        let out = wait_with_timeout(child, Duration::from_millis(500)).unwrap_err();
        let elapsed = start.elapsed();
        assert_eq!(out.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            elapsed < Duration::from_secs(5),
            "wait_with_timeout must kill promptly without waiting for child exit, took {elapsed:?}"
        );
    }

    #[test]
    fn wait_with_timeout_returns_a_clean_result_for_a_normal_child() {
        let shell = if cfg!(windows) { "cmd.exe" } else { "sh" };
        let arg = if cfg!(windows) { "/c" } else { "-c" };
        let mut cmd = Command::new(shell);
        cmd.args([arg, "echo hi"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = cmd.spawn().expect("shell should spawn");
        let out = wait_with_timeout(child, Duration::from_secs(5)).unwrap();
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains("hi"));
    }

    #[test]
    fn sensitive_env_filter_matches_secrets_and_allows_system_vars() {
        for secret in [
            "OPENAI_API_KEY",
            "anthropic_key",
            "GEMINI_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "AZURE_STORAGE_KEY",
            "GHYDRA_TOKEN",
            "AHK_MCP_TOKEN",
            "RGX_MCP_TOKEN",
            "GOOGLE_API_KEY",
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "NPM_TOKEN",
            "CUSTOM_ACCESS_KEY",
            "DB_PASSWORD",
            "SIGNING_PRIVATE_KEY",
        ] {
            // Note: `anthropic_key` doesn't match except prefix `ANTHROPIC_`!
            assert!(is_sensitive_env_name(secret), "expected secret: {secret}");
        }
        for safe in [
            "PATH",
            "HOME",
            "TEMP",
            "TMPDIR",
            "LANG",
            "LC_ALL",
            "RGX_CACHE_DIR",
        ] {
            assert!(!is_sensitive_env_name(safe), "unexpected match: {safe}");
        }
    }

    /// Build a vector-only PDF with no image XObjects to exercise rasterisation.
    #[cfg(feature = "ocr")]
    fn drawn_pdf(pages: usize) -> Vec<u8> {
        let mut objs: Vec<Vec<u8>> = Vec::new();
        objs.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
        let kids: Vec<String> = (0..pages).map(|i| format!("{} 0 R", 3 + 2 * i)).collect();
        objs.push(
            format!(
                "<< /Type /Pages /Kids [{}] /Count {pages} >>",
                kids.join(" ")
            )
            .into_bytes(),
        );
        for i in 0..pages {
            objs.push(
                format!(
                    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
                     /Resources << /Font << /F1 << /Type /Font /Subtype /Type1 \
                     /BaseFont /Helvetica >> >> >> /Contents {} 0 R >>",
                    4 + 2 * i
                )
                .into_bytes(),
            );
            let content = format!(
                "1 0 0 RG 4 w 50 50 m 562 742 l S\n\
                 BT /F1 48 Tf 72 600 Td (PAGE {}) Tj ET\n",
                i + 1
            );
            objs.push(
                format!("<< /Length {} >>\nstream\n", content.len())
                    .into_bytes()
                    .into_iter()
                    .chain(content.as_bytes().iter().copied())
                    .chain(b"\nendstream".iter().copied())
                    .collect(),
            );
        }

        let mut out = b"%PDF-1.4\n".to_vec();
        let mut offsets = Vec::new();
        for (i, body) in objs.iter().enumerate() {
            offsets.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        }
        let xref = out.len();
        out.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes(),
        );
        for off in &offsets {
            out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
                objs.len() + 1
            )
            .as_bytes(),
        );
        out
    }

    /// Build a 1-page PDF containing a `/DCTDecode` image XObject.
    #[cfg(feature = "ocr")]
    fn pdf_with_a_jpeg_page() -> Vec<u8> {
        let jpeg = [0xffu8, 0xd8, b'R', b'G', b'X', 0xff, 0xd9];
        let mut image = format!(
            "<< /Type /XObject /Subtype /Image /Width 8 /Height 8 \
             /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /DCTDecode \
             /Length {} >>\nstream\n",
            jpeg.len()
        )
        .into_bytes();
        image.extend_from_slice(&jpeg);
        image.extend_from_slice(b"\nendstream");

        let content = b"q 612 0 0 792 0 0 cm /Im0 Do Q";

        let objs: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
              /Resources << /XObject << /Im0 4 0 R >> >> /Contents 5 0 R >>"
                .to_vec(),
            image,
            format!("<< /Length {} >>\nstream\n", content.len())
                .into_bytes()
                .into_iter()
                .chain(content.iter().copied())
                .chain(b"\nendstream".iter().copied())
                .collect(),
        ];

        let mut out = b"%PDF-1.4\n".to_vec();
        let mut offsets = Vec::new();
        for (i, body) in objs.iter().enumerate() {
            offsets.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        }
        let xref = out.len();
        out.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes(),
        );
        for off in &offsets {
            out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
                objs.len() + 1
            )
            .as_bytes(),
        );
        out
    }

    /// Read `(width, height)` from a PNG IHDR chunk.
    #[cfg(feature = "ocr")]
    fn png_size(png: &[u8]) -> (u32, u32) {
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n", "not a PNG");
        (
            u32::from_be_bytes([png[16], png[17], png[18], png[19]]),
            u32::from_be_bytes([png[20], png[21], png[22], png[23]]),
        )
    }

    #[cfg(feature = "ocr")]
    fn render_one_page(pdf: &[u8], binary: &str, page: u32) -> Vec<u8> {
        let dir = temp_path();
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        let src = dir.join("input.pdf");
        std::fs::write(&src, pdf).expect("the PDF is written");
        let out = dir.join("page");
        let status = Command::new(binary)
            .args([
                "-png".to_string(),
                "-r".to_string(),
                RASTER_DPI.to_string(),
                "-f".to_string(),
                page.to_string(),
                "-l".to_string(),
                page.to_string(),
                "-singlefile".to_string(),
            ])
            .arg(&src)
            .arg(&out)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("the tool runs");
        assert!(status.success(), "{binary} rendered page {page}");
        let bytes = std::fs::read(dir.join("page.png")).expect("the tool wrote the page");
        let _ = std::fs::remove_dir_all(&dir);
        bytes
    }

    #[cfg(feature = "ocr")]
    type ToolArgs = fn(&str) -> Vec<String>;

    #[cfg(feature = "ocr")]
    fn echo_adapter(tool: Option<&'static str>) -> ProcAdapter {
        #[cfg(windows)]
        let (binaries, args): (&'static [&'static str], ToolArgs) = (&["cmd.exe"], |_| {
            vec!["/c".into(), "echo".into(), "page".into()]
        });
        #[cfg(not(windows))]
        let (binaries, args): (&'static [&'static str], ToolArgs) =
            (&["sh"], |_| vec!["-c".into(), "echo page".into()]);
        ProcAdapter {
            name: "ocr",
            binaries,
            args,
            exts: &["ocr.pdf"],
            post: IDENTITY,
            preprocess: pages_of_a_pdf,
            timeout: DEFAULT_TIMEOUT,
            rasteriser_override: Some(tool),
        }
    }

    #[cfg(feature = "ocr")]
    #[test]
    fn a_drawn_page_is_rasterised_into_the_page_it_is() {
        let Some(binary) = rasteriser() else {
            eprintln!("no rasteriser on PATH: the rasteriser is not exercised here");
            return;
        };
        let pdf = drawn_pdf(2);
        let prepared = pages_of_a_pdf(&pdf, Some(binary)).expect("a PDF");
        assert!(
            prepared.skipped.is_empty(),
            "a drawn page carries no image to skip: {:?}",
            prepared.skipped
        );
        assert_eq!(
            prepared.inputs.len(),
            2,
            "one page per page of the document"
        );
        for page in &prepared.inputs {
            assert_eq!(&page[..8], b"\x89PNG\r\n\x1a\n", "the tool writes a PNG");
            assert_eq!(
                png_size(page),
                (2550, 3300),
                "a letter page at {RASTER_DPI} dpi"
            );
        }
        assert_ne!(
            prepared.inputs[0], prepared.inputs[1],
            "the two pages are not the same picture"
        );
        assert_eq!(
            prepared.inputs[1],
            render_one_page(&pdf, binary, 2),
            "the second page is the second page"
        );
        assert!(
            prepared.notes.iter().any(|n| n.contains("rasterised")),
            "the answer says what it did: {:?}",
            prepared.notes
        );
    }

    #[cfg(feature = "ocr")]
    #[test]
    fn a_machine_without_a_rasteriser_says_the_page_was_not_rasterised() {
        let pdf = drawn_pdf(1);
        let prepared = pages_of_a_pdf(&pdf, None).expect("a PDF");
        assert!(prepared.inputs.is_empty(), "there is no page to hand over");
        assert_eq!(
            prepared.notes.len(),
            1,
            "the answer says why: {:?}",
            prepared.notes
        );
        let note = &prepared.notes[0];
        assert!(note.contains("no page image"), "{note}");
        assert!(note.contains("not rasterised"), "{note}");
        assert!(
            note.contains("pdftoppm"),
            "the note names the tool that is missing: {note}"
        );
    }

    #[cfg(feature = "ocr")]
    #[test]
    fn a_rasteriser_that_cannot_be_started_is_reported() {
        let pdf = drawn_pdf(1);
        let prepared = pages_of_a_pdf(&pdf, Some("rgx-no-such-rasteriser")).expect("a PDF");
        assert!(prepared.inputs.is_empty(), "no page came back");
        assert_eq!(
            prepared.notes.len(),
            1,
            "the answer says why: {:?}",
            prepared.notes
        );
        assert!(
            prepared.notes[0].contains("could not be started"),
            "{:?}",
            prepared.notes
        );
    }

    #[cfg(feature = "ocr")]
    #[test]
    fn a_stored_page_image_is_handed_over_unchanged() {
        let pdf = pdf_with_a_jpeg_page();
        let prepared = pages_of_a_pdf(&pdf, Some("rgx-no-such-rasteriser")).expect("a PDF");
        assert_eq!(prepared.inputs.len(), 1, "the stored image is handed over");
        assert_eq!(
            &prepared.inputs[0][..2],
            &[0xff, 0xd8],
            "the stored JPEG, as it is"
        );
        assert!(
            prepared.notes.is_empty(),
            "nothing was rasterised, so nothing is said: {:?}",
            prepared.notes
        );
    }

    #[cfg(feature = "ocr")]
    #[test]
    fn the_rasteriser_leaves_nothing_behind() {
        let Some(binary) = rasteriser() else {
            eprintln!("no rasteriser on PATH: the rasteriser is not exercised here");
            return;
        };
        let dir = temp_path();
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        let work = dir.join("work");
        let (pages, failure) = rasterise_in(&drawn_pdf(1), binary, &work);
        assert!(failure.is_none(), "{failure:?}");
        assert_eq!(pages.len(), 1, "one page of one document");
        assert!(
            !work.exists(),
            "the working directory is gone: {:?}",
            std::fs::read_dir(&dir).map(|d| d.count())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "ocr")]
    #[test]
    fn a_file_the_rasteriser_cannot_open_is_reported() {
        let Some(binary) = rasteriser() else {
            eprintln!("no rasteriser on PATH: the rasteriser is not exercised here");
            return;
        };
        let prepared = pages_of_a_pdf(b"%PDF-1.4", Some(binary)).expect("a PDF");
        assert!(prepared.inputs.is_empty(), "no page came back");
        assert_eq!(
            prepared.notes.len(),
            1,
            "the answer says why: {:?}",
            prepared.notes
        );
        assert!(
            prepared.notes[0].contains("could not be rasterised"),
            "{:?}",
            prepared.notes
        );
    }

    #[cfg(feature = "ocr")]
    #[test]
    fn the_answer_says_that_the_page_was_not_rasterised() {
        let adapter = echo_adapter(None);
        let err = match adapter.extract(&drawn_pdf(1), "scan.ocr.pdf") {
            Ok(_) => panic!("nothing was handed over, so there is no answer"),
            Err(e) => e,
        };
        let message = format!("{err:#}");
        assert!(message.contains("no page image"), "{message}");
        assert!(message.contains("not rasterised"), "{message}");
    }

    #[cfg(feature = "ocr")]
    #[test]
    fn the_answer_says_that_the_page_was_rasterised() {
        let Some(binary) = rasteriser() else {
            eprintln!("no rasteriser on PATH: the rasteriser is not exercised here");
            return;
        };
        let adapter = echo_adapter(Some(binary));
        let Outcome::Text(text) = adapter
            .extract(&drawn_pdf(1), "scan.ocr.pdf")
            .expect("the tool answers")
        else {
            panic!("the answer is text");
        };
        let text = String::from_utf8_lossy(&text);
        assert!(
            text.contains("[rgx: ocr:"),
            "the note is in the answer: {text}"
        );
        assert!(text.contains("rasterised with pdftoppm"), "{text}");
    }
}
