// SPDX-License-Identifier: AGPL-3.0-only

//! Read-only memory-mapped file access with live-length truncation clipping.
//!
//! `should_map` defaults to mapping files `>= MAP_THRESHOLD` on Linux and to
//! buffered reads elsewhere, with `RGX_MMAP` overriding in either direction.
//! Every slice or read clips against `MappedFile::live_len` so concurrent file
//! truncation on Unix degrades to a short read / EOF rather than `SIGBUS`.

#![allow(dead_code)]

use std::fs::File;
use std::io;
use std::path::Path;

use rgx_core::memmap2::{Mmap, MmapOptions};

/// Minimum file size considered for memory mapping (64 KiB).
pub const MAP_THRESHOLD: u64 = 64 * 1024;

pub const AUTO_MMAP_THRESHOLD: u64 = 64 * 1024 * 1024;

pub fn worth_mapping(len: u64) -> bool {
    len >= MAP_THRESHOLD
}

/// Return true if a file of `len` bytes should be memory-mapped (honoring `RGX_MMAP`).
pub fn should_map(len: u64) -> bool {
    worth_mapping(len) && env_override().unwrap_or(cfg!(target_os = "linux"))
}

fn env_override() -> Option<bool> {
    static OVERRIDE: std::sync::OnceLock<Option<bool>> = std::sync::OnceLock::new();
    *OVERRIDE.get_or_init(|| std::env::var_os("RGX_MMAP").map(|v| v != "0" && !v.is_empty()))
}

/// Return true when `RGX_MMAP` explicitly enables memory mapping.
pub fn enabled_by_env() -> bool {
    env_override() == Some(true)
}

/// Read-only memory-mapped file supporting `live_len`-clipped slices and streaming reads.
pub struct MappedFile {
    map: Option<Mmap>,
    file: File,
    mapped: usize,
    limit: usize,
    verified: usize,
    pos: usize,
}

/// Map a regular file read-only by path.
pub fn map_file(path: &Path) -> io::Result<MappedFile> {
    map_open_file(&File::open(path)?)
}

/// Map an already-opened regular file read-only, cloning the descriptor for `live_len` checks.
pub fn map_open_file(file: &File) -> io::Result<MappedFile> {
    let meta = file.metadata()?;
    // Reject non-regular files (e.g. zero-length overlayfs directories) before the empty shortcut.
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a mapping is about a regular file, and this is not one",
        ));
    }
    map_open_file_len(file, meta.len())
}

/// Map an already-opened regular file with known length `len`.
pub fn map_open_file_len(file: &File, len: u64) -> io::Result<MappedFile> {
    if len == 0 {
        return Ok(MappedFile::empty(file.try_clone()?, 0));
    }
    let map_len = usize::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "file too large to map"))?;
    // SAFETY: read-only mapping; reads and slices clip to `live_len` before touching mapped pages.
    let map = unsafe { MmapOptions::new().len(map_len).map(file)? };
    #[cfg(unix)]
    let _ = map.advise(rgx_core::memmap2::Advice::Sequential);
    let mapped = map.len();
    Ok(MappedFile::mapped(map, file.try_clone()?, mapped))
}

/// Map an owned `File` with known length `len`, returning the `File` back on error.
pub fn map_owned_file_len(file: File, len: u64) -> Result<MappedFile, (File, io::Error)> {
    if len == 0 {
        return Ok(MappedFile::empty(file, 0));
    }
    let map_len = match usize::try_from(len) {
        Ok(n) => n,
        Err(_) => {
            return Err((
                file,
                io::Error::new(io::ErrorKind::InvalidInput, "file too large to map"),
            ));
        }
    };
    // SAFETY: read-only mapping; reads are clipped through `live_len`.
    let map = match unsafe { MmapOptions::new().len(map_len).map(&file) } {
        Ok(m) => m,
        Err(e) => return Err((file, e)),
    };
    #[cfg(unix)]
    let _ = map.advise(rgx_core::memmap2::Advice::Sequential);
    let mapped = map.len();
    Ok(MappedFile::mapped(map, file, mapped))
}

/// Map up to the first `len` bytes of `path`.
pub fn map_prefix(path: &Path, len: usize) -> io::Result<MappedFile> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a mapping is about a regular file, and this is not one",
        ));
    }
    let file_len = meta.len();
    let want = (len as u64).min(file_len);
    if want == 0 {
        return Ok(MappedFile::empty(file, 0));
    }
    // SAFETY: read-only mapping; reads and slices clip to `live_len`.
    let map = unsafe {
        if want == file_len {
            MmapOptions::new().map(&file)?
        } else {
            MmapOptions::new().len(want as usize).map(&file)?
        }
    };
    let mapped = map.len();
    Ok(MappedFile::mapped(map, file, mapped))
}

impl MappedFile {
    fn empty(file: File, limit: usize) -> Self {
        MappedFile {
            map: None,
            file,
            mapped: 0,
            limit,
            verified: 0,
            pos: 0,
        }
    }

    fn mapped(map: Mmap, file: File, mapped: usize) -> Self {
        MappedFile {
            map: Some(map),
            file,
            mapped,
            limit: mapped,
            verified: mapped,
            pos: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.mapped
    }

    pub fn is_empty(&self) -> bool {
        self.mapped == 0
    }

    /// Return `min(mapped, limit, current_file_len)` so concurrent truncation yields EOF.
    pub fn live_len(&mut self) -> usize {
        let ceiling = self.limit.min(self.mapped);
        #[cfg(windows)]
        {
            // Windows forbids truncating a file with an open mapped section (`ERROR_USER_MAPPED_FILE`).
            self.verified = ceiling;
        }
        #[cfg(not(windows))]
        {
            self.verified = match file_len(&self.file) {
                Ok(len) => ceiling.min(usize::try_from(len).unwrap_or(usize::MAX)),
                Err(_) => self.verified.min(ceiling),
            };
        }
        self.verified
    }

    pub fn set_limit(&mut self, len: usize) {
        self.limit = len.min(self.mapped);
        self.verified = self.verified.min(self.limit);
    }

    pub fn as_live_slice(&mut self) -> &[u8] {
        let live = self.live_len();
        match self.map.as_ref() {
            Some(map) => &map[..live],
            None => &[],
        }
    }

    pub fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let live = self.live_len();
        let Some(map) = self.map.as_ref() else {
            return Ok(0);
        };
        if self.pos >= live {
            return Ok(0);
        }
        let n = buf.len().min(live - self.pos);
        buf[..n].copy_from_slice(&map[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }

    pub fn consumed(&self) -> usize {
        self.pos
    }
}

/// Query an open file's current byte length (`GetFileSizeEx` on Windows, `fstat` elsewhere).
#[cfg(windows)]
pub(crate) fn file_len(file: &File) -> io::Result<u64> {
    use std::os::windows::io::AsRawHandle;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileSizeEx(file: *mut core::ffi::c_void, file_size: *mut i64) -> i32;
    }

    // SAFETY: `file` owns an open handle for the duration of the call and `size` is a valid out-pointer.
    let mut size: i64 = 0;
    if unsafe { GetFileSizeEx(file.as_raw_handle().cast(), &mut size) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(u64::try_from(size).unwrap_or(0))
}

#[cfg(not(windows))]
pub(crate) fn file_len(file: &File) -> io::Result<u64> {
    Ok(file.metadata()?.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fmt;
    use std::fs::OpenOptions;
    use std::io::Read as _;

    use rgx_core::regex::ByteRegex;
    use rgx_core::searcher::{
        Config, LineBuffer, Searcher as RgxSearcher, Sink as RgxSink, SinkContext, SinkFinish,
        SinkMatch,
    };

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rgx-mmap-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let path = scratch(name).join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn lines(n: usize) -> Vec<u8> {
        let mut v = Vec::with_capacity(n * 32);
        for i in 0..n {
            v.extend_from_slice(format!("body {i:06} needle tail\n").as_bytes());
        }
        v
    }

    fn read_all(m: &mut MappedFile, chunk: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = vec![0u8; chunk];
        loop {
            let n = m.read(&mut buf).unwrap();
            if n == 0 {
                return out;
            }
            out.extend_from_slice(&buf[..n]);
        }
    }

    #[test]
    fn maps_and_reads_a_file() {
        let data = lines(100);
        let path = write("whole", &data);
        let mut m = map_file(&path).unwrap();
        assert_eq!(m.len(), data.len());
        assert!(!m.is_empty());
        assert_eq!(read_all(&mut m, 64 * 1024), data);
        assert_eq!(m.consumed(), data.len());
    }

    #[test]
    fn empty_file_maps_to_nothing() {
        let path = write("empty", b"");
        let mut m = map_file(&path).unwrap();
        assert!(m.is_empty());
        assert_eq!(m.len(), 0);
        assert_eq!(m.live_len(), 0);
        assert_eq!(m.as_live_slice(), b"");
        assert_eq!(m.read(&mut [0u8; 64]).unwrap(), 0);
    }

    #[test]
    fn one_byte_file() {
        let path = write("one", b"x");
        let mut m = map_file(&path).unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m.as_live_slice(), b"x");
        let mut buf = [0u8; 8];
        assert_eq!(m.read(&mut buf).unwrap(), 1);
        assert_eq!(&buf[..1], b"x");
        assert_eq!(m.read(&mut buf).unwrap(), 0);
    }

    #[test]
    fn file_of_exactly_one_buffer() {
        let data = vec![b'a'; 64 * 1024];
        let path = write("onebuffer", &data);
        let mut m = map_file(&path).unwrap();
        let mut buf = vec![0u8; 64 * 1024];
        assert_eq!(m.read(&mut buf).unwrap(), 64 * 1024);
        assert_eq!(m.read(&mut buf).unwrap(), 0);
        assert!(worth_mapping(64 * 1024));
        assert!(!worth_mapping(64 * 1024 - 1));
    }

    #[test]
    fn short_reads_at_the_tail() {
        let data = lines(500);
        let path = write("tail", &data);
        let mut m = map_file(&path).unwrap();
        assert_eq!(read_all(&mut m, 1000), data);
    }

    #[test]
    fn partial_mapping_is_a_prefix() {
        let data = lines(200);
        let path = write("prefix", &data);
        let mut m = map_prefix(&path, 100).unwrap();
        assert_eq!(m.len(), 100);
        assert_eq!(m.as_live_slice(), &data[..100]);
        assert_eq!(read_all(&mut m, 32), data[..100]);

        let mut all = map_prefix(&path, data.len() * 4).unwrap();
        assert_eq!(all.len(), data.len());
        assert_eq!(all.as_live_slice(), &data);

        let mut none = map_prefix(&path, 0).unwrap();
        assert!(none.is_empty());
        assert_eq!(none.read(&mut [0u8; 8]).unwrap(), 0);
    }

    #[test]
    fn a_directory_does_not_map() {
        let dir = scratch("dir");
        assert!(map_file(&dir).is_err(), "a directory must not map");
        assert!(map_prefix(&dir, 8).is_err(), "nor does a prefix of one");
    }

    #[test]
    fn a_missing_path_does_not_map() {
        let err = map_file(Path::new("no/such/file/at/all"))
            .err()
            .expect("a missing path must not map");
        assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");
    }

    #[test]
    fn truncation_is_a_short_read_not_a_fault() {
        let data = lines(20_000);
        let cut = lines(15_000).len();
        let path = write("shrink", &data);

        let mut m = map_file(&path).unwrap();
        assert_eq!(m.len(), data.len());
        let mut buf = vec![0u8; 64 * 1024];
        let mut got = Vec::new();
        let mut fills = 0;
        loop {
            let n = m.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
            fills += 1;
            if fills == 2 {
                m.set_limit(cut);
            }
        }
        assert!(
            fills > 2,
            "the scan must still have been going: {fills} fills"
        );
        assert_eq!(got, data[..cut]);
        assert_eq!(m.live_len(), cut);
        assert_eq!(m.as_live_slice(), &data[..cut]);
        assert_eq!(m.read(&mut buf).unwrap(), 0);
    }

    #[test]
    fn a_limit_behind_the_position_reads_nothing() {
        let data = lines(100);
        let path = write("behind", &data);
        let mut m = map_file(&path).unwrap();
        let mut buf = vec![0u8; 16];
        m.read(&mut buf).unwrap();
        assert_eq!(m.consumed(), 16);
        m.set_limit(4);
        assert_eq!(m.live_len(), 4);
        assert_eq!(m.read(&mut buf).unwrap(), 0);
    }

    #[test]
    fn a_limit_never_raises_the_mapping() {
        let data = lines(10);
        let path = write("noraise", &data);
        let mut m = map_file(&path).unwrap();
        m.set_limit(usize::MAX);
        assert_eq!(m.live_len(), data.len());
    }

    #[test]
    fn truncating_under_a_live_mapping() {
        let data = lines(4000);
        let cut = lines(1000).len();
        let path = write("realshrink", &data);
        let mut m = map_file(&path).unwrap();

        let handle = OpenOptions::new().write(true).open(&path).unwrap();
        match handle.set_len(cut as u64) {
            Ok(()) => {
                assert_eq!(m.live_len(), cut, "a real truncation must be seen");
                let got = read_all(&mut m, 4096);
                assert_eq!(got, data[..cut], "and must stop at the new end");
            }
            Err(e) => {
                assert_eq!(
                    e.raw_os_error(),
                    Some(1224),
                    "unexpected refusal: {e} (raw {:?})",
                    e.raw_os_error()
                );
                assert_eq!(m.live_len(), data.len());
                assert_eq!(read_all(&mut m, 4096), data);
            }
        }
    }

    #[derive(Default)]
    struct Counter {
        lines: Vec<u64>,
        bytes: u64,
    }

    impl RgxSink for Counter {
        type Error = io::Error;
        fn matched(&mut self, m: &SinkMatch<'_>) -> Result<bool, io::Error> {
            self.lines.push(m.line_number.unwrap_or(0));
            Ok(true)
        }
        fn context(&mut self, _: &SinkContext<'_>) -> Result<bool, io::Error> {
            Ok(true)
        }
        fn finish(&mut self, fin: &SinkFinish<'_>) -> Result<(), io::Error> {
            self.bytes = fin.byte_count;
            Ok(())
        }
    }

    fn counter_over<F: FnMut(&mut [u8]) -> Result<usize, fmt::Error>>(mut f: F) -> Counter {
        let re = ByteRegex::new(b"needle").unwrap();
        let searcher = RgxSearcher::new(&re, Config::default());
        let mut sink = Counter::default();
        let mut buf = LineBuffer::new(searcher.config());
        searcher.search_reader(&mut f, &mut sink, &mut buf).unwrap();
        sink
    }

    #[test]
    fn mapping_and_reading_agree_line_for_line() {
        let exactly_one_buffer = {
            let mut v = b"needle\n".to_vec();
            v.resize(64 * 1024 - 22, b'x');
            v.extend_from_slice(b"tail needle no newline");
            assert_eq!(v.len(), 64 * 1024, "fixture must be exactly 64 KiB");
            v
        };
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("no trailing newline", {
                let mut v = lines(300);
                v.extend_from_slice(b"body 999999999 needle tail");
                v
            }),
            ("exactly one buffer", exactly_one_buffer),
            ("buffer and a bit", {
                let mut v = lines(4000);
                v.extend_from_slice(b"body 4000 needle\n");
                assert!(v.len() > 64 * 1024 && v.len() < 128 * 1024);
                v
            }),
            ("one byte", b"x".to_vec()),
            ("empty", Vec::new()),
        ];

        for (name, data) in cases {
            let path = write("agree", &data);

            let mut file = std::fs::File::open(&path).unwrap();
            let from_reader = counter_over(|b: &mut [u8]| file.read(b).map_err(|_| fmt::Error));

            let mut m = map_file(&path).unwrap();
            let from_map = counter_over(|b: &mut [u8]| m.read(b).map_err(|_| fmt::Error));

            assert_eq!(
                from_map.lines, from_reader.lines,
                "{name}: mapped and read disagree on which lines match"
            );
            assert_eq!(from_map.bytes, from_reader.bytes, "{name}: byte count");
            assert_eq!(from_map.bytes as usize, data.len(), "{name}: whole file");

            let re = ByteRegex::new(b"needle").unwrap();
            let searcher = RgxSearcher::new(&re, Config::default());
            let mut slice_sink = Counter::default();
            searcher.search_slice(&data, &mut slice_sink).unwrap();
            assert_eq!(slice_sink.lines, from_map.lines, "{name}: slice vs map");
        }
    }

    #[test]
    fn search_over_a_file_truncated_mid_scan() {
        let data = lines(20_000);
        let cut = lines(15_000).len();
        let path = write("midscan", &data);

        let re = ByteRegex::new(b"needle").unwrap();
        let searcher = RgxSearcher::new(&re, Config::default());

        let mut m = map_file(&path).unwrap();
        let mut fills = 0usize;
        let mut read = |b: &mut [u8]| -> Result<usize, fmt::Error> {
            let n = m.read(b).map_err(|_| fmt::Error)?;
            if n > 0 {
                fills += 1;
                if fills == 2 {
                    m.set_limit(cut);
                }
            }
            Ok(n)
        };
        let mut sink = Counter::default();
        let mut buf = LineBuffer::new(searcher.config());
        searcher
            .search_reader(&mut read, &mut sink, &mut buf)
            .unwrap();

        assert!(fills > 2, "the scan has to still have been going: {fills}");

        let mut cursor: &[u8] = &data[..cut];
        let expected = counter_over(|b: &mut [u8]| {
            let n = core::cmp::min(b.len(), cursor.len());
            b[..n].copy_from_slice(&cursor[..n]);
            cursor = &cursor[n..];
            Ok(n)
        });
        assert_eq!(
            sink.lines, expected.lines,
            "the truncated scan reported other lines"
        );
        assert_eq!(sink.lines.len(), 15_000);
        assert!(
            sink.bytes <= cut as u64,
            "read past the truncation: {}",
            sink.bytes
        );
    }
}
