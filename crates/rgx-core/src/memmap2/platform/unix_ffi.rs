// SPDX-License-Identifier: AGPL-3.0-only

//! Direct C-ABI syscall declarations and OS-verified POSIX constants for
//! `memmap2` on Unix targets, removing the runtime `libc` crate dependency.

#![allow(non_camel_case_types, dead_code)]

pub(crate) use std::ffi::{c_int, c_long, c_void};

pub(crate) type size_t = usize;

#[cfg(all(target_os = "linux", target_pointer_width = "32"))]
pub(crate) type off_t = i32;
#[cfg(not(all(target_os = "linux", target_pointer_width = "32")))]
pub(crate) type off_t = i64;

pub(crate) const PROT_READ: c_int = 1;
pub(crate) const PROT_WRITE: c_int = 2;
pub(crate) const PROT_EXEC: c_int = 4;

pub(crate) const MAP_SHARED: c_int = 0x0001;
pub(crate) const MAP_PRIVATE: c_int = 0x0002;
pub(crate) const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

pub(crate) const MADV_NORMAL: c_int = 0;
pub(crate) const MADV_RANDOM: c_int = 1;
pub(crate) const MADV_SEQUENTIAL: c_int = 2;
pub(crate) const MADV_WILLNEED: c_int = 3;
pub(crate) const MADV_DONTNEED: c_int = 4;
// Linux-only advice numbers: kept visible on all Unix targets so `Advice`
// keeps a single cross-platform shape; non-Linux kernels refuse them in
// `platform::refuse_unavailable` before making any syscall.
pub(crate) const MADV_REMOVE: c_int = 9;
pub(crate) const MADV_DONTFORK: c_int = 10;
pub(crate) const MADV_DOFORK: c_int = 11;
pub(crate) const MADV_MERGEABLE: c_int = 12;
pub(crate) const MADV_UNMERGEABLE: c_int = 13;
pub(crate) const MADV_HUGEPAGE: c_int = 14;
pub(crate) const MADV_NOHUGEPAGE: c_int = 15;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod os {
    use super::c_int;
    pub(crate) const MAP_ANON: c_int = 0x0020;
    pub(crate) const MAP_ANONYMOUS: c_int = MAP_ANON;
    pub(crate) const MAP_POPULATE: c_int = 0x8000;
    pub(crate) const MAP_STACK: c_int = 0x20000;
    pub(crate) const MS_ASYNC: c_int = 1;
    pub(crate) const MS_SYNC: c_int = 4;
    #[cfg(target_os = "android")]
    pub(crate) const _SC_PAGESIZE: c_int = 0x0027;
    #[cfg(not(target_os = "android"))]
    pub(crate) const _SC_PAGESIZE: c_int = 30;
    pub(crate) const MADV_FREE: c_int = 8;
}

#[cfg(target_os = "macos")]
mod os {
    use super::c_int;
    pub(crate) const MAP_ANON: c_int = 0x1000;
    pub(crate) const MAP_ANONYMOUS: c_int = MAP_ANON;
    pub(crate) const MS_ASYNC: c_int = 0x0001;
    pub(crate) const MS_SYNC: c_int = 0x0010;
    pub(crate) const _SC_PAGESIZE: c_int = 29;
    pub(crate) const MADV_FREE: c_int = 5;
}

#[cfg(target_os = "freebsd")]
mod os {
    use super::c_int;
    pub(crate) const MAP_ANON: c_int = 0x1000;
    pub(crate) const MAP_ANONYMOUS: c_int = MAP_ANON;
    pub(crate) const MAP_STACK: c_int = 0x0400;
    pub(crate) const MS_SYNC: c_int = 0x0000;
    pub(crate) const MS_ASYNC: c_int = 0x0001;
    pub(crate) const _SC_PAGESIZE: c_int = 47;
    pub(crate) const MADV_FREE: c_int = 5;
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd"
)))]
mod os {
    use super::c_int;
    pub(crate) const MAP_ANON: c_int = 0x1000;
    pub(crate) const MAP_ANONYMOUS: c_int = MAP_ANON;
    pub(crate) const MS_ASYNC: c_int = 0x0001;
    pub(crate) const MS_SYNC: c_int = 0x0010;
    pub(crate) const _SC_PAGESIZE: c_int = 30;
    pub(crate) const MADV_FREE: c_int = 5;
}

pub(crate) use self::os::*;

unsafe extern "C" {
    pub(crate) fn mmap(
        addr: *mut c_void,
        len: size_t,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: off_t,
    ) -> *mut c_void;
    pub(crate) fn munmap(addr: *mut c_void, len: size_t) -> c_int;
    pub(crate) fn mprotect(addr: *mut c_void, len: size_t, prot: c_int) -> c_int;
    pub(crate) fn msync(addr: *mut c_void, len: size_t, flags: c_int) -> c_int;
    pub(crate) fn madvise(addr: *mut c_void, len: size_t, advice: c_int) -> c_int;
    pub(crate) fn mlock(addr: *const c_void, len: size_t) -> c_int;
    pub(crate) fn munlock(addr: *const c_void, len: size_t) -> c_int;
    pub(crate) fn sysconf(name: c_int) -> c_long;
}
