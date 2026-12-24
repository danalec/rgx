// SPDX-License-Identifier: AGPL-3.0-only

//! `.xz` container framing ([`container`]) and CRC-64/XZ check ([`crc64`]).

pub mod container;
pub mod crc64;

pub use container::XzReader;
