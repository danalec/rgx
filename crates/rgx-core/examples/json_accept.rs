// SPDX-License-Identifier: AGPL-3.0-only

//! RFC 8259 conformance runner for [`rgx_core::tanukijson`]: exits 0 if the
//! input file parses as valid JSON, 1 on parse rejection, 3 on I/O error, and
//! 4 on invalid UTF-8.
//!
//! ```text
//! cargo run --release -p rgx-core --example json_accept -- <document>
//! ```

fn main() {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("json_accept: a document path is the whole interface");
        std::process::exit(2);
    };
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(_) => {
            eprintln!("json_accept: cannot read {path}");
            std::process::exit(3);
        }
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        eprintln!("json_accept: not UTF-8");
        std::process::exit(4);
    };
    if rgx_core::tanukijson::parse(text).is_err() {
        std::process::exit(1);
    }
}
