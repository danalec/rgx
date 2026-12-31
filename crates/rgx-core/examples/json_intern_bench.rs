// SPDX-License-Identifier: AGPL-3.0-only

//! Benchmarks JSON `Arena` string interning and decimal parsing across `std`
//! and `no_std` builds.
//!
//! ```text
//! cargo run --release --example json_intern_bench -p rgx-core
//! cargo run --release --example json_intern_bench -p rgx-core --no-default-features
//! ```

use std::time::Instant;

use rgx_core::tanukijson::value::Arena;

fn document(n: usize) -> String {
    let mut doc = String::with_capacity(n * 24);
    doc.push('{');
    for i in 0..n {
        if i > 0 {
            doc.push(',');
        }
        doc.push_str("\"key_");
        doc.push_str(&format!("{i:06}"));
        doc.push_str("\":");
        doc.push_str(&i.to_string());
    }
    doc.push('}');
    doc
}

fn float_document(n: usize) -> String {
    let mut doc = String::with_capacity(n * 40);
    doc.push('{');
    for i in 0..n {
        if i > 0 {
            doc.push(',');
        }
        doc.push_str("\"key_");
        doc.push_str(&format!("{i:06}"));
        doc.push_str("\":-");
        doc.push_str(&format!("{i}.5"));
        doc.push_str("125");
    }
    doc.push('}');
    doc
}

fn best_of_nine(mut f: impl FnMut() -> f64) -> f64 {
    let mut best = f64::MAX;
    for _ in 0..9 {
        let secs = f();
        if secs < best {
            best = secs;
        }
    }
    best * 1_000.0
}

fn parse_ms(doc: &str) -> f64 {
    best_of_nine(|| {
        let start = Instant::now();
        let arena = rgx_core::tanukijson::parse(doc).expect("the document parses");
        let elapsed = start.elapsed().as_secs_f64();
        std::hint::black_box(&arena);
        elapsed
    })
}

fn main() {
    let n: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(20_000);

    let doc = document(n);
    let floats = float_document(n);

    let arena = rgx_core::tanukijson::parse(&doc).expect("the document parses");
    let strings = arena.strings().len();

    let parse = parse_ms(&doc);
    let float_parse = parse_ms(&floats);

    let keys: Vec<String> = (0..n).map(|i| format!("key_{i:06}")).collect();
    let intern = best_of_nine(|| {
        let mut arena = Arena::new();
        let start = Instant::now();
        for k in &keys {
            arena.intern(k.clone());
        }
        let elapsed = start.elapsed().as_secs_f64();
        std::hint::black_box(&arena);
        elapsed
    });

    println!(
        "keys={n} interned={strings} parse={parse:.3} ms floats={float_parse:.3} ms \
         intern={intern:.3} ms"
    );

    let numbers: Vec<String> = (0..n).map(|i| format!("-{i}.5125")).collect();
    let own = best_of_nine(|| {
        let start = Instant::now();
        for number in &numbers {
            let value = rgx_core::parse_decimal(number).expect("the number parses");
            std::hint::black_box(value);
        }
        start.elapsed().as_secs_f64()
    });
    let library = best_of_nine(|| {
        let start = Instant::now();
        for number in &numbers {
            let value: f64 = number.parse().expect("the number parses");
            std::hint::black_box(value);
        }
        start.elapsed().as_secs_f64()
    });
    println!("numbers={n} own={own:.3} ms library={library:.3} ms");
}
