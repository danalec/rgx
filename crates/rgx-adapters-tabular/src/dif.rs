// SPDX-License-Identifier: AGPL-3.0-only

//! DIF (Data Interchange Format) -- the VisiCalc spreadsheet interchange
//! format that survived into Lotus 1-2-3 and Excel.
//!
//! Plain text. Sections are keyword lines that name what follows:
//!
//! ```text
//! TABLE
//! 0,1
//! "<title>"
//! VECTORS
//! 0,N
//! ""
//! <type-token>          # NUMBER or STRING, repeated N times
//! TUPLES
//! 0,N
//! ""
//! <type-token>          # same tokens, but one per ROW rather than per
//!                       # column; the values themselves are in DATA
//! DATA
//! 0,0
//! "<value>"             # a logical row is one or more cell values...
//! -1,0                  # ...closed by a sentinel pair (-1,0) or ""
//! -1,0
//! EOT
//! ```
//!
//! Rows close on either `""` or `-1,0`; cells emit as `C<col>\t<value>`.
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rgx_core::bail;
use rgx_core::{Adapter, Outcome, Reach, Result, decline};

/// Maximum emitted rows per workbook.
const MAX_ROWS: usize = 200_000;
/// Maximum cells per row.
const MAX_COLS: usize = 16_384;

/// DIF: Data Interchange Format, the VisiCalc/Lotus/Excel text interchange.
pub struct Dif;
impl Adapter for Dif {
    fn name(&self) -> &'static str {
        "dif"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["dif"]
    }
    /// `Reach::Render`: DIF is plain text and rendering omits section/type headers, so raw source stays searchable.
    fn reach(&self) -> Reach {
        Reach::Render
    }
    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let text = String::from_utf8_lossy(data);
        let mut out = String::new();
        let mut emitted = 0usize;

        let mut section = Section::Header;
        let mut col_types: Vec<DifType> = Vec::new();
        let mut row_types: Vec<DifType> = Vec::new();
        let mut col_index: u32 = 0;
        let mut row_buf: Vec<String> = Vec::new();

        for (lineno, raw) in text.lines().enumerate() {
            let line = raw.trim_end_matches('\r').trim();
            if line.is_empty() {
                continue;
            }
            match line {
                "TABLE" => {
                    section = Section::Header;
                    continue;
                }
                "VECTORS" => {
                    section = Section::Vectors;
                    continue;
                }
                "TUPLES" => {
                    section = Section::Tuples;
                    row_types.clear();
                    continue;
                }
                "DATA" => {
                    flush_row(&mut row_buf, &mut col_index, &mut out, &mut emitted)?;
                    section = Section::Data;
                    continue;
                }
                "EOT" | "EOD" => {
                    // Some writers close DATA with `EOD` instead of `EOT`.
                    flush_row(&mut row_buf, &mut col_index, &mut out, &mut emitted)?;
                    break;
                }
                _ => {}
            }

            match section {
                Section::Header => {
                    // TABLE holds optional `0,1` count (possibly space-padded) and quoted title.
                    if !is_count_line(line) && !(line.starts_with('"') && line.ends_with('"')) {
                        decline!("dif: header line {line:?} unexpected (lineno {lineno})");
                    }
                }
                Section::Vectors => {
                    // VECTORS: `<cols>,<rows>`, `""`, then column type tokens.
                    if col_types.is_empty() {
                        let (a, b) = split_pair(line);
                        let cols = a.max(b);
                        if cols == 0 || cols as usize > MAX_COLS {
                            bail!("dif: VECTORS declares {cols} columns");
                        }
                        col_types = vec![DifType::Number; cols as usize];
                        col_index = 0;
                    } else if line == "\"\"" {
                    } else if let Some(t) = DifType::from_token(line) {
                        if (col_index as usize) < col_types.len() {
                            col_types[col_index as usize] = t;
                        }
                        col_index += 1;
                    } else {
                        bail!("dif: VECTORS type token {line:?} unknown (lineno {lineno})");
                    }
                }
                Section::Tuples => {
                    // TUPLES mirrors VECTORS with per-row type tokens (consumed and ignored).
                    if row_types.is_empty() && is_pair_line(line) {
                        let (a, b) = split_pair(line);
                        let rows = a.max(b);
                        if rows == 0 || rows as usize > MAX_COLS {
                            bail!("dif: TUPLES declares {rows} rows");
                        }
                        row_types = vec![DifType::Number; rows as usize];
                    } else if line != "\"\"" && !is_tuples_token(line) {
                        bail!("dif: TUPLES line {line:?} unexpected (lineno {lineno})");
                    }
                }
                Section::Data => {
                    if line == "\"\"" {
                        flush_row(&mut row_buf, &mut col_index, &mut out, &mut emitted)?;
                        continue;
                    }
                    if is_sentinel(line) {
                        flush_row(&mut row_buf, &mut col_index, &mut out, &mut emitted)?;
                        continue;
                    }
                    if line.starts_with('"') && line.ends_with('"') && line.len() >= 2 {
                        let v = unquote(line);
                        row_buf.push(v.to_string());
                        col_index += 1;
                    } else if let Some((a, b)) = parse_pair(line) {
                        if a == -1 || b == -1 {
                            flush_row(&mut row_buf, &mut col_index, &mut out, &mut emitted)?;
                        } else if a >= 0 && (a as usize) < col_types.len().max(1) {
                            col_index = a as u32;
                        } else if b == 0 {
                        } else {
                            bail!("dif: pair {line:?} out of range (lineno {lineno})");
                        }
                    } else if let Ok(n) = line.parse::<f64>() {
                        let mut s = String::new();
                        let _ = write!(s, "{n}");
                        row_buf.push(s);
                        col_index += 1;
                    } else {
                        // Preserve bare tokens (`BOT`, unquoted labels) as cell values.
                        row_buf.push(line.to_string());
                        col_index += 1;
                    }
                    if row_buf.len() >= MAX_COLS {
                        flush_row(&mut row_buf, &mut col_index, &mut out, &mut emitted)?;
                    }
                    if emitted >= MAX_ROWS {
                        break;
                    }
                }
            }
        }
        if emitted == 0 {
            bail!("dif: no rows emitted");
        }
        Ok(Outcome::Text(out.into_bytes()))
    }
    fn extract_stream(
        &self,
        data: &[u8],
        path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        if let Outcome::Text(bytes) = self.extract(data, path)? {
            let s = core::str::from_utf8(&bytes).unwrap_or("");
            crate::emit_text_chunks(s, on_outcome);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum DifType {
    Number,
    String,
}

impl DifType {
    fn from_token(s: &str) -> Option<Self> {
        match s {
            "NUMBER" => Some(DifType::Number),
            "STRING" => Some(DifType::String),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    Header,
    Vectors,
    Tuples,
    Data,
}

/// Row-type tokens valid inside `TUPLES` (including `BUTT`/`BSTR`).
fn is_tuples_token(s: &str) -> bool {
    matches!(s, "NUMBER" | "STRING" | "BUTT" | "BSTR")
}

/// True when `line` is `<int>` or `<int>,<int>`.
fn is_pair_line(line: &str) -> bool {
    let mut parts = line.splitn(2, ',');
    let a = parts.next();
    let b = parts.next();
    match (a, b) {
        (Some(a), Some(b)) => a.trim().parse::<i64>().is_ok() && b.trim().parse::<i64>().is_ok(),
        (Some(a), None) => a.trim().parse::<i64>().is_ok(),
        _ => false,
    }
}

fn flush_row(
    row_buf: &mut Vec<String>,
    col_index: &mut u32,
    out: &mut String,
    emitted: &mut usize,
) -> Result<()> {
    for (i, v) in row_buf.iter().enumerate() {
        let _ = writeln!(out, "C{}\t{}", i, v);
        *emitted += 1;
    }
    row_buf.clear();
    *col_index = 0;
    Ok(())
}

fn is_sentinel(line: &str) -> bool {
    // `-1` alone, `-1,0`, `0,-1`, and `-1,-1` all close a row in the writers
    // that mix them.
    let parts: Vec<&str> = line.split(',').collect();
    if parts.len() == 1 {
        return parts[0].trim() == "-1";
    }
    if parts.len() == 2 {
        let a = parts[0].trim().parse::<i64>().unwrap_or(0);
        let b = parts[1].trim().parse::<i64>().unwrap_or(0);
        return a == -1 || b == -1;
    }
    false
}

/// Parse strict `<int>,<int>` pair lines (`None` on single numbers or text).
fn parse_pair(line: &str) -> Option<(i64, i64)> {
    let (a, b) = line.split_once(',')?;
    Some((a.trim().parse::<i64>().ok()?, b.trim().parse::<i64>().ok()?))
}

fn split_pair(line: &str) -> (i64, i64) {
    let mut it = line.split(',');
    let a = it
        .next()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .unwrap_or(0);
    let b = it
        .next()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .unwrap_or(0);
    (a, b)
}

fn unquote(s: &str) -> &str {
    let s = s.trim();
    match s.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        Some(inner) => inner,
        None => s,
    }
}

/// True when `line` is a TABLE-count line: two integers separated by a
/// comma, with optional whitespace (e.g. `0,1`, `0 , 1`, `0  ,  1`).
fn is_count_line(line: &str) -> bool {
    let mut parts = line.split(',');
    let a = parts.next().unwrap_or("").trim();
    let b = parts.next().unwrap_or("").trim();
    if parts.next().is_some() {
        return false;
    }
    !a.is_empty()
        && !b.is_empty()
        && a.bytes().all(|b| b.is_ascii_digit())
        && b.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_of(data: &[u8]) -> String {
        match Dif.extract(data, "a.dif").unwrap() {
            Outcome::Text(t) => String::from_utf8(t).unwrap(),
            _ => panic!("expected Outcome::Text"),
        }
    }

    #[test]
    fn minimal_two_by_two() {
        let body = "TABLE\n0,1\n\"tiny\"\nVECTORS\n0,2\n\"\"\nNUMBER\nNUMBER\nDATA\n0,0\n\"1\"\n0,0\n\"2\"\n-1,0\n0,0\n\"3\"\n0,0\n\"4\"\n-1,0\nEOT\n";
        let out = text_of(body.as_bytes());
        assert!(out.contains("C0\t1"), "{out}");
        assert!(out.contains("C1\t2"));
        assert!(out.contains("C0\t3"));
        assert!(out.contains("C1\t4"));
    }

    #[test]
    fn strings_with_quotes_and_spaces() {
        let body = "TABLE\n0,1\n\"\"\nVECTORS\n0,1\n\"\"\nSTRING\nDATA\n0,0\n\"hello; world\"\n-1,0\nEOT\n";
        let out = text_of(body.as_bytes());
        assert!(out.contains("hello; world"), "{out}");
    }

    #[test]
    fn empty_sentinel_closes_row() {
        // Some writers use `""` instead of `-1,0` to close a row.
        let body = "TABLE\n0,1\n\"\"\nVECTORS\n0,2\n\"\"\nNUMBER\nNUMBER\nDATA\n0,0\n\"10\"\n0,0\n\"20\"\n\"\"\n0,0\n\"30\"\n0,0\n\"40\"\n\"\"\nEOT\n";
        let out = text_of(body.as_bytes());
        assert!(out.contains("C0\t10"), "{out}");
        assert!(out.contains("C1\t40"), "{out}");
    }

    #[test]
    fn rejects_a_file_that_is_not_dif() {
        // No `TABLE` keyword: the header section never advances.
        let r = Dif.extract(b"hello world\n", "a.dif");
        assert!(r.is_err(), "expected bail");
    }

    #[test]
    fn a_tuples_block_is_read_rather_than_refused() {
        let body = "TABLE\n0,1\n\"with tuples\"\nVECTORS\n0,2\n\"\"\nNUMBER\nSTRING\n\
TUPLES\n0,2\n\"\"\nNUMBER\nSTRING\nDATA\n0,0\n\"7\"\n0,0\n\"seven\"\n-1,0\nEOT\n";
        let out = text_of(body.as_bytes());
        assert!(out.contains("C0\t7"), "{out}");
        assert!(out.contains("C1\tseven"), "{out}");
    }

    #[test]
    fn tuples_accepts_the_boolean_row_types() {
        let body = "TABLE\n0,1\n\"b\"\nVECTORS\n0,1\n\"\"\nNUMBER\n\
TUPLES\n0,2\n\"\"\nBUTT\nNUMBER\nDATA\n0,0\n\"1\"\n-1,0\n0,0\n\"2\"\n-1,0\nEOT\n";
        let out = text_of(body.as_bytes());
        assert!(out.contains("C0\t1"), "{out}");
        assert!(out.contains("C0\t2"), "{out}");
    }

    #[test]
    fn eod_closes_the_file_and_the_last_row_with_it() {
        let eod = "TABLE\n0,1\n\"\"\nVECTORS\n0,2\n\"\"\nNUMBER\nNUMBER\n\
DATA\n0,0\n\"10\"\n0,0\n\"20\"\n-1,0\n0,0\n\"30\"\n0,0\n\"40\"\nEOD\n";
        let out = text_of(eod.as_bytes());
        assert!(
            out.contains("C0\t30"),
            "the last row must not be dropped: {out}"
        );
        assert!(out.contains("C1\t40"), "{out}");

        let eot = eod.replace("EOD", "EOT");
        assert_eq!(text_of(eot.as_bytes()), out, "both terminators agree");
    }

    #[test]
    fn a_tuples_block_still_refuses_a_line_it_cannot_place() {
        let body = "TABLE\n0,1\n\"\"\nVECTORS\n0,1\n\"\"\nNUMBER\n\
TUPLES\n0,1\n\"\"\nwhat is this\nDATA\n0,0\n\"1\"\n-1,0\nEOT\n";
        assert!(Dif.extract(body.as_bytes(), "a.dif").is_err());
    }
}
