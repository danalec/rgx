// SPDX-License-Identifier: AGPL-3.0-only

//! Microsoft SYLK (`.slk`, SYMBOLic Link) spreadsheet adapter.
//! Validates `ID;P` header and extracts `;`-delimited `C;X<col>;Y<row>;K<value>` cell records
//! as `R<row>C<col>\t<value>` lines (ignoring `B`/`I`/`U`/`S`/`F` formatting records).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rgx_core::{Adapter, Outcome, Reach};
use rgx_core::{Result, decline};

/// Maximum emitted cells per file.
const MAX_CELLS: usize = 200_000;

/// Microsoft's SYMBOLic Link spreadsheet.
pub struct Slk;
impl Adapter for Slk {
    fn name(&self) -> &'static str {
        "slk"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["slk"]
    }
    /// `Reach::Render`: SYLK is plain text and rendering omits formatting records, so raw source stays searchable.
    fn reach(&self) -> Reach {
        Reach::Render
    }
    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let text = String::from_utf8_lossy(data);
        let mut lines = text.lines();

        let header = lines
            .find(|l| !l.trim().is_empty())
            .map(str::trim)
            .unwrap_or("");
        if !header.starts_with("ID;P") {
            decline!("not a SYLK file (header is {header:?})");
        }

        let mut out = String::new();
        let mut emitted = 0usize;
        for line in lines {
            let line = line.trim_end_matches('\r').trim();
            match line.as_bytes().first() {
                None | Some(b'E') => continue,
                Some(b'C') => {
                    let Some((row, col, value)) = parse_cell(line) else {
                        continue;
                    };
                    if value.is_empty() {
                        continue;
                    }
                    let _ = writeln!(out, "R{row}C{col}\t{value}");
                    emitted += 1;
                    if emitted >= MAX_CELLS {
                        break;
                    }
                }
                _ => continue,
            }
        }

        if emitted == 0 {
            return Ok(Outcome::Bail("slk: no non-empty cells".into()));
        }
        Ok(Outcome::Text(out.into_bytes()))
    }
    fn extract_stream(
        &self,
        data: &[u8],
        path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        match self.extract(data, path)? {
            Outcome::Text(bytes) => {
                let s = core::str::from_utf8(&bytes).unwrap_or("");
                crate::emit_text_chunks(s, on_outcome);
            }
            other => {
                let _ = on_outcome(other);
            }
        }
        Ok(())
    }
}

/// Parse `(row, col, value)` from a `C;...` record (`X` and `Y` may appear in either order).
fn parse_cell(line: &str) -> Option<(u32, u32, &str)> {
    let mut row: Option<u32> = None;
    let mut col: Option<u32> = None;
    let mut value: Option<&str> = None;

    for field in split_fields(line) {
        let mut chars = field.chars();
        // Empty `;` fields are legal skipped columns.
        let Some(tag) = chars.next() else { continue };
        match tag {
            'X' => col = col_of(chars.as_str()),
            'Y' => row = chars.as_str().parse().ok(),
            'K' => value = Some(unquote(chars.as_str())),
            _ => {}
        }
    }
    Some((row?, col?, value.unwrap_or("")))
}

/// Split a SYLK line on `;` outside double-quoted strings.
fn split_fields(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut quoted = false;
    for (i, &b) in line.as_bytes().iter().enumerate() {
        match b {
            b'"' => quoted = !quoted,
            b';' if !quoted => {
                out.push(&line[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&line[start..]);
    out
}

/// Parse 1-based column index from `X` token (decimal `X27` or bijective base-26 `XAA` where `A`=1..`Z`=26, `AA`=27).
fn col_of(token: &str) -> Option<u32> {
    if token.is_empty() {
        return None;
    }
    if token.bytes().all(|b| b.is_ascii_digit()) {
        return token.parse().ok();
    }
    let mut n: u32 = 0;
    for b in token.bytes() {
        let up = b.to_ascii_uppercase();
        if !up.is_ascii_alphabetic() {
            return None;
        }
        n = n.checked_mul(26)?.checked_add((up - b'A' + 1) as u32)?;
    }
    Some(n)
}

/// Strips one layer of surrounding double quotes and trims the `~` escape
/// Excel writes for a leading quote inside a quoted value.
fn unquote(v: &str) -> &str {
    let v = v.trim();
    match v.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        Some(inner) => inner.strip_prefix('~').unwrap_or(inner),
        None => v,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    fn text_of(data: &[u8]) -> String {
        match Slk.extract(data, "a.slk").unwrap() {
            Outcome::Text(t) => String::from_utf8(t).unwrap(),
            _ => panic!("expected Outcome::Text"),
        }
    }

    #[test]
    fn a_two_by_two_sheet_renders_every_cell() {
        let data = b"ID;P\nC;Y1;X1;K\"name\"\nE\nC;Y1;X2;K\"qty\"\nE\nC;Y2;X1;K\"bolt\"\nE\nC;Y2;X2;K42\nE\n";
        assert_eq!(
            text_of(data),
            "R1C1\tname\nR1C2\tqty\nR2C1\tbolt\nR2C2\t42\n"
        );
    }

    #[test]
    fn the_x_and_y_tokens_may_arrive_in_either_order() {
        let a = text_of(b"ID;P\nC;Y2;X3;K\"a\"\nE\n");
        let b = text_of(b"ID;P\nC;X3;Y2;K\"a\"\nE\n");
        assert_eq!(
            a, b,
            "a writer that swapped the tokens must not lose the cell"
        );
        assert_eq!(a, "R2C3\ta\n");
    }

    #[test]
    fn columns_past_z_are_not_off_by_one() {
        assert_eq!(text_of(b"ID;P\nC;XZ;Y1;K\"z\"\nE\n"), "R1C26\tz\n");
        assert_eq!(text_of(b"ID;P\nC;XAA;Y1;K\"aa\"\nE\n"), "R1C27\taa\n");
        assert_eq!(col_of("AZ"), Some(52));
        assert_eq!(col_of("BA"), Some(53));
    }

    #[test]
    fn a_column_token_may_be_written_as_a_number_or_as_letters() {
        let by_number = text_of(b"ID;P\nC;X27;Y1;K\"v\"\nE\n");
        let by_letter = text_of(b"ID;P\nC;XAA;Y1;K\"v\"\nE\n");
        assert_eq!(by_number, "R1C27\tv\n");
        assert_eq!(by_letter, by_number);
    }

    #[test]
    fn a_quoted_value_containing_a_semicolon_stays_one_cell() {
        let got = text_of(b"ID;P\nC;Y1;X1;K\"a;b\"\nE\n");
        assert_eq!(got, "R1C1\ta;b\n");
        assert!(!got.contains("b\t"), "the value leaked into a second field");
    }

    #[test]
    fn an_empty_cell_is_not_a_row_of_text() {
        let got = text_of(b"ID;P\nC;Y1;X1;K\nE\nC;Y1;X2;K\"\"\nE\nC;Y1;X3;K\"kept\"\nE\n");
        assert_eq!(got, "R1C3\tkept\n");
    }

    #[test]
    fn formatting_records_are_not_searchable_content() {
        let got = text_of(b"ID;P\nB\nI\nF\"Arial\"\nC;Y1;X1;K\"bold\"\nE\n");
        assert_eq!(got, "R1C1\tbold\n", "B/I/F leaked into the payload");
    }

    #[test]
    fn a_file_without_the_header_is_not_ours() {
        let err = Slk.extract(b"C;Y1;X1;K\"a\"\nE\n", "a.slk");
        assert!(err.is_err(), "a bare cell stream must not be accepted");
    }

    #[test]
    fn the_header_is_the_semicolon_record_and_not_the_equals_spelling() {
        assert_eq!(text_of(b"ID;P\nC;Y1;X1;K\"a\"\nE\n"), "R1C1\ta\n");
        assert!(
            Slk.extract(b"ID=P\nC;Y1;X1;K\"a\"\nE\n", "a.slk").is_err(),
            "`ID=P` is not a SYLK header and must not be accepted"
        );
    }

    #[test]
    fn a_grid_with_nothing_in_it_bails_rather_than_returning_empty() {
        let out = Slk.extract(b"ID;P\nC;Y1;X1;K\nE\n", "a.slk").unwrap();
        assert!(
            matches!(out, Outcome::Bail(_)),
            "empty must fall through, not report success"
        );
    }

    #[test]
    fn an_unterminated_final_record_is_still_read() {
        assert_eq!(text_of(b"ID;P\nC;Y1;X1;K\"tail\""), "R1C1\ttail\n");
    }

    #[test]
    fn crlf_line_endings_do_not_leak_into_values() {
        let got = text_of(b"ID;P\r\nC;Y1;X1;K\"a\"\r\nE\r\n");
        assert_eq!(got, "R1C1\ta\n");
    }

    #[test]
    fn a_record_naming_one_coordinate_only_is_skipped_not_guessed() {
        let got = text_of(b"ID;P\nC;X1;K\"orphan\"\nE\nC;Y1;X1;K\"real\"\nE\n");
        assert_eq!(got, "R1C1\treal\n");
    }
}
