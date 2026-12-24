// SPDX-License-Identifier: AGPL-3.0-only

//! Plain-text sequencing and structural biology renderers (`Reach::Render`): FASTA, FASTQ, VCF, GFF/GTF, PDB, and mmCIF.
//!
//! Unwraps multi-line sequences/records and normalizes fixed-width or tab-delimited fields into space-separated searchable lines.

use alloc::string::String;
#[cfg(any(feature = "gff", feature = "mmcif", feature = "pdb", feature = "vcf"))]
use alloc::string::ToString;
#[cfg(any(feature = "gff", feature = "mmcif", feature = "pdb", feature = "vcf"))]
use alloc::vec::Vec;
use core::fmt::Write as _;
#[cfg(any(feature = "fastq", feature = "gff", feature = "mmcif", feature = "vcf"))]
use rgx_core::bail;
use rgx_core::{Adapter, Outcome, Reach, Result, decline};

/// Maximum rendered output size.
#[cfg(any(
    feature = "fasta",
    feature = "fastq",
    feature = "gff",
    feature = "mmcif",
    feature = "pdb",
    feature = "vcf"
))]
const MAX_RENDER: usize = 64 << 20;

/// FASTA sequence renderer.
#[cfg(feature = "fasta")]
pub struct Fasta;
#[cfg(feature = "fasta")]
impl Adapter for Fasta {
    fn name(&self) -> &'static str {
        "fasta"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["fasta", "fna", "faa", "fas", "frn", "ffn"]
    }
    fn reach(&self) -> Reach {
        Reach::Render
    }
    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        Ok(Outcome::Text(render_fasta(data)?.into_bytes()))
    }
    fn extract_stream(
        &self,
        data: &[u8],
        path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        crate::emit_outcome_chunks(self.extract(data, path)?, on_outcome);
        Ok(())
    }
}

#[cfg(feature = "fasta")]
fn render_fasta(data: &[u8]) -> Result<String> {
    let src = String::from_utf8_lossy(data);
    let mut body = String::new();
    let mut records = 0usize;
    let mut bases = 0usize;
    let mut longest = 0usize;
    let mut description: Option<&str> = None;
    let mut sequence = String::new();

    for line in src.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix('>') {
            if let Some(desc) = description.take() {
                records += 1;
                bases += sequence.len();
                if sequence.len() > longest {
                    longest = sequence.len();
                }
                let _ = writeln!(body, ">{desc}");
                let _ = writeln!(body, "{}", sequence);
                sequence.clear();
            }
            description = Some(rest.trim());
        } else if description.is_some() {
            sequence.push_str(line);
        } else if !line.is_empty() {
            decline!("fasta: sequence data before the first '>' header");
        }
    }
    if let Some(desc) = description.take() {
        records += 1;
        bases += sequence.len();
        if sequence.len() > longest {
            longest = sequence.len();
        }
        let _ = writeln!(body, ">{desc}");
        let _ = writeln!(body, "{}", sequence);
    }

    if records == 0 {
        decline!("fasta: no '>' header, so no records");
    }
    Ok(finish(
        &format!("fasta: {records} records, {bases} bases (longest {longest})"),
        &body,
    ))
}

/// FASTQ read renderer (unwraps multi-line sequence and quality blocks).
#[cfg(feature = "fastq")]
pub struct Fastq;
#[cfg(feature = "fastq")]
impl Adapter for Fastq {
    fn name(&self) -> &'static str {
        "fastq"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["fastq", "fq"]
    }
    fn reach(&self) -> Reach {
        Reach::Render
    }
    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        Ok(Outcome::Text(render_fastq(data)?.into_bytes()))
    }
    fn extract_stream(
        &self,
        data: &[u8],
        path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        crate::emit_outcome_chunks(self.extract(data, path)?, on_outcome);
        Ok(())
    }
}

#[cfg(feature = "fastq")]
fn render_fastq(data: &[u8]) -> Result<String> {
    let src = String::from_utf8_lossy(data);
    let mut body = String::new();
    let mut reads = 0usize;
    let mut bases = 0usize;
    let mut mismatched = 0usize;

    let mut lines = src.lines().map(|l| l.trim_end_matches('\r'));
    while let Some(header) = lines.next() {
        if header.trim().is_empty() {
            continue;
        }
        let Some(id) = header.strip_prefix('@') else {
            if reads == 0 {
                decline!("fastq: the first record does not start with '@'");
            }
            bail!("fastq: a record does not start with '@'");
        };
        let mut sequence = String::new();
        let mut saw_plus = false;
        for line in lines.by_ref() {
            if line.starts_with('+') {
                saw_plus = true;
                break;
            }
            sequence.push_str(line.trim());
        }
        if !saw_plus {
            bail!("fastq: a record has no '+' line");
        }
        let mut quality = String::new();
        while quality.len() < sequence.len() {
            let Some(line) = lines.next() else {
                break;
            };
            quality.push_str(line.trim_end());
        }
        if quality.len() != sequence.len() {
            mismatched += 1;
        }
        reads += 1;
        bases += sequence.len();
        let _ = writeln!(body, "@{id}");
        let _ = writeln!(body, "{sequence}");
        let _ = writeln!(body, "+");
        let _ = writeln!(body, "{quality}");
    }

    if reads == 0 {
        decline!("fastq: no '@' header, so no reads");
    }
    let mut summary = format!("fastq: {reads} reads, {bases} bases");
    if mismatched > 0 {
        let _ = write!(
            summary,
            ", {mismatched} read(s) whose quality is not as long as its sequence"
        );
    }
    Ok(finish(&summary, &body))
}

/// VCF variant table renderer.
#[cfg(feature = "vcf")]
pub struct Vcf;
#[cfg(feature = "vcf")]
impl Adapter for Vcf {
    fn name(&self) -> &'static str {
        "vcf"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["vcf"]
    }
    fn reach(&self) -> Reach {
        Reach::Render
    }
    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        Ok(Outcome::Text(render_vcf(data)?.into_bytes()))
    }
    fn extract_stream(
        &self,
        data: &[u8],
        path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        crate::emit_outcome_chunks(self.extract(data, path)?, on_outcome);
        Ok(())
    }
}

#[cfg(feature = "vcf")]
fn render_vcf(data: &[u8]) -> Result<String> {
    let src = String::from_utf8_lossy(data);
    let mut body = String::new();
    let mut variants = 0usize;
    let mut samples = 0usize;
    let mut contigs = 0usize;
    let mut saw_header = false;

    for line in src.lines() {
        let line = line.trim_end_matches('\r');
        if line.starts_with('#') {
            if line.starts_with("##contig=") {
                contigs += 1;
            }
            if line.starts_with("#CHROM") {
                saw_header = true;
                let cols: Vec<&str> = line.split('\t').collect();
                if let Some(fmt) = cols.iter().position(|c| *c == "FORMAT") {
                    samples = cols.len().saturating_sub(fmt + 1);
                }
                let _ = writeln!(body, "{}", line.replace('\t', " "));
            } else {
                let _ = writeln!(body, "{line}");
            }
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        if !saw_header {
            if variants == 0 {
                decline!("vcf: the file does not open with the #CHROM header line");
            }
            bail!("vcf: a variant before the #CHROM header line");
        }
        variants += 1;
        let cols: Vec<&str> = line.split('\t').collect();
        let mut rendered: Vec<String> = Vec::with_capacity(cols.len());
        for (i, col) in cols.iter().enumerate() {
            if i == 7 {
                rendered.push(
                    col.split(';')
                        .filter(|p| !p.is_empty())
                        .collect::<Vec<_>>()
                        .join(" "),
                );
            } else {
                rendered.push((*col).to_string());
            }
        }
        let _ = writeln!(body, "{}", rendered.join(" "));
    }

    if !saw_header {
        decline!("vcf: no #CHROM header line");
    }
    Ok(finish(
        &format!("vcf: {variants} variants, {samples} sample(s), {contigs} contig(s)"),
        &body,
    ))
}

/// GFF2/GFF3/GTF feature table renderer.
#[cfg(feature = "gff")]
pub struct Gff;
#[cfg(feature = "gff")]
impl Adapter for Gff {
    fn name(&self) -> &'static str {
        "gff"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["gff", "gff2", "gff3", "gtf"]
    }
    fn reach(&self) -> Reach {
        Reach::Render
    }
    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        Ok(Outcome::Text(render_gff(data)?.into_bytes()))
    }
    fn extract_stream(
        &self,
        data: &[u8],
        path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        crate::emit_outcome_chunks(self.extract(data, path)?, on_outcome);
        Ok(())
    }
}

#[cfg(feature = "gff")]
fn render_gff(data: &[u8]) -> Result<String> {
    let src = String::from_utf8_lossy(data);
    let mut body = String::new();
    let mut features = 0usize;
    let mut kinds: Vec<(String, usize)> = Vec::new();
    let mut seqids: Vec<String> = Vec::new();

    for line in src.lines() {
        let line = line.trim_end_matches('\r');
        if line.starts_with('#') || line.trim().is_empty() {
            let _ = writeln!(body, "{line}");
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 8 {
            if features == 0 {
                decline!("gff: the first line has {} columns, not 8 or 9", cols.len());
            }
            bail!("gff: a feature has {} columns, not 8 or 9", cols.len());
        }
        features += 1;
        let kind = cols[2].to_string();
        match kinds.iter_mut().find(|(k, _)| *k == kind) {
            Some((_, n)) => *n += 1,
            None => kinds.push((kind, 1)),
        }
        if !seqids.iter().any(|s| s == cols[0]) {
            seqids.push(cols[0].to_string());
        }
        let mut rendered: Vec<String> = cols[..7].iter().map(|c| (*c).to_string()).collect();
        // Attributes sit in the last column (col 8 in 8-col GFF2; col 9 in GFF3/GTF).
        if cols.len() > 8 {
            rendered.push(cols[7].to_string());
        }
        rendered.push(attributes(cols[cols.len() - 1]));
        let _ = writeln!(body, "{}", rendered.join(" "));
    }

    if features == 0 {
        decline!("gff: no feature lines");
    }
    let kinds: Vec<String> = kinds.iter().map(|(k, n)| format!("{n} {k}")).collect();
    Ok(finish(
        &format!(
            "gff: {features} features ({}) on {} seqid(s)",
            kinds.join(", "),
            seqids.len()
        ),
        &body,
    ))
}

/// Normalizes GFF3 (`k=v`) and GTF (`k "v"`) semicolon-separated attributes to `k=v`.
#[cfg(feature = "gff")]
fn attributes(raw: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    for part in raw.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((k, v)) = part.split_once('=') {
            let (k, v) = (k.trim(), v.trim());
            if k.is_empty() {
                out.push(part.to_string());
            } else {
                out.push(format!("{k}={v}"));
            }
            continue;
        }
        if let Some((k, v)) = part.split_once(char::is_whitespace) {
            let k = k.trim();
            let v = v.trim().trim_matches('"').trim_matches('\'');
            if !k.is_empty() && !v.is_empty() {
                out.push(format!("{k}={v}"));
                continue;
            }
        }
        out.push(part.to_string());
    }
    out.join(" ")
}

/// Protein Data Bank (`.pdb`) fixed-column renderer.
#[cfg(feature = "pdb")]
pub struct Pdb;
#[cfg(feature = "pdb")]
impl Adapter for Pdb {
    fn name(&self) -> &'static str {
        "pdb"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["pdb", "ent"]
    }
    fn reach(&self) -> Reach {
        Reach::Render
    }
    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        Ok(Outcome::Text(render_pdb(data)?.into_bytes()))
    }
    fn extract_stream(
        &self,
        data: &[u8],
        path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        crate::emit_outcome_chunks(self.extract(data, path)?, on_outcome);
        Ok(())
    }
}

#[cfg(feature = "pdb")]
fn render_pdb(data: &[u8]) -> Result<String> {
    let src = String::from_utf8_lossy(data);
    let mut body = String::new();
    let mut atoms = 0usize;
    let mut chains: Vec<String> = Vec::new();
    let mut models = 0usize;
    let mut pending: Option<(String, Vec<String>)> = None;

    for line in src.lines() {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let record = line.get(..6).unwrap_or("").trim().to_string();
        let continues = pending
            .as_ref()
            .map(|(kind, _)| (line.len() > 10 && line.starts_with(' ')) || record == *kind);
        if continues == Some(true) {
            let (_, parts) = pending.as_mut().unwrap();
            parts.push(line.get(10..).unwrap_or("").trim().to_string());
            continue;
        }
        if let Some((kind, parts)) = pending.take() {
            let _ = writeln!(body, "{}", free_text(&kind, &parts));
        }
        match record.as_str() {
            "ATOM" | "HETATM" => {
                atoms += 1;
                let chain = field(line, 22, 22).to_string();
                if !chain.is_empty() && !chains.contains(&chain) {
                    chains.push(chain);
                }
                let _ = writeln!(body, "{}", atom_line(line));
            }
            "MODEL" => {
                models += 1;
                let _ = writeln!(body, "MODEL {}", field(line, 11, 14));
            }
            "ENDMDL" => {
                let _ = writeln!(body, "ENDMDL");
            }
            "HEADER" | "TITLE" | "COMPND" | "SOURCE" | "REMARK" | "EXPDTA" | "KEYWDS"
            | "AUTHOR" | "REVDAT" | "JRNL" => {
                let rest = line.get(10..).unwrap_or("").trim().to_string();
                pending = Some((record.clone(), vec![rest]));
            }
            _ => {
                let _ = writeln!(body, "{line}");
            }
        }
    }
    if let Some((kind, parts)) = pending.take() {
        let _ = writeln!(body, "{}", free_text(&kind, &parts));
    }

    if atoms == 0 {
        decline!("pdb: no ATOM or HETATM record");
    }
    Ok(finish(
        &format!(
            "pdb: {atoms} atoms, {} chain(s), {models} model(s)",
            chains.len()
        ),
        &body,
    ))
}

/// Formats fixed-column `ATOM` / `HETATM` fields (1-based PDB spec columns).
#[cfg(feature = "pdb")]
fn atom_line(line: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    for (from, to) in [
        (1, 6),
        (7, 11),
        (13, 16),
        (18, 20),
        (22, 22),
        (23, 26),
        (31, 38),
        (39, 46),
        (47, 54),
        (55, 60),
        (61, 66),
        (77, 78),
    ] {
        let v = field(line, from, to);
        if !v.is_empty() {
            parts.push(v.to_string());
        }
    }
    parts.join(" ")
}

#[cfg(feature = "pdb")]
fn free_text(kind: &str, parts: &[String]) -> String {
    let body: Vec<&str> = parts
        .iter()
        .map(|p| p.as_str())
        .filter(|p| !p.is_empty())
        .collect();
    if body.is_empty() {
        kind.to_string()
    } else {
        format!("{kind} {}", body.join(" "))
    }
}

#[cfg(feature = "pdb")]
fn field(line: &str, from: usize, to: usize) -> &str {
    if from == 0 || from > line.len() {
        return "";
    }
    let start = from - 1;
    let end = to.min(line.len());
    if start >= end {
        return "";
    }
    line.get(start..end).unwrap_or("").trim()
}

/// Macromolecular CIF (`.cif` / `.mmcif`) item and `loop_` row renderer.
#[cfg(feature = "mmcif")]
pub struct MmCif;
#[cfg(feature = "mmcif")]
impl Adapter for MmCif {
    fn name(&self) -> &'static str {
        "mmcif"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["cif", "mmcif"]
    }
    fn reach(&self) -> Reach {
        Reach::Render
    }
    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        Ok(Outcome::Text(render_mmcif(data)?.into_bytes()))
    }
    fn extract_stream(
        &self,
        data: &[u8],
        path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        crate::emit_outcome_chunks(self.extract(data, path)?, on_outcome);
        Ok(())
    }
}

#[cfg(feature = "mmcif")]
fn render_mmcif(data: &[u8]) -> Result<String> {
    let src = String::from_utf8_lossy(data);
    let mut body = String::new();
    let mut blocks = 0usize;
    let mut items = 0usize;
    let mut loops = 0usize;
    let mut rows = 0usize;

    let mut lines = src.lines().map(|l| l.trim_end_matches('\r'));
    let mut tags: Vec<String> = Vec::new();
    let mut values: Vec<String> = Vec::new();
    let mut in_loop = false;
    let mut header_written = false;
    let mut values_seen = false;

    while let Some(line) = lines.next() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with("data_") {
            if in_loop {
                flush_loop(
                    &mut body,
                    &mut tags,
                    &mut values,
                    &mut loops,
                    &mut rows,
                    &mut header_written,
                );
                in_loop = false;
            }
            blocks += 1;
            let _ = writeln!(body, "{trimmed}");
            continue;
        }
        if trimmed == "loop_" {
            if in_loop {
                flush_loop(
                    &mut body,
                    &mut tags,
                    &mut values,
                    &mut loops,
                    &mut rows,
                    &mut header_written,
                );
            }
            in_loop = true;
            header_written = false;
            values_seen = false;
            tags.clear();
            values.clear();
            continue;
        }
        if in_loop {
            if trimmed.starts_with('_') {
                if !values_seen {
                    tags.push(trimmed.to_string());
                    continue;
                }
                flush_loop(
                    &mut body,
                    &mut tags,
                    &mut values,
                    &mut loops,
                    &mut rows,
                    &mut header_written,
                );
                in_loop = false;
            } else if let Some(text) = trimmed.strip_prefix(';') {
                values_seen = true;
                if !header_written {
                    let _ = writeln!(body, "loop_ {}", tags.join(" "));
                    header_written = true;
                }
                let mut value = text.to_string();
                for cont in lines.by_ref() {
                    if let Some(done) = cont.strip_prefix(';') {
                        value.push('\n');
                        value.push_str(done);
                        break;
                    }
                    value.push('\n');
                    value.push_str(cont);
                }
                values.push(value);
                while !tags.is_empty() && values.len() >= tags.len() {
                    let row: Vec<String> = values.drain(..tags.len()).collect();
                    let _ = writeln!(body, "{}", row.join(" "));
                    rows += 1;
                }
                continue;
            } else {
                values_seen = true;
                if !header_written {
                    let _ = writeln!(body, "loop_ {}", tags.join(" "));
                    header_written = true;
                }
                // `loop_` values are a token stream grouped by `tags.len()`, independent of line breaks.
                for token in cif_tokens(trimmed) {
                    values.push(token);
                }
                while !tags.is_empty() && values.len() >= tags.len() {
                    let row: Vec<String> = values.drain(..tags.len()).collect();
                    let _ = writeln!(body, "{}", row.join(" "));
                    rows += 1;
                }
                continue;
            }
        }
        let (tag, rest) = match trimmed.split_once(char::is_whitespace) {
            Some((t, r)) => (t, r.trim().to_string()),
            None => (trimmed, String::new()),
        };
        let value = if rest.is_empty() {
            let Some(next) = lines.next() else {
                bail!("mmcif: the item {tag} has no value");
            };
            let next = next.trim().to_string();
            if let Some(text) = next.strip_prefix(';') {
                let mut value = text.to_string();
                for cont in lines.by_ref() {
                    if let Some(done) = cont.strip_prefix(';') {
                        value.push('\n');
                        value.push_str(done);
                        break;
                    }
                    value.push('\n');
                    value.push_str(cont);
                }
                value
            } else {
                unquote(&next)
            }
        } else if let Some(text) = rest.strip_prefix(';') {
            let mut value = text.to_string();
            for cont in lines.by_ref() {
                if let Some(done) = cont.strip_prefix(';') {
                    value.push('\n');
                    value.push_str(done);
                    break;
                }
                value.push('\n');
                value.push_str(cont);
            }
            value
        } else {
            unquote(&rest)
        };
        items += 1;
        if value.starts_with('\n') {
            let _ = writeln!(body, "{tag}{value}");
        } else {
            let _ = writeln!(body, "{tag} {value}");
        }
    }
    if in_loop {
        flush_loop(
            &mut body,
            &mut tags,
            &mut values,
            &mut loops,
            &mut rows,
            &mut header_written,
        );
    }

    if blocks == 0 {
        decline!("mmcif: no data_ block");
    }
    Ok(finish(
        &format!("mmcif: {blocks} block(s), {items} item(s), {loops} loop(s), {rows} row(s)"),
        &body,
    ))
}

#[cfg(feature = "mmcif")]
fn flush_loop(
    out: &mut String,
    tags: &mut [String],
    values: &mut Vec<String>,
    loops: &mut usize,
    rows: &mut usize,
    header_written: &mut bool,
) {
    if tags.is_empty() {
        values.clear();
        return;
    }
    *loops += 1;
    if !*header_written {
        let _ = writeln!(out, "loop_ {}", tags.join(" "));
        *header_written = true;
    }
    while values.len() >= tags.len() {
        let row: Vec<String> = values.drain(..tags.len()).collect();
        let _ = writeln!(out, "{}", row.join(" "));
        *rows += 1;
    }
    if !values.is_empty() {
        let _ = writeln!(
            out,
            "note: {} value(s) of this loop do not fill a row of {}",
            values.len(),
            tags.len()
        );
        let _ = writeln!(out, "{}", values.join(" "));
        values.clear();
    }
}

#[cfg(feature = "mmcif")]
fn unquote(value: &str) -> String {
    let v = value.trim();
    if v.len() >= 2
        && ((v.starts_with('\'') && v.ends_with('\'')) || (v.starts_with('"') && v.ends_with('"')))
    {
        return v[1..v.len() - 1].to_string();
    }
    v.to_string()
}

#[cfg(feature = "mmcif")]
fn cif_tokens(line: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut rest = line.trim();
    while !rest.is_empty() {
        let first = rest.as_bytes()[0];
        if first == b'\'' || first == b'"' {
            let quote = first as char;
            if let Some(end) = rest[1..].find(quote) {
                out.push(rest[1..1 + end].to_string());
                rest = rest[2 + end..].trim_start();
                continue;
            }
        }
        match rest.find(char::is_whitespace) {
            Some(i) => {
                out.push(rest[..i].to_string());
                rest = rest[i..].trim_start();
            }
            None => {
                out.push(rest.to_string());
                rest = "";
            }
        }
    }
    out
}

#[cfg(any(
    feature = "fasta",
    feature = "fastq",
    feature = "gff",
    feature = "mmcif",
    feature = "pdb",
    feature = "vcf"
))]
fn finish(summary: &str, body: &str) -> String {
    let mut out = String::with_capacity(body.len() + summary.len() + 64);
    let _ = writeln!(out, "{summary}");
    if body.len() <= MAX_RENDER {
        out.push_str(body);
        return out;
    }
    let bytes = body.as_bytes();
    let mut cut = MAX_RENDER.min(bytes.len());
    while cut > 0 && !body.is_char_boundary(cut) {
        cut -= 1;
    }
    let cut = body[..cut].rfind('\n').map(|i| i + 1).unwrap_or(cut);
    out.push_str(&body[..cut]);
    let _ = writeln!(
        out,
        "note: the rendering stopped at the {MAX_RENDER}-byte ceiling; the rest of the file is not shown"
    );
    out
}

#[cfg(test)]
#[cfg(any(
    feature = "fasta",
    feature = "fastq",
    feature = "gff",
    feature = "mmcif",
    feature = "pdb",
    feature = "vcf"
))]
mod tests {

    use super::*;

    #[cfg(feature = "fasta")]
    const FASTA: &[u8] = include_bytes!("../testdata/sample.fasta");
    #[cfg(feature = "fastq")]
    const FASTQ: &[u8] = include_bytes!("../testdata/sample.fastq");
    #[cfg(feature = "vcf")]
    const VCF: &[u8] = include_bytes!("../testdata/sample.vcf");
    #[cfg(feature = "gff")]
    const GFF: &[u8] = include_bytes!("../testdata/sample.gff");
    #[cfg(feature = "gff")]
    const GTF: &[u8] = include_bytes!("../testdata/sample.gtf");
    #[cfg(feature = "pdb")]
    const PDB: &[u8] = include_bytes!("../testdata/sample.pdb");
    #[cfg(feature = "mmcif")]
    const CIF: &[u8] = include_bytes!("../testdata/sample.cif");

    #[cfg(feature = "fasta")]
    const MOTIF: &str = "GGCATTACGGATTCA";

    #[test]
    #[cfg(feature = "fasta")]
    fn a_fasta_sequence_is_joined_across_the_wrap() {
        let text = String::from_utf8_lossy(FASTA);
        assert!(
            !text.lines().any(|l| l.contains(MOTIF)),
            "the fixture is supposed to straddle the wrap"
        );
        let out = render_fasta(FASTA).expect("a fasta is ours");
        assert!(
            out.lines().any(|l| l.contains(MOTIF)),
            "the rendering has to carry the joined sequence:\n{out}"
        );
        assert!(out.contains("fasta: 2 records"), "{out}");
        assert!(out.contains(">chr1 Homo sapiens chromosome 1"), "{out}");
    }

    #[test]
    #[cfg(feature = "fasta")]
    fn a_fasta_without_a_header_is_declined() {
        let err = render_fasta(b"ACGT\nACGT\n").expect_err("not a fasta");
        assert!(err.is_decline(), "{err}");
    }

    #[test]
    #[cfg(feature = "fastq")]
    fn a_fastq_read_is_its_four_logical_lines() {
        let out = render_fastq(FASTQ).expect("a fastq is ours");
        assert!(out.contains("fastq: 2 reads"), "{out}");
        let joined = "ACGTACGTAAGGTTCCAGTACGATCGATCGGATTACAGGCATTACGGATCCATTAGGCATTACG";
        assert!(out.contains(joined), "the sequence was not joined:\n{out}");
        assert!(out.contains("@read1 sample-1/1"), "{out}");
    }

    #[test]
    #[cfg(feature = "fastq")]
    fn a_fastq_whose_quality_is_short_is_said_to_be() {
        let broken = b"@r1\nACGT\n+\nII\n";
        let out = render_fastq(broken).expect("a fastq is ours");
        assert!(
            out.contains("whose quality is not as long as its sequence"),
            "{out}"
        );
    }

    #[test]
    #[cfg(feature = "vcf")]
    fn a_vcf_renders_its_columns_with_spaces() {
        let text = String::from_utf8_lossy(VCF);
        assert!(!text.contains("chr1 11869"), "the fixture is tab-separated");
        let out = render_vcf(VCF).expect("a vcf is ours");
        assert!(out.contains("chr1 11869 . G A 60 PASS"), "{out}");
        assert!(out.contains("DP=74 AF=0.5"), "{out}");
        assert!(
            out.contains("vcf: 3 variants, 2 sample(s), 2 contig(s)"),
            "{out}"
        );
    }

    #[test]
    #[cfg(feature = "gff")]
    fn a_gff_and_a_gtf_render_the_same_attribute_in_one_shape() {
        let gff = render_gff(GFF).expect("a gff is ours");
        let gtf = render_gff(GTF).expect("a gtf is ours");
        assert!(gff.contains("Name=BRCA1"), "{gff}");
        assert!(gtf.contains("gene_name=BRCA1"), "{gtf}");
        assert!(gff.contains("gff: 5 features"), "{gff}");
        assert!(gtf.contains("gff: 4 features"), "{gtf}");
    }

    #[test]
    #[cfg(feature = "pdb")]
    fn a_pdb_renders_its_columns_and_joins_its_continuations() {
        let out = render_pdb(PDB).expect("a pdb is ours");
        assert!(out.contains("MET A 1"), "{out}");
        assert!(
            out.contains("pdb: 6 atoms, 1 chain(s), 0 model(s)"),
            "{out}"
        );
        assert!(
            out.contains("COMPND MOL_ID: 1; MOLECULE: HYDROLASE;"),
            "{out}"
        );
    }

    #[test]
    #[cfg(feature = "mmcif")]
    fn a_mmcif_renders_its_loop_rows_and_its_text_block() {
        let out = render_mmcif(CIF).expect("a cif is ours");
        assert!(out.contains("data_1ABC"), "{out}");
        assert!(
            out.lines()
                .any(|l| l == "ATOM 1 N N MET A 1 11.104 13.207 10.000 1.00 20.00 ?"),
            "the loop's rows have to be lines:\n{out}"
        );
        assert!(
            out.contains("A title written as a semicolon block,"),
            "{out}"
        );
        assert!(out.contains("which spans three lines"), "{out}");
        assert!(out.contains("mmcif: 1 block(s)"), "{out}");
    }

    #[test]
    #[cfg(all(
        feature = "fasta",
        feature = "fastq",
        feature = "gff",
        feature = "mmcif",
        feature = "pdb",
        feature = "vcf"
    ))]
    fn a_file_that_is_not_a_format_of_ours_is_declined() {
        assert!(
            render_vcf(b"not a vcf\n")
                .expect_err("no header")
                .is_decline()
        );
        assert!(
            render_gff(b"not a gff\n")
                .expect_err("no features")
                .is_decline()
        );
        assert!(
            render_pdb(b"not a pdb\n")
                .expect_err("no atoms")
                .is_decline()
        );
        assert!(
            render_mmcif(b"not a cif\n")
                .expect_err("no block")
                .is_decline()
        );
        assert!(
            render_fastq(b"not a fastq\n")
                .expect_err("no reads")
                .is_decline()
        );
    }
}
