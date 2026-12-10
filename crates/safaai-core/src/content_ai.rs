use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use flate2::read::{DeflateDecoder, ZlibDecoder};
use zip::ZipArchive;

const MAX_TEXT_PEEK_BYTES: usize = 24 * 1024;
const MAX_DOCX_XML_BYTES: usize = 32 * 1024;
const MAX_PDF_PEEK_BYTES: usize = 96 * 1024;
const MAX_PDF_STREAM_DECODE_BYTES: usize = 32 * 1024;

const BILLING_KEYWORDS: &[&str] = &[
    "invoice",
    "gstin",
    "gst",
    "receipt",
    "payable",
    "billing",
    "subtotal",
    "electricity",
    "broadband",
    "statement",
    "transaction",
    "rupees",
    "payment",
    "itinerary",
    "boarding",
    "pnr",
    "insurance",
    "policy",
    "premium",
    "remittance",
    "challan",
    "tariff",
];

const CAREER_KEYWORDS: &[&str] = &[
    "resume",
    "curriculum",
    "vitae",
    "internship",
    "experience",
    "skills",
    "offer",
    "stipend",
    "employment",
    "candidate",
    "joining",
    "relieving",
    "portfolio",
    "recruiter",
    "interview",
    "compensation",
];

const ACADEMIC_KEYWORDS: &[&str] = &[
    "lecture",
    "syllabus",
    "semester",
    "assignment",
    "theorem",
    "professor",
    "university",
    "faculty",
    "exam",
    "midsem",
    "endsem",
    "laboratory",
    "homework",
    "dissertation",
    "thesis",
    "tutorial",
];

const IDENTITY_KEYWORDS: &[&str] = &[
    "aadhaar",
    "uidai",
    "passport",
    "certificate",
    "certified",
    "marksheet",
    "transcript",
    "bonafide",
    "digilocker",
    "citizenship",
    "license",
    "voter",
];

/// Bounded (`O(1)` memory, `<= 96 KiB` read) local content peek for mysterious filenames
/// like `10144.pdf`, `scan_002.pdf`, `Document1.docx`, or `export_88.txt`.
///
/// Zero data ever leaves the machine. Requires at least 2 distinct domain keyword hits
/// with a strict lead over other domains to avoid false positives.
pub fn peek_document_category(path: &Path, ext: &str) -> Option<(String, String)> {
    let sample = match ext {
        "pdf" => extract_pdf_first_page_text(path)?,
        "docx" => extract_docx_text(path)?,
        "txt" | "md" | "csv" | "tsv" | "html" | "htm" | "xml" | "json" | "rtf" => {
            extract_plain_text(path)?
        }
        _ => return None,
    };

    classify_extracted_text(&sample, ext)
}

fn classify_extracted_text(text: &str, ext: &str) -> Option<(String, String)> {
    let words: BTreeSet<String> = text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|tok| tok.len() >= 3 && tok.len() <= 24)
        .map(|tok| tok.to_ascii_lowercase())
        .collect();

    if words.len() < 2 {
        return None;
    }

    let domains: &[(&str, &[&str])] = &[
        ("Bills & Receipts", BILLING_KEYWORDS),
        ("Internship & Career", CAREER_KEYWORDS),
        ("College Notes", ACADEMIC_KEYWORDS),
        ("IDs & Certificates", IDENTITY_KEYWORDS),
    ];

    let mut scored: Vec<(&str, Vec<&str>)> = domains
        .iter()
        .map(|(cat, kw_list)| {
            let hits: Vec<&str> = kw_list
                .iter()
                .copied()
                .filter(|kw| words.contains(*kw))
                .collect();
            (*cat, hits)
        })
        .collect();

    scored.sort_by_key(|b| std::cmp::Reverse(b.1.len()));

    let (best_cat, best_hits) = &scored[0];
    let runner_up_count = scored.get(1).map(|(_, h)| h.len()).unwrap_or(0);

    // High-precision threshold: >= 2 distinct keywords and strictly ahead of runner-up
    if best_hits.len() < 2 || best_hits.len() <= runner_up_count {
        return None;
    }

    let preview: Vec<&str> = best_hits.iter().copied().take(3).collect();
    Some((
        (*best_cat).to_string(),
        format!(
            "Local Content AI peek (.{ext}): found [{}]",
            preview.join(", ")
        ),
    ))
}

fn extract_plain_text(path: &Path) -> Option<String> {
    let f = File::open(path).ok()?;
    let mut buf = Vec::with_capacity(MAX_TEXT_PEEK_BYTES.min(8192));
    f.take(MAX_TEXT_PEEK_BYTES as u64)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn extract_docx_text(path: &Path) -> Option<String> {
    let f = File::open(path).ok()?;
    let mut archive = ZipArchive::new(f).ok()?;
    let xml_entry = archive.by_name("word/document.xml").ok()?;
    let mut xml_bytes = Vec::with_capacity(8192);
    xml_entry
        .take(MAX_DOCX_XML_BYTES as u64)
        .read_to_end(&mut xml_bytes)
        .ok()?;

    let raw_xml = String::from_utf8_lossy(&xml_bytes);
    let mut out = String::with_capacity(raw_xml.len() / 2);
    let mut in_tag = false;
    for ch in raw_xml.chars() {
        match ch {
            '<' => {
                in_tag = true;
                out.push(' ');
            }
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    (!out.trim().is_empty()).then_some(out)
}

fn extract_pdf_first_page_text(path: &Path) -> Option<String> {
    let f = File::open(path).ok()?;
    let mut raw = Vec::with_capacity(16 * 1024);
    f.take(MAX_PDF_PEEK_BYTES as u64)
        .read_to_end(&mut raw)
        .ok()?;
    if !raw.starts_with(b"%PDF") {
        return None;
    }

    let mut collected = String::with_capacity(4096);
    // 1. Extract uncompressed PDF literal strings `( ... )` (metadata, titles, uncompressed text)
    extract_pdf_literal_strings(&raw, &mut collected);

    // 2. Decompress up to 4 `/FlateDecode` content streams in the first 96 KiB
    let mut cursor = 0usize;
    let mut streams_decoded = 0usize;
    while streams_decoded < 4 && cursor < raw.len() {
        let Some(rel_pos) = find_subslice(&raw[cursor..], b"stream") else {
            break;
        };
        let stream_kw = cursor + rel_pos;
        // Make sure it's not `endstream`
        if stream_kw >= 3 && &raw[stream_kw - 3..stream_kw] == b"end" {
            cursor = stream_kw + 6;
            continue;
        }

        let mut data_start = stream_kw + 6;
        if raw.get(data_start) == Some(&b'\r') && raw.get(data_start + 1) == Some(&b'\n') {
            data_start += 2;
        } else if raw.get(data_start) == Some(&b'\n') {
            data_start += 1;
        } else {
            cursor = data_start;
            continue;
        }

        if data_start >= raw.len() {
            break;
        }

        let data_end = find_subslice(&raw[data_start..], b"endstream")
            .map(|off| data_start + off)
            .unwrap_or(raw.len());

        let compressed_slice = &raw[data_start..data_end];
        if !compressed_slice.is_empty() {
            if let Some(decoded) = try_inflate_pdf_stream(compressed_slice) {
                extract_pdf_literal_strings(&decoded, &mut collected);
                streams_decoded += 1;
            }
        }

        cursor = (data_end + 9).min(raw.len());
    }

    (!collected.trim().is_empty()).then_some(collected)
}

fn try_inflate_pdf_stream(mut slice: &[u8]) -> Option<Vec<u8>> {
    while slice.last().is_some_and(|b| *b == b'\r' || *b == b'\n') {
        slice = &slice[..slice.len() - 1];
    }
    if slice.is_empty() {
        return None;
    }

    let mut out = Vec::with_capacity(4096);
    if ZlibDecoder::new(slice)
        .take(MAX_PDF_STREAM_DECODE_BYTES as u64)
        .read_to_end(&mut out)
        .is_ok()
        && !out.is_empty()
    {
        return Some(out);
    }

    out.clear();
    if DeflateDecoder::new(slice)
        .take(MAX_PDF_STREAM_DECODE_BYTES as u64)
        .read_to_end(&mut out)
        .is_ok()
        && !out.is_empty()
    {
        return Some(out);
    }

    None
}

fn extract_pdf_literal_strings(bytes: &[u8], out: &mut String) {
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'(' {
            let mut depth = 1usize;
            i += 1;
            let start = i;
            let mut literal = Vec::new();
            while i < bytes.len() && depth > 0 {
                let b = bytes[i];
                if b == b'\\' && i + 1 < bytes.len() {
                    let next = bytes[i + 1];
                    match next {
                        b'n' | b'r' | b't' => literal.push(b' '),
                        b'(' | b')' | b'\\' => literal.push(next),
                        _ => {}
                    }
                    i += 2;
                    continue;
                }
                if b == b'(' {
                    depth += 1;
                    literal.push(b);
                } else if b == b')' {
                    depth -= 1;
                    if depth > 0 {
                        literal.push(b);
                    }
                } else {
                    literal.push(b);
                }
                i += 1;
            }

            if i > start && !literal.is_empty() {
                // Handle UTF-16BE PDF strings (`\xFE\xFF...`) as well as ASCII/Latin1
                if literal.starts_with(&[0xFE, 0xFF]) && literal.len() >= 4 {
                    for chunk in literal[2..].chunks_exact(2) {
                        let code = u16::from_be_bytes([chunk[0], chunk[1]]);
                        if let Some(ch) = char::from_u32(code as u32) {
                            out.push(ch);
                        }
                    }
                } else {
                    for &b in &literal {
                        if b.is_ascii_graphic() || b == b' ' {
                            out.push(b as char);
                        } else if b == 0 {
                            // Some PDF fonts interleave `\0` between ASCII glyphs
                            continue;
                        } else {
                            out.push(' ');
                        }
                    }
                }
                out.push(' ');
            }
        } else {
            i += 1;
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}
