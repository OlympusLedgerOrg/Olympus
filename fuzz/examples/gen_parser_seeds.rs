// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Write the seed corpus for the document-parser fuzz targets.
//!
//! ```text
//! cargo run --manifest-path fuzz/Cargo.toml --example gen_parser_seeds [CORPUS_DIR]
//! ```
//!
//! `CORPUS_DIR` defaults to `fuzz/corpus`; each target's seeds go in
//! `CORPUS_DIR/<target>/seed-*`. CI runs this before every parser fuzz run, so
//! the seeds always match this file and no binary documents are committed.
//! Re-running overwrites the `seed-*` files and leaves fuzzer-found entries
//! alone.
//!
//! The seeds are small, valid documents that put mutation inside each parser
//! rather than at its front door: a random byte string almost never gets past
//! `%PDF-` xref resolution or a ZIP central directory. The PDFs carry the
//! structures the audit flagged: a page that draws a form XObject (the
//! placement walk) and an incremental update with a `/Prev` xref chain.

use std::collections::BTreeMap;
use std::io::{Cursor, Write as _};
use std::path::{Path, PathBuf};

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).expect("in-memory zlib write");
    e.finish().expect("in-memory zlib finish")
}

/// `<< dict /Length n >> stream … endstream` over `payload`.
fn stream_obj(dict: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = format!("<< {dict} /Length {} >>\nstream\n", payload.len()).into_bytes();
    out.extend_from_slice(payload);
    out.extend_from_slice(b"\nendstream");
    out
}

/// A traditional-xref PDF from object bodies numbered 1.. in order.
fn traditional_pdf(bodies: &[Vec<u8>]) -> Vec<u8> {
    let mut buf = b"%PDF-1.4\n".to_vec();
    let mut offsets = Vec::new();
    for (i, body) in bodies.iter().enumerate() {
        offsets.push(buf.len());
        buf.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        buf.extend_from_slice(body);
        buf.extend_from_slice(b"\nendobj\n");
    }
    let xref_off = buf.len();
    let n = bodies.len() + 1;
    buf.extend_from_slice(format!("xref\n0 {n}\n0000000000 65535 f \n").as_bytes());
    for off in &offsets {
        buf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    buf.extend_from_slice(format!("trailer\n<< /Size {n} /Root 1 0 R >>\n").as_bytes());
    buf.extend_from_slice(format!("startxref\n{xref_off}\n%%EOF\n").as_bytes());
    buf
}

/// Append an incremental update that rewrites object `id` with `body`, with a
/// trailer whose `/Prev` points at the previous xref section.
fn incremental_update(mut pdf: Vec<u8>, size: usize, id: u32, body: &[u8]) -> Vec<u8> {
    let prev = {
        let text = String::from_utf8_lossy(&pdf);
        let at = text.rfind("startxref\n").expect("base PDF has startxref") + "startxref\n".len();
        text[at..]
            .lines()
            .next()
            .expect("startxref offset line")
            .trim()
            .parse::<usize>()
            .expect("startxref offset")
    };
    let obj_off = pdf.len();
    pdf.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
    pdf.extend_from_slice(body);
    pdf.extend_from_slice(b"\nendobj\n");
    let xref_off = pdf.len();
    pdf.extend_from_slice(format!("xref\n{id} 1\n{obj_off:010} 00000 n \n").as_bytes());
    pdf.extend_from_slice(
        format!("trailer\n<< /Size {size} /Root 1 0 R /Prev {prev} >>\n").as_bytes(),
    );
    pdf.extend_from_slice(format!("startxref\n{xref_off}\n%%EOF\n").as_bytes());
    pdf
}

/// A cross-reference-stream PDF from the same bodies; `packed` IDs (which must
/// not be streams) go into one object stream, the rest stay direct.
fn modern_pdf(bodies: &[Vec<u8>], packed_ids: &[u32]) -> Vec<u8> {
    let n = bodies.len() as u32;
    let objstm_id = n + 1;
    let xref_id = n + 2;
    let mut buf = b"%PDF-1.7\n".to_vec();
    let mut direct: BTreeMap<u32, usize> = BTreeMap::new();
    let mut packed: Vec<(u32, &[u8])> = Vec::new();
    for (i, body) in bodies.iter().enumerate() {
        let id = i as u32 + 1;
        if packed_ids.contains(&id) {
            packed.push((id, body));
            continue;
        }
        direct.insert(id, buf.len());
        buf.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
        buf.extend_from_slice(body);
        buf.extend_from_slice(b"\nendobj\n");
    }
    let mut header = String::new();
    let mut payload = Vec::new();
    for (id, body) in &packed {
        header.push_str(&format!("{id} {} ", payload.len()));
        payload.extend_from_slice(body);
        payload.push(b'\n');
    }
    let mut objstm = header.into_bytes();
    let first = objstm.len();
    objstm.extend_from_slice(&payload);
    let objstm_z = zlib(&objstm);
    let objstm_off = buf.len();
    buf.extend_from_slice(
        format!(
            "{objstm_id} 0 obj\n<< /Type /ObjStm /N {} /First {first} /Length {} \
             /Filter /FlateDecode >>\nstream\n",
            packed.len(),
            objstm_z.len()
        )
        .as_bytes(),
    );
    buf.extend_from_slice(&objstm_z);
    buf.extend_from_slice(b"\nendstream\nendobj\n");

    // /W [1 4 2]: type, offset or object-stream number, generation or index.
    let xref_off = buf.len();
    let mut rows = Vec::new();
    let mut push = |t: u8, f2: u32, f3: u16| {
        rows.push(t);
        rows.extend_from_slice(&f2.to_be_bytes());
        rows.extend_from_slice(&f3.to_be_bytes());
    };
    push(0, 0, 65535);
    for id in 1..=n {
        match direct.get(&id) {
            Some(&off) => push(1, off as u32, 0),
            None => {
                let index = packed
                    .iter()
                    .position(|(p, _)| *p == id)
                    .expect("packed member");
                push(2, objstm_id, index as u16);
            }
        }
    }
    push(1, objstm_off as u32, 0);
    push(1, xref_off as u32, 0);
    let rows_z = zlib(&rows);
    buf.extend_from_slice(
        format!(
            "{xref_id} 0 obj\n<< /Type /XRef /Size {} /W [1 4 2] /Root 1 0 R /Length {} \
             /Filter /FlateDecode >>\nstream\n",
            xref_id + 1,
            rows_z.len()
        )
        .as_bytes(),
    );
    buf.extend_from_slice(&rows_z);
    buf.extend_from_slice(b"\nendstream\nendobj\n");
    buf.extend_from_slice(format!("startxref\n{xref_off}\n%%EOF\n").as_bytes());
    buf
}

/// One page with text, an image and a form XObject that itself draws the
/// image: the placement walk recurses into the form.
fn rich_bodies(flate_content: bool) -> Vec<Vec<u8>> {
    let content: &[u8] = b"BT /F1 24 Tf 72 720 Td (Hello SECRET name) Tj ET\n\
q 200 0 0 100 50 500 cm /Im0 Do Q\nq 1 0 0 1 100 100 cm /Fm0 Do Q\n";
    let content_obj = if flate_content {
        stream_obj("/Filter /FlateDecode", &zlib(content))
    } else {
        stream_obj("", content)
    };
    vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R \
/Resources << /Font << /F1 5 0 R >> /XObject << /Im0 6 0 R /Fm0 7 0 R >> >> >>"
            .to_vec(),
        content_obj,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
        stream_obj(
            "/Type /XObject /Subtype /Image /Width 2 /Height 2 /ColorSpace /DeviceGray \
             /BitsPerComponent 8",
            &[0, 255, 255, 0],
        ),
        stream_obj(
            "/Type /XObject /Subtype /Form /BBox [0 0 100 100] \
             /Resources << /XObject << /Im0 6 0 R >> >>",
            b"q 50 0 0 50 0 0 cm /Im0 Do Q",
        ),
        stream_obj(
            "/Type /Metadata /Subtype /XML",
            b"<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"/>",
        ),
    ]
}

fn pdf_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let plain = rich_bodies(false);
    let traditional = traditional_pdf(&plain);
    let updated = incremental_update(
        traditional.clone(),
        plain.len() + 1,
        5,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>",
    );
    vec![
        ("seed-traditional.pdf", traditional),
        (
            "seed-traditional-flate.pdf",
            traditional_pdf(&rich_bodies(true)),
        ),
        ("seed-incremental-prev.pdf", updated),
        // Catalog, pages, page and font packed; streams must stay direct.
        ("seed-xref-stream.pdf", modern_pdf(&plain, &[1, 2, 3, 5])),
    ]
}

fn xml_seeds() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            "seed-plain.xml",
            b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<doc id=\"a&gt;b\">\n  \
<p>Hello SECRET world</p>\n  <p>second line here</p>\n</doc>\n"
                .to_vec(),
        ),
        (
            "seed-markup.xml",
            "\u{feff}<?xml version=\"1.0\"?>\n<!DOCTYPE doc [ <!ENTITY e \"]>\"> ]>\n<doc>\
<!-- a comment > with --><![CDATA[raw <words> here]]><?pi data?>\
<a href='x>y'>caf\u{e9} na\u{ef}ve</a>\ttail</doc>\n"
                .as_bytes()
                .to_vec(),
        ),
    ]
}

fn text_seeds() -> Vec<(&'static str, Vec<u8>)> {
    vec![(
        "seed-notes.md",
        b"# Notes\n\nFirst block line one.\nline two\n\n\nSecond block\r\nwith CRLF\n".to_vec(),
    )]
}

fn ooxml(method: zip::CompressionMethod) -> Vec<u8> {
    let parts: [(&str, &str); 4] = [
        (
            "[Content_Types].xml",
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
<Default Extension=\"xml\" ContentType=\"application/xml\"/>\
<Default Extension=\"png\" ContentType=\"image/png\"/>\
<Override PartName=\"/word/document.xml\" \
ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>\
</Types>",
        ),
        (
            "_rels/.rels",
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" \
Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" \
Target=\"word/document.xml\"/></Relationships>",
        ),
        (
            "word/document.xml",
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">\
<w:body><w:p><w:r><w:t>Hello SECRET world</w:t></w:r></w:p></w:body></w:document>",
        ),
        (
            "docProps/core.xml",
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
<cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" \
xmlns:dc=\"http://purl.org/dc/elements/1.1/\"><dc:creator>Author Name</dc:creator>\
</cp:coreProperties>",
        ),
    ];
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut cursor);
        let options = zip::write::SimpleFileOptions::default().compression_method(method);
        for (name, body) in parts {
            zw.start_file(name, options).expect("zip entry");
            zw.write_all(body.as_bytes()).expect("zip write");
        }
        // Every `.xml` / `.rels` part is structural to the OOXML segmenter, so
        // a binary part is the only kind a non-empty redaction can remove.
        zw.start_file("word/media/image1.png", options)
            .expect("zip entry");
        zw.write_all(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR")
            .expect("zip write");
        zw.finish().expect("zip finish");
    }
    let mut seed = cursor.into_inner();
    // Exercise nonempty redaction on the initial seed, not just on mutations.
    // The media part sorts fifth; use the ZIP comment to select just its bit
    // without changing any entry, CRC, or compression-dependent offset.
    let comment_len = seed.len() - 2;
    assert_eq!(&seed[comment_len..], &[0, 0]);
    seed[comment_len] = 1;
    let media_selector = 1u8 << 4;
    seed.push(media_selector.wrapping_sub(olympus_fuzz::selector_for(&seed)));
    seed
}

fn ooxml_seeds() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            "seed-deflated.docx",
            ooxml(zip::CompressionMethod::Deflated),
        ),
        ("seed-stored.docx", ooxml(zip::CompressionMethod::Stored)),
    ]
}

fn write_seeds(root: &Path, target: &str, seeds: &[(&str, Vec<u8>)]) {
    let dir = root.join(target);
    std::fs::create_dir_all(&dir).expect("create corpus dir");
    for (name, bytes) in seeds {
        std::fs::write(dir.join(name), bytes).expect("write seed");
    }
    println!("{target}: {} seed(s) in {}", seeds.len(), dir.display());
}

fn main() {
    let root = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus"));

    let pdf = pdf_seeds();
    let xml = xml_seeds();
    let text = text_seeds();
    let docx = ooxml_seeds();
    let every: Vec<(&str, Vec<u8>)> = [pdf.clone(), xml.clone(), text, docx.clone()].concat();

    write_seeds(&root, "fuzz_pdf_segment", &pdf);
    write_seeds(&root, "fuzz_pdf_describe", &pdf);
    write_seeds(&root, "fuzz_xml_word", &xml);
    write_seeds(&root, "fuzz_ooxml_segment", &docx);
    write_seeds(&root, "fuzz_segment_document", &every);
}
