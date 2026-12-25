// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Writes the rewritten content of each page of a PDF to `<out>/<page object>.txt`, for
//! `compare_pdf_lines.py` to render. A refusal is printed and exits with status 2.

use olympus_fuzz::zk::segment::pdf_textrun::textflow_lines::{read_document, write_page};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let [_, pdf, out] = args.as_slice() else {
        panic!("usage: rewrite_pdf_lines <pdf> <out directory>");
    };
    match read_document(&std::fs::read(pdf).expect("read the PDF")) {
        Ok(pages) => {
            for page in pages {
                let path = format!("{out}/{}.txt", page.object);
                std::fs::write(path, write_page(&page.items)).expect("write a page");
            }
        }
        Err(refusal) => {
            println!("{refusal}");
            std::process::exit(2);
        }
    }
}
