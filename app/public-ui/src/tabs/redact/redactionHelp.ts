// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import type { RedactionFormat } from "../../lib/api";

/**
 * What the drop zone tells the operator, before a file and once its commitment
 * format is known. The supported set mirrors `zk::segment::detect_format`: the
 * server sniffs the bytes, so a type is supported by its contents, not its name.
 */
export const SUPPORTED_SHORT = "PDF, Word, Excel, PowerPoint, XML or text file";

const SUPPORTED_HELP =
  "The file must already be committed on the ledger. Redaction works on PDFs; Word, Excel " +
  "and PowerPoint files (.docx, .xlsx, .pptx and their macro and template variants); XML " +
  "files that start with an <?xml declaration; and UTF-8 text such as .txt, .md, .csv, " +
  ".json, .html or source code. The type is read from the file's contents, not its name. " +
  "Other files, such as images and plain ZIPs, can be committed but not redacted.";

/** Help text for a loaded file, by the format it was committed in. */
export function redactionHelp(format: RedactionFormat | null | undefined): string {
  switch (format) {
    case "pdf-object":
      return (
        "Each selected object becomes an empty null object and the PDF is rebuilt with a " +
        "fresh cross-reference table, so the copy does not show how big a hidden object was. " +
        "Kept objects are copied byte for byte and still match their committed leaves; the " +
        "file length and offsets can change."
      );
    case "pdf-xref-stream":
      return (
        "This PDF uses a compressed cross-reference table, so the redacted copy is rebuilt " +
        "with a plain one and each selected object is blanked. Its bytes differ from the " +
        "original, but every kept object still matches its committed leaf."
      );
    case "pdf-textrun":
      return (
        "Each selected word is replaced by a fixed-width placeholder, so text after it on the " +
        "line can shift. Every kept word still matches its committed leaf."
      );
    case "text-line":
      return (
        "Each selected line block is replaced by the fixed line [REDACTED], so the copy does " +
        "not show how long it was. Kept lines stay byte-identical but can move, so the " +
        "file length and the offsets after a hidden block can change."
      );
    case "xml-word":
      return (
        "Each selected word becomes REDACTED. The markup around it is kept and stays bound by " +
        "the document's skeleton leaf."
      );
    case "ooxml-word":
      return (
        "Each selected word becomes REDACTED (a number becomes a placeholder number) and the " +
        "file is rewritten as an uncompressed ZIP. Its bytes differ from the original, but " +
        "every kept word and part still matches its committed leaf."
      );
    case "ooxml-part":
      return (
        "Selected parts are emptied and the file is rewritten as an uncompressed ZIP. Its " +
        "bytes differ from the original, but every kept part still matches its committed leaf."
      );
    default:
      return SUPPORTED_HELP;
  }
}
