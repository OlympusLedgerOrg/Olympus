// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0
"use strict";

const encoder = new TextEncoder();

/**
 * UTF-8 bytes of text that goes into a hash.
 *
 * `TextEncoder` writes a lone surrogate as U+FFFD, so two different strings
 * would hash alike. The Rust and Python implementations cannot encode such
 * text at all; refuse it here too.
 */
function utf8(text) {
  if (typeof text !== "string" || /\p{Surrogate}/u.test(text)) {
    throw new TypeError("text to hash must be a string without lone surrogates");
  }
  return encoder.encode(text);
}

module.exports = { utf8 };
