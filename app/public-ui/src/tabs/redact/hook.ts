// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import type { useRedactionCreate } from "../../hooks/useRedactionCreate";
import type { ManifestObject, RedactionObjectDescription } from "../../lib/api";

/** The producer redaction hook that RedactTab renders. */
export type RedactHook = ReturnType<typeof useRedactionCreate>;

/** One row of the committed manifest's object listing. */
export type RedactObject = ManifestObject;

/** One enriched (labelled) object row from `/redaction/describe`. */
export type RedactDescription = RedactionObjectDescription;
