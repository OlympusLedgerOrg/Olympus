// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// `--import` entry point that registers the blocking resolve hooks on the
// subprocess's module loader before the CLI's own graph is loaded.

import { register } from "node:module";

register("./block-model-deps-hooks.mjs", import.meta.url);
