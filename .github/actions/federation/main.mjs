// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

import { run } from "./exchange.mjs";

process.exitCode = await run({ env: process.env, fetchImpl: fetch });
