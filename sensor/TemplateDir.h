/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <cstdint>
#include <string>

namespace sensor {

/**
 * Where the TZ app keeps the fingerprint templates of a user:
 * /data/vendor_de/<user>/fpdata.
 */
std::string TemplateDir(int32_t userId);

/**
 * Creates the directory and its parent if they are not there yet. Best effort: the
 * HAL is the one that stores the templates, so it makes sure they can be stored.
 */
void EnsureTemplateDir(const std::string &dir);

}  // namespace sensor
