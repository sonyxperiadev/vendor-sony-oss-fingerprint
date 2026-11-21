/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace qsee {

/**
 * Reads a TZ app that is stored as an ELF image from a file or a partition
 * (/dev/block/by-name/...), and returns exactly the image: a partition is larger than what
 * is in it, so the size comes from the ELF headers (the end of the last segment, and of the
 * section header table if there is one). Throws if the file is not an ELF64 image.
 */
std::vector<uint8_t> ReadElfImage(const std::string &path);

}  // namespace qsee
