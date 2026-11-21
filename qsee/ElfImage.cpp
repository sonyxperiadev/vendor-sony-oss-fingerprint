/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#include <elf.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fstream>

#include "qsee/ElfImage.h"

#define LOG_TAG FP_LOG_TAG("ELF")
#include "util/Log.h"

namespace qsee {

namespace {

/** Sanity limit: a TZ app is a few hundred kilobytes. */
constexpr uint64_t kMaxImageSize = 16 * 1024 * 1024;

/** Reads 'len' bytes at 'offset' of 'in' to 'dst'. Throws if the file is too short. */
void ReadAt(std::ifstream &in, uint64_t offset, void *dst, size_t len, const std::string &path) {
    in.clear();
    in.seekg(static_cast<std::streamoff>(offset));
    if (!in.read(static_cast<char *>(dst), static_cast<std::streamsize>(len)))
        util::ThrowError("Cannot read {} bytes at {:#x} of {}", len, offset, path);
}

}  // namespace

std::vector<uint8_t> ReadElfImage(const std::string &path) {
    std::ifstream in(path, std::ios::binary);
    if (!in)
        util::ThrowError("Cannot open {}: {}", path, strerror(errno));

    Elf64_Ehdr eh;
    ReadAt(in, 0, &eh, sizeof(eh), path);
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 || eh.e_ident[EI_CLASS] != ELFCLASS64)
        util::ThrowError("{} is not an ELF64 image", path);
    if (eh.e_phentsize != sizeof(Elf64_Phdr))
        util::ThrowError("{}: unexpected program header size {}", path, eh.e_phentsize);

    uint64_t end = eh.e_phoff + uint64_t{eh.e_phnum} * eh.e_phentsize;
    for (unsigned i = 0; i < eh.e_phnum; i++) {
        Elf64_Phdr ph;
        ReadAt(in, eh.e_phoff + uint64_t{i} * sizeof(ph), &ph, sizeof(ph), path);
        end = std::max<uint64_t>(end, ph.p_offset + ph.p_filesz);
    }

    if (eh.e_shnum)
        end = std::max<uint64_t>(end, eh.e_shoff + uint64_t{eh.e_shnum} * eh.e_shentsize);

    if (end < sizeof(eh) || end > kMaxImageSize)
        util::ThrowError("{}: implausible image size {}", path, end);

    std::vector<uint8_t> image(end);
    ReadAt(in, 0, image.data(), image.size(), path);
    LOGV("Read {}: {} bytes", path, image.size());

    return image;
}

}  // namespace qsee
