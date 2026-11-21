/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2019-2023 Marijn Suijten
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#include <errno.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include <string>

#include "qsee/DmaBuffer.h"

#define LOG_TAG FP_LOG_TAG("DmaBuf")
#include "util/Log.h"

namespace qsee {

DmaBuffer::DmaBuffer(BufferAllocator &allocator, size_t len) : mLen(len) {
    mFd = allocator.Alloc(std::string(kQseecomHeapName), len);
    if (mFd < 0)
        util::ThrowError("Failed to allocate {} bytes on the {} heap", len, kQseecomHeapName);

    mMap = mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_SHARED, mFd, 0);
    if (mMap == MAP_FAILED) {
        const int err = errno;
        close(mFd);
        util::ThrowError("Failed to map the dma-buf: {}", strerror(err));
    }

    LOGD("Mapped {}", static_cast<const void *>(mMap));
}

DmaBuffer::~DmaBuffer() {
    munmap(mMap, mLen);
    close(mFd);
}

}  // namespace qsee
