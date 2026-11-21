/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2019-2023 Marijn Suijten
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <cstddef>
#include <string_view>

#include <BufferAllocator/BufferAllocator.h>

namespace qsee {

/** Heap of the secure world's shared memory (dma-bufs that the TZ app can read and write). */
inline constexpr std::string_view kQseecomHeapName = "qcom,qseecom";

/**
 * A dma-buf from the qseecom heap, mapped into this process. The TZ app gets it through the
 * fd of QSEECom_ion_fd_info; the kernel patches its address into the request.
 */
class DmaBuffer {
   public:
    /** Allocates 'len' bytes and maps them. Throws if that fails. */
    DmaBuffer(BufferAllocator &allocator, size_t len);

    ~DmaBuffer();

    DmaBuffer(const DmaBuffer &)            = delete;
    DmaBuffer &operator=(const DmaBuffer &) = delete;

    /** The size that was asked for (the heap may round it up). */
    size_t GetSize() const {
        return mLen;
    }

    /** The dma-buf fd, for QSEECom_ion_fd_info. */
    int GetFd() const {
        return mFd;
    }

    /** The mapping. */
    void *operator()() {
        return mMap;
    }

    const void *operator()() const {
        return mMap;
    }

   private:
    int mFd;
    size_t mLen;
    void *mMap;
};

/**
 * A DmaBuffer that holds exactly one T.
 */
template <typename T>
class TypedDmaBuffer : public DmaBuffer {
   public:
    explicit TypedDmaBuffer(BufferAllocator &allocator) : DmaBuffer(allocator, sizeof(T)) {
    }

    T *operator()() {
        return static_cast<T *>(DmaBuffer::operator()());
    }

    const T *operator()() const {
        return static_cast<const T *>(DmaBuffer::operator()());
    }

    T *operator->() {
        return operator()();
    }

    const T *operator->() const {
        return operator()();
    }

    T &operator*() {
        return *operator()();
    }

    const T &operator*() const {
        return *operator()();
    }
};

}  // namespace qsee
