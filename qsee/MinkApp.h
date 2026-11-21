/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include "qsee/MinkObject.h"

namespace qsee {

/**
 * A TZ app loaded and called through Mink objects (smcinvoke). The old QSEECom API of the
 * platforms with smcinvoke is only a compatibility layer, and the TZ app answers nothing 
 * through it.
 *
 * libminkdescriptor.so is loaded with dlopen(), so the HAL starts on devices that do not have it.
 */
class MinkApp {
   public:
    /** Loads the app from 'firmwareFile' (an .mbn). Throws if that fails. */
    explicit MinkApp(std::string_view firmwareFile);

    ~MinkApp();

    MinkApp(MinkApp &&other) noexcept;
    MinkApp &operator=(MinkApp &&other) noexcept;

    MinkApp(const MinkApp &)            = delete;
    MinkApp &operator=(const MinkApp &) = delete;

    /** What Call() returned. */
    struct Reply {
        int rc           = 0;  // status of the invoke (Object_OK = 0)
        int32_t status   = 0;  // status the TZ app returned
        uint32_t out_len = 0;  // number of bytes in 'data' the app reported
        std::vector<uint8_t> data;
    };

    /**
     * The call the TZ app expects: one input buffer (16 bytes + request), two output buffers
     * (the data in chunks, the status). The input and the chunk buffer together must not
     * exceed 4096 bytes. Set 'wantData' for commands that return data. 'outLen' is the size
     * of the data the command returns; the app reads it from the first word of the 16 bytes
     * in front of the request (without it, it answers a command that returns data with status
     * 3).
     */
    Reply Call(std::span<const uint8_t> request, bool wantData, uint32_t outLen = 0);

    static constexpr size_t kMaxTotal        = 4096;   // input + chunk buffer
    static constexpr size_t kHeaderSize      = 0x10;   // in front of the request
    static constexpr size_t kChunkBufferSize = 0x800;  // one chunk of the returned data

   private:
    /** Releases the app, its controller and the loader (in that order); safe to call twice. */
    void Release();

    Object mLoader     = Object_NULL;
    Object mController = Object_NULL;
    Object mApp        = Object_NULL;
};

}  // namespace qsee
