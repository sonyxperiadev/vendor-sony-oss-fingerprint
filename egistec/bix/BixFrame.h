/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <algorithm>
#include <cstdint>
#include <span>
#include <vector>

#include "util/Bytes.h"

namespace egistec::bix {

/**
 * Layout of the shared buffer for the BIX TZ app ("egisap64"). The request is at the start
 * of the buffer, the response directly behind it.
 *
 * Request (0x880 bytes):
 *   0x00  u64 process_id            (0xe0)
 *   0x08  u64 dma-buf address #1    (patched in by the kernel, cmd_buf_offset 0x08)
 *   0x10  u64 dma-buf address #2    (patched in by the kernel, cmd_buf_offset 0x10)
 *   0x18  u32 out_len               size of the result the command returns in the dma-buf
 *   0x28  u32 field28               0 until the first dma-buf command, then 90 (see BixTrustlet)
 *   0x68  message:
 *         u32 process_id (0xe0), u32 command, u32 sequence number, u32 0,
 *         u32 data size, data (a TLV container, see BixTlv.h)
 *
 * Response (0x840 bytes):
 *   0x10  u32 ec                    TA status, 0 = ok
 *   0x24  u32 out_len               number of bytes the command returned in the dma-buf
 */
inline constexpr uint32_t kProcessId       = 0xe0;
inline constexpr size_t kRequestLength     = 0x880;
inline constexpr size_t kResponseLength    = 0x840;
inline constexpr size_t kMessageOffset     = 0x68;
inline constexpr size_t kMessageHeaderSize = 5 * sizeof(uint32_t);
inline constexpr size_t kMaxPayload        = kRequestLength - kMessageOffset - kMessageHeaderSize;

inline constexpr uint32_t kDmaCmdBufOffset1 = 0x08;
inline constexpr uint32_t kDmaCmdBufOffset2 = 0x10;

/** What goes into a request besides the constant parts. */
struct RequestArgs {
    uint32_t command  = 0;
    uint32_t sequence = 0;
    util::Bytes data;  // the payload of the command (a TLV container)
    uint32_t out_len = 0;
    uint32_t field28 = 0;
};

/** 'buf' must be kRequestLength bytes. Returns false if the payload is too big. */
inline bool BuildRequest(std::span<uint8_t> buf, const RequestArgs &args) {
    if (buf.size() < kRequestLength || args.data.size() > kMaxPayload)
        return false;

    std::ranges::fill(buf.first(kRequestLength), 0);

    const auto put = [&buf](size_t offset, const auto &value) {
        memcpy(buf.data() + offset, &value, sizeof(value));
    };
    put(0, static_cast<uint64_t>(kProcessId));
    put(0x18, args.out_len);
    put(0x28, args.field28);

    const uint32_t header[5] = {kProcessId, args.command, args.sequence, 0,
                                static_cast<uint32_t>(args.data.size())};
    put(kMessageOffset, header);
    std::ranges::copy(args.data, buf.begin() + kMessageOffset + sizeof(header));

    return true;
}

/** The fields of the response the HAL uses. */
struct Response {
    uint32_t ec      = 0;
    uint32_t out_len = 0;
};

/** 'resp' is the response buffer (kResponseLength bytes). */
inline Response ParseResponse(util::Bytes resp) {
    return {.ec      = util::ReadOr<uint32_t>(resp, 0x10),
            .out_len = util::ReadOr<uint32_t>(resp, 0x24)};
}

}  // namespace egistec::bix
