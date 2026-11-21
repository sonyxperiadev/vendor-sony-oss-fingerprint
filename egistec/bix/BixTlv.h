/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

#include "util/Bytes.h"

namespace egistec::bix {

/**
 * Payloads of the BIX TZ app are TLV containers:
 *
 *   u32 count, u32 length of all entries, then count x { u32 tag, u32 length, value }
 *
 * Everything is little endian. Entries are not padded.
 */
class TlvWriter {
   public:
    /** Appends an entry with the raw bytes 'value'. */
    TlvWriter &Add(uint32_t tag, util::Bytes value) {
        util::Write(mBody, mBody.size(), tag);
        util::Write(mBody, mBody.size(), static_cast<uint32_t>(value.size()));
        mBody.insert(mBody.end(), value.begin(), value.end());
        mCount++;

        return *this;
    }

    /** Appends a u32 / u8 entry. */
    TlvWriter &AddU32(uint32_t tag, uint32_t value) {
        return Add(tag, util::ObjectBytes(value));
    }

    TlvWriter &AddU8(uint32_t tag, uint8_t value) {
        return Add(tag, util::ObjectBytes(value));
    }

    /**
     * A string entry with its terminating NUL, optionally padded with zeros to 'fixedLen' bytes.
     */
    TlvWriter &AddString(uint32_t tag, std::string_view value, size_t fixedLen = 0) {
        std::vector<uint8_t> bytes(value.begin(), value.end());
        bytes.push_back(0);
        if (fixedLen > bytes.size())
            bytes.resize(fixedLen, 0);

        return Add(tag, bytes);
    }

    /** The container: the header and the entries added so far. */
    std::vector<uint8_t> Build() const {
        std::vector<uint8_t> out;
        util::Write(out, 0, mCount);
        util::Write(out, sizeof(uint32_t), static_cast<uint32_t>(mBody.size()));
        out.insert(out.end(), mBody.begin(), mBody.end());

        return out;
    }

   private:
    uint32_t mCount = 0;
    std::vector<uint8_t> mBody;
};

/** One entry of a parsed container. */
struct TlvEntry {
    uint32_t tag;
    util::Bytes value;  // points into the parsed buffer
};

/** Parses a container. The entries point into 'data'. Returns nothing if it is malformed. */
inline std::optional<std::vector<TlvEntry>> ParseTlv(util::Bytes data) {
    constexpr size_t kHeader = 2 * sizeof(uint32_t);

    const auto count  = util::Read<uint32_t>(data, 0);
    const auto length = util::Read<uint32_t>(data, sizeof(uint32_t));
    if (!count || !length || *length > data.size() - kHeader)
        return std::nullopt;

    const util::Bytes body = data.subspan(kHeader, *length);
    std::vector<TlvEntry> entries;
    size_t off = 0;
    for (uint32_t i = 0; i < *count; i++) {
        const auto tag = util::Read<uint32_t>(body, off);
        const auto len = util::Read<uint32_t>(body, off + sizeof(uint32_t));
        if (!tag || !len || *len > body.size() - off - kHeader)
            return std::nullopt;

        entries.push_back({*tag, body.subspan(off + kHeader, *len)});
        off += kHeader + *len;
    }

    if (off != body.size())
        return std::nullopt;

    return entries;
}

}  // namespace egistec::bix
