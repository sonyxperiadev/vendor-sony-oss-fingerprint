/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

/*
 * Payloads and results of the enroll / verify / delete flows of the BIX TZ app.
 */

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>
#include <vector>

#include "egistec/bix/BixConfigEt617.h"
#include "egistec/bix/BixEnrollEt617.h"
#include "egistec/bix/BixProtocol.h"
#include "egistec/bix/BixRet.h"
#include "egistec/bix/BixTlv.h"
#include "util/Bytes.h"

namespace egistec::bix {

inline constexpr size_t kHatSize       = 69;  // sizeof(hw_auth_token_t)
inline constexpr size_t kHatBlockSize  = 72;  // the TZ app wants it padded to a multiple of 8
inline constexpr size_t kMaxSlots      = 10;  // fingerprints the TZ app can hold
inline constexpr size_t kUserBlockSize = 269;
inline constexpr size_t kNameSize      = 256;

/** The hw_auth_token_t of an enroll, as raw bytes. */
using Hat = std::array<uint8_t, kHatSize>;

/** Size of the result of the stage commands (the dma-buf holds RET / RVT blocks). */
inline constexpr uint32_t kEnrollStageOutLen   = 92;
inline constexpr uint32_t kVerifyStageOutLen   = 376;
inline constexpr uint32_t kRegistrationsOutLen = 312;

/**
 * The TZ app of the Mink platforms has a result block 4 bytes shorter and is asked for these
 * lengths.
 */
inline constexpr uint32_t kMinkEnrollStageOutLen = 88;
inline constexpr uint32_t kMinkVerifyStageOutLen = 372;

// Payloads

/** The value of a data path entry: "PATH:<dir>". */
inline std::string PathValue(std::string_view dir) {
    return std::string("PATH:").append(dir);
}

/**
 * Message (and dma-buf) of a stage command: the event followed by a TLV container (empty if 'tlv'
 * is). Enroll end is the only stage that carries entries.
 */
inline std::vector<uint8_t> BuildEventPayload(StageEvent event, util::Bytes tlv = {}) {
    std::vector<uint8_t> out;
    util::Write(out, 0, event);

    const std::vector<uint8_t> empty = TlvWriter().Build();
    const util::Bytes body           = tlv.empty() ? util::Bytes(empty) : tlv;
    out.insert(out.end(), body.begin(), body.end());

    return out;
}

/**
 * The first enroll stage gets the HAT once more in the dma-buf: u32 size at 0x0c, the block at
 * 0x10.
 */
inline std::vector<uint8_t> BuildFirstEnrollStageInput(const Hat &hat) {
    std::vector<uint8_t> in = BuildEventPayload(StageEvent::kCapture);
    util::Write<uint32_t>(in, 0x0c, kHatBlockSize);
    in.resize(0x10 + kHatBlockSize, 0);
    std::ranges::copy(hat, in.begin() + 0x10);

    return in;
}

/**
 * "User block": the user name the templates belong to, as the TZ app wants it for enroll end
 * and delete. 'used' counts all bytes up to the end of the name.
 */
inline std::vector<uint8_t> BuildUserBlock(uint8_t slot, std::string_view name) {
    std::vector<uint8_t> block(kUserBlockSize, 0);
    const auto len = static_cast<uint32_t>(std::min(name.size(), kNameSize - 1));
    util::Write<uint32_t>(block, 0, len + 14);
    util::Write<uint32_t>(block, 4, 1);
    block[8] = slot;
    util::Write<uint32_t>(block, 9, len + 1);
    std::ranges::copy_n(name.begin(), len, block.begin() + 13);

    return block;
}

/** The name the templates of a user are saved under. */
inline std::string UserName(uint64_t secureUserId) {
    return "User-" + std::to_string(secureUserId);
}

/** Event 6 of an enroll: saves the template under the name of the user. */
inline std::vector<uint8_t> BuildEnrollEnd(uint64_t secureUserId) {
    const std::vector<uint8_t> block = BuildUserBlock(0, UserName(secureUserId));
    const std::vector<uint8_t> tlv =
        TlvWriter().Add(kTagUserBlock, block).AddU32(kTagEnrollEndFlags, 0).Build();

    return BuildEventPayload(StageEvent::kEnrollEnd, tlv);
}

/** Deletes the fingerprint in 'slot' of the user 'name' (as listed by the registrations). */
inline std::vector<uint8_t> BuildDelete(uint8_t slot, std::string_view name) {
    return TlvWriter().Add(kTagUserBlock, BuildUserBlock(slot, name)).Build();
}

/** Command 0x10: the HAT, then the configuration of the sensor (a part of the table of 0x20). */
inline std::vector<uint8_t> BuildEnrollSetup(std::string_view dataDir, const Hat &hat) {
    std::array<uint8_t, kHatBlockSize> block{};
    std::ranges::copy(hat, block.begin());

    TlvWriter w;
    w.Add(kTagEnrollHat, block);
    w.Add(0x40040101, kEnrollCfgA);
    w.Add(0x40048102, kEnrollCfgB);
    w.Add(0x40040106, kEnrollCfgC);
    for (const ConfigEntry &e : kConfigEt617) {
        if (std::ranges::find(kEnrollConfigTags, e.tag) == std::end(kEnrollConfigTags))
            continue;

        if (e.tag == kConfigPathTag)
            w.AddString(e.tag, PathValue(dataDir));
        else
            w.Add(e.tag, {e.data, e.len});
    }

    return w.Build();
}

/** Data of CommandId::kSetProperty. */
inline std::vector<uint8_t> BuildSetProperty(Property property, util::Bytes value) {
    std::vector<uint8_t> out;
    util::Write(out, 0, property);
    out.insert(out.end(), value.begin(), value.end());

    return out;
}

// Results

/**
 * The registrations property (0x01022005): u32 fid[10] (0 = free slot), u8 index[10] (the slot
 * number, 0x0a for a free slot), u32 size of the name, the name of the user ("User-<secure user
 * id>-SUID-<id of the sensor>"), terminated by a NUL.
 */
struct Registrations {
    std::array<uint32_t, kMaxSlots> fid{};
    std::string name;

    size_t Count() const {
        return std::ranges::count_if(fid, [](uint32_t f) { return f != 0; });
    }

    /** Slot of a fingerprint, or nothing. */
    std::optional<size_t> FindSlot(uint32_t id) const {
        if (id == 0)
            return std::nullopt;

        const auto it = std::ranges::find(fid, id);
        if (it == fid.end())
            return std::nullopt;

        return static_cast<size_t>(it - fid.begin());
    }
};

/** Nothing if 'data' is too short. */
inline std::optional<Registrations> ParseRegistrations(util::Bytes data) {
    constexpr size_t kNameLenOffset = kMaxSlots * 4 + kMaxSlots;
    constexpr size_t kNameOffset    = kNameLenOffset + 4;
    if (data.size() < kNameOffset)
        return std::nullopt;

    Registrations regs;
    memcpy(regs.fid.data(), data.data(), sizeof(uint32_t) * kMaxSlots);

    const auto nameLen =
        std::min<size_t>(util::ReadOr<uint32_t>(data, kNameLenOffset), data.size() - kNameOffset);
    const std::string_view raw(reinterpret_cast<const char *>(data.data() + kNameOffset),
                               std::min(nameLen, kNameSize));
    regs.name = raw.substr(0, raw.find('\0'));

    return regs;
}

/**
 * The first 16 bytes of the dma-buf of a stage: u32 kind (1), u32 id of the pending event, u32 size
 * of the pending data (twice, the second one differs for event 3).
 */
struct StageHeader {
    uint32_t kind  = 0;
    uint32_t event = 0;
    uint32_t size  = 0;
    uint32_t size2 = 0;
};

/** A short 'data' reads as zeros. */
inline StageHeader ParseStageHeader(util::Bytes data) {
    return util::ReadOr<StageHeader>(data, 0);
}

/**
 * Size of the result of CommandId::kServiceReply. Event 3 carries a signed HAT (it is always 141
 * bytes), the others 24 bytes more than the size the stage announced.
 */
inline constexpr uint32_t kServiceHatEvent  = 3;
inline constexpr uint32_t kServiceHatOutLen = 141;
inline constexpr size_t kServiceHatOffset   = 0x48;

/** out_len of the CommandId::kServiceReply that answers the stage 'h'. */
inline uint32_t ServiceOutLen(const StageHeader &h) {
    return h.event == kServiceHatEvent ? kServiceHatOutLen : 24 + h.size;
}

/**
 * Input of CommandId::kServiceReply: the first word tells whether the sensor is powered (1) or not
 * (3).
 */
inline std::vector<uint8_t> BuildServiceInput(bool sensorPowered) {
    std::vector<uint8_t> in;
    util::Write<uint32_t>(in, 0, sensorPowered ? 1 : 3);

    return in;
}

/**
 * The HAT the TZ app signs after a match, valid only if the verify stage reported Match::kMatched.
 */
inline std::optional<Hat> ParseServiceHat(util::Bytes out) {
    return util::Read<Hat>(out, kServiceHatOffset);
}

/**
 * Slot of the fingerprint that matched, from the dma-buf of the verify stage "process": there the
 * user block (BuildUserBlock) follows the result block at 0x5c. The result block of the Mink
 * platforms (RVT of 0x15c bytes, see BixRet.h) is 4 bytes shorter and everything behind it is 4
 * bytes earlier (seen on the ET617 of pdx234: the block is at 0x58, the slot at 0x60).
 */
inline constexpr size_t kMatchUserBlockOffset = 0x5c;
inline constexpr size_t kMatchSlotOffset      = kMatchUserBlockOffset + 8;
inline constexpr size_t kShortRetShift        = 4;

inline std::optional<size_t> ParseMatchSlot(util::Bytes dma) {
    const auto rvtSize = util::Read<uint32_t>(dma, 0x14);
    const size_t shift = (rvtSize && *rvtSize == 0x15c) ? kShortRetShift : 0;
    const auto slot    = util::Read<uint8_t>(dma, kMatchSlotOffset - shift);
    if (!slot || *slot >= kMaxSlots)
        return std::nullopt;

    return *slot;
}

}  // namespace egistec::bix
