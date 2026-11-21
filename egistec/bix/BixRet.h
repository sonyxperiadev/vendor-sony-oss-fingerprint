/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <cstdint>
#include <cstring>

#include "util/Bytes.h"

namespace egistec::bix {

/**
 * The result block that the TZ app returns in the dma-buf of the stage commands: 0x11 are the
 * stages of an enroll ("RET", 0x44 bytes), 0x21 the stages of a verify ("RVT", 0x160 bytes).
 * The fields below are at the same offsets in both. They were fitted against the status lines
 * logged for every stage of a captured enroll, four unlocks and a delete (258 stages), and
 * reproduce all of them.
 *
 *   0x00  u32 event echo / has-request flag, 0x04 u32, 0x08 u32 size, 0x0c u32 size
 *   0x10  "RET\0" or "RVT\0", 0x14 u32 size of the block that follows (0x44 / 0x160)
 *   0x1c  u32 image class of the finger (Image)
 *   0x40  u8[5] wfp_finger, wfp_water, wfp_empty, pwr_noise, slide
 *   0x48  u32 capture state   (Capture)
 *   0x50  u32 process state   (Process)
 *   0x54  u32 match result    (Match)
 *   0x58  u32 template update (Update)
 *
 * The TZ app of the Mink platforms (Yodo+) returns the same block 4 bytes shorter (0x40 / 0x15c):
 * the slide byte and its padding at 0x44 are gone, the fields from 0x48 on are 4 bytes earlier
 * (capture 0x44, process 0x4c, match 0x50, update 0x54), the ones before are where they were.
 * Fitted against the answers of the stages of one enroll, see ParseRet().
 */
inline constexpr size_t kRetMinSize = 0x58;

/** What the finger looked like to the sensor. */
enum class Image : uint32_t {
    kNone    = 0,
    kEmpty   = 1,
    kWater   = 4,
    kSlide   = 5,
    kNormal  = 16,
    kWet     = 17,
    kPartial = 22,
};

/** State of the capture of an image (the stage of event 1). */
enum class Capture : uint32_t {
    kNone = 0,
    kSkip = 2,  // no finger (yet)
    kDone = 4,
};

/** State of the processing of an image (the stage of event 3). */
enum class Process : uint32_t {
    kNone        = 0,
    kNotComplete = 1,  // enroll: more touches needed
    kRedundant   = 4,
    kDone        = 5,
};

/** Result of a verify (the stage of event 3). */
enum class Match : uint32_t {
    kNone     = 0,
    kNotMatch = 1,
    kMatched  = 2,
};

/** Result of the template update (enroll end, the stage of event 7 of a verify). */
enum class Update : uint32_t {
    kNone = 0,
    kDone = 2,
};

/** The fields of a result block; 'valid' is false if the block was not recognised. */
struct Ret {
    bool valid         = false;
    Image image        = Image::kNone;
    Capture capture    = Capture::kNone;
    Process process    = Process::kNone;
    Match match        = Match::kNone;
    Update update      = Update::kNone;
    uint8_t wfp_finger = 0;
    uint8_t wfp_water  = 0;
    uint8_t wfp_empty  = 0;
    uint8_t pwr_noise  = 0;
    uint8_t slide      = 0;
};

/** 'dma' is the result block of a stage; anything shorter than kRetMinSize is not valid. */
inline Ret ParseRet(util::Bytes dma) {
    using util::ReadOr;

    Ret r;
    if (dma.size() < kRetMinSize)
        return r;

    const uint32_t size = ReadOr<uint32_t>(dma, 0x14);
    const bool enroll =
        memcmp(dma.data() + 0x10, "RET\0", 4) == 0 && (size == 0x44 || size == 0x40);
    const bool verify =
        memcmp(dma.data() + 0x10, "RVT\0", 4) == 0 && (size == 0x160 || size == 0x15c);
    if (!enroll && !verify)
        return r;

    // The short block has no slide byte and everything behind it is 4 bytes earlier.
    const size_t shift = (size == 0x40 || size == 0x15c) ? 4 : 0;
    if (dma.size() < kRetMinSize + 4 - shift)
        return r;

    r.valid      = true;
    r.image      = static_cast<Image>(ReadOr<uint32_t>(dma, 0x1c));
    r.wfp_finger = dma[0x40];
    r.wfp_water  = dma[0x41];
    r.wfp_empty  = dma[0x42];
    r.pwr_noise  = dma[0x43];
    r.slide      = shift ? 0 : dma[0x44];
    r.capture    = static_cast<Capture>(ReadOr<uint32_t>(dma, 0x48 - shift));
    r.process    = static_cast<Process>(ReadOr<uint32_t>(dma, 0x50 - shift));
    r.match      = static_cast<Match>(ReadOr<uint32_t>(dma, 0x54 - shift));
    r.update     = static_cast<Update>(ReadOr<uint32_t>(dma, 0x58 - shift));

    return r;
}

}  // namespace egistec::bix
