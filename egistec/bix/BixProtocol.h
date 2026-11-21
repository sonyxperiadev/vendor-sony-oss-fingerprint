/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <cstdint>

namespace egistec::bix {

/**
 * Commands of the BIX TZ app that are understood so far. Names describe what they are used for;
 * the TZ app itself is only known through its traffic.
 */
enum class CommandId : uint32_t {
    kProbe        = 0x0fff,  // answered with ec = 1, result is ignored
    kSetConfig    = 0x0020,  // sensor / algorithm configuration, see BixConfigEt617.h
    kSync         = 0x002f,  // empty container, sent after the configuration
    kSetMasterKey = 0x6000,  // the key from keymaster
    kInitSensor   = 0x8001,
    kSetDataPath  = 0x8003,  // directory of the templates of the active user
    kSpiPower     = 0x8004,  // tells the TZ app the SPI power state of the sensor
    kEnrollSetup  = 0x0010,  // HAT + configuration, starts an enroll
    kEnrollStage  = 0x0011,  // one stage of an enroll, see StageEvent
    kEnrollEnd    = 0x001f,
    kVerifyStage  = 0x0021,  // one stage of a verify
    kDelete       = 0x3003,  // removes one fingerprint slot
    kServiceReply = 0x5001,  // answers (and fetches) what a stage asked for with ec = 0xe
    kChallenge    = 0x6001,  // 8 bytes, the challenge of the HAT of an enroll
    kSetProperty  = 0xfffffffe,
    kGetProperty  = 0xffffffff,  // result is returned in the dma-buf
};

/** Tags of the TLV entries. */
inline constexpr uint32_t kTagSpiPowerState = 0x20070103;  // u32, 1 = on, 0 = off
inline constexpr uint32_t kTagMasterKey     = 0x21040105;  // 152 bytes
inline constexpr uint32_t kTagDataPath      = 0x20040101;  // "PATH:<dir>" padded to 256 bytes
inline constexpr uint32_t kTagDataPathFlags = 0x2004010a;  // u32, 0

inline constexpr uint32_t kTagInitSensorA = 0x46040101;  // 02 00 00 00 07 00 00 00
inline constexpr uint32_t kTagInitSensorB = 0x62040101;  // 0x30
inline constexpr uint32_t kTagInitSensorC = 0x62040118;  // 0x320
inline constexpr uint32_t kTagInitSensorD = 0x62040119;  // 0x1f4
inline constexpr uint32_t kTagInitSensorE = 0x62040106;  // 0x32
inline constexpr uint32_t kTagInitSensorF = 0x23000101;  // 1

/**
 * Properties of the TZ app. The first group is read with CommandId::kGetProperty (the tag is the
 * data of the command), the second is written with CommandId::kSetProperty (data = tag + value, no
 * TLV container).
 */
enum class Property : uint32_t {
    // Read:
    kSensorVbt       = 0x011a6204,  // 1 byte
    kSensorInfo      = 0x01256204,  // 128 bytes, "\x02ET617" + calibration data
    kRegistrations   = 0x01022005,  // 56 bytes empty, 105 with a user, see BixFlow.h
    kNewFid          = 0x01022006,  // 4 bytes, the id the next enrollment gets
    kAuthenticatorId = 0x01032104,  // 8 bytes, changes with every enrollment

    // Written:
    kEnrollMode      = 0x01084004,  // u32 1, before the stages of an enroll
    kVerifyTrigger   = 0x010b4204,  // u32 1, around every verify
    kOperationId     = 0x01012006,  // u64, the operation id of a verify (goes into the HAT)
};

inline constexpr uint32_t kDataPathLength = 256;

/** Tags of the enroll setup, enroll end and delete commands. */
inline constexpr uint32_t kTagEnrollHat = 0x21040101;       // 72 bytes: hw_auth_token_t (69 bytes) + 3 zero bytes
inline constexpr uint32_t kTagUserBlock = 0x40040105;       // 269 bytes, see BuildUserBlock() in BixFlow.h
inline constexpr uint32_t kTagEnrollEndFlags = 0x20050101;  // u32 0

/** Events of the stage commands (the first word of the message and of the dma-buf). */
enum class StageEvent : uint32_t {
    kCapture      = 1,     // wait for / capture a finger image
    kFingerOff    = 2,     // is the finger gone?
    kProcess      = 3,     // enroll: add the image to the template, verify: match
    kEnrollEnd    = 6,     // enroll: save the template (carries the user block)
    kVerifyUpdate = 7,     // verify: template update after a match
    kVerifyStart  = 0xa,
    kVerifyInit   = 0xb,
    kEnd          = 0xff,  // cancel
};

/** The answer of the TZ app to CommandId::kProbe; tells that the TZ app is reachable. */
inline constexpr uint32_t kEcProbe = 1;

/**
 * A stage that answers with this error code wants a service from the HAL: the HAL has to send
 * CommandId::kServiceReply (it asks for the power state of the sensor).
 */
inline constexpr uint32_t kEcService = 0xe;

}  // namespace egistec::bix
