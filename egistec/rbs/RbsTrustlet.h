/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2019-2023 Marijn Suijten
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <arpa/inet.h>
#include <string.h>

#include <algorithm>
#include <functional>
#include <memory>
#include <string_view>
#include <vector>

#include <hardware/hw_auth_token.h>

#include "qsee/DmaBuffer.h"
#include "qsee/KeymasterTrustlet.h"
#include "qsee/Trustlet.h"

namespace egistec::rbs {

enum class CommandId : uint32_t {
    kSetMasterKey       = 0x00,
    kInitializeAlgo     = 0x01,
    kInitializeSensor   = 0x02,
    kUninitializeSdk    = 0x03,
    kUninitializeAlgo   = 0x04,
    kUninitializeSensor = 0x05,
    kCalibrate          = 0x06,

    kGetImage           = 0x08,
    kGetEnrolledCount   = 0x09,

    kInitializeEnroll   = 0x0b,
    kEnroll             = 0x0c,
    kFinalizeEnroll     = 0x0d,
    kSaveEnrolledPrint  = 0x0e,

    kInitializeIdentify = 0x0f,
    kIdentify           = 0x10,
    kFinalizeIdentify   = 0x11,
    kUpdateTemplate     = 0x12,
    kSaveTemplate       = 0x13,

    kGetNavEvent        = 0x14,

    kRemovePrint        = 0x15,
    kGetPrintIds        = 0x16,
    kSetWorkMode        = 0x17,
    kSetUserDataPath    = 0x18,
    kSetDataPath        = 0x19,
    kCheckSecureId      = 0x1e,
    kCheckAuthToken     = 0x1f,
    kGetAuthenticatorId = 0x20,

    kIsFingerLost       = 0x25,

    kOpenSpi            = 0x29,
    kCloseSpi           = 0x2a,

    kGetHwId            = 0x64,
    kGetUid             = 0x69,
};

enum class ImageResult : uint32_t {
    kGood         = 0,
    kDetected1    = 1,
    kTooFast      = 2,
    kDetected3    = 3,
    kLost         = 6,
    kImagerDirty  = 7,
    kPartial      = 8,
    kImagerDirty9 = 9,
    kNothing      = 10,
    kMediocre     = 0xc,
    kDirtOnSensor = 0xd,
};

enum class WorkMode : uint32_t {
    kDetect           = 1,
    kSleep            = 2,
    kNavigationDetect = 3,
};

/**
 * The datastructure through which this userspace HAL communicates with the TZ app.
 */
struct TrustletBuffer {
    uint32_t process;
    CommandId command;
    uint32_t gid;
    uint32_t fid;
    uint32_t buffer_size;
    char data[];
};

static_assert(sizeof(TrustletBuffer) == 0x14, "TrustletBuffer not of expected size!");

/**
 * Layout of the shared buffer for the 64-bit TZ app (egista64). Request at the start of the buffer
 * (0x818 bytes), response right behind it (0x840 bytes):
 *
 *   0x000  u64 process_id          (0xe0)
 *   0x008  u64 extra buffer addr   (patched in by the kernel, cmd_buf_offset = 8)
 *   0x010  u32 extra buffer size   (in: capacity, out: bytes returned by the TZ app)
 *   0x014  TrustletBuffer          (command message, payload follows)
 *   0x818  u32 unknown
 *   0x81c  u32 ret_val             (TZ app status, 0 = ok)
 *   0x820  TrustletBuffer          (echo of the message / response payload)
 */
#pragma pack(push, 4)
struct BaseTransaction {
    uint64_t process_id;
    uint64_t extra_buffer_addr;
    uint32_t extra_buffer_size;
};
#pragma pack(pop)

static_assert(sizeof(BaseTransaction) == 0x14, "");
static_assert(offsetof(BaseTransaction, extra_buffer_addr) == 0x8, "");
static_assert(offsetof(BaseTransaction, extra_buffer_size) == 0x10, "");

struct ResponseStatus {
    uint32_t unk0;
    uint32_t ret_val;
};

static_assert(sizeof(ResponseStatus) == 0x8, "");

/** Offset of the extra-buffer address inside the request, for QSEECom_ion_fd_info. */
inline constexpr uint32_t kExtraBufferCmdOffset = 0x8;

struct ImageInfo {
    uint32_t valid;
    uint32_t quality;
    uint32_t coverage;
    ImageResult result;
    uint32_t unk0;
};

static_assert(sizeof(ImageInfo) == 0x14, "");

struct EnrollResult {
    ImageResult status;
    int percentage;
    int dx;
    int dy;
    int unk0;
    int score;
    int unk1;
    int unk2;
};

static_assert(sizeof(EnrollResult) == 0x20, "");

/**
 * Response of Identify on the egista64 TZ app (captured on a successful match, 85 bytes):
 *
 *   0x00 u32 match_id      id of the matched print (0 = no match)
 *   0x04 u32 raw_status    2 on a match
 *   0x08 u32 set_to_1      1
 *   0x0c u32 hatSize       69 (sizeof(hw_auth_token_t))
 *   0x10 hw_auth_token_t   signed token, only present on a match
 *
 * A non-matching finger returns just 8 bytes of zeros. Identify() normalises
 * status: 0 = match, 1 = no match.
 */
struct IdentifyResult {
    uint32_t match_id;
    uint32_t status;
    uint32_t set_to_1;
    uint32_t returned_size;
    hw_auth_token_t hat;
    uint32_t raw_status;
};

struct Uid {
    uint8_t uid[6];
};

/** Fingerprints the TZ app can hold per user. */
inline constexpr size_t kMaxPrints = 5;

/** ret_val of a command after which the sensor has to be reset. */
inline constexpr int kRetResetSensor = 99;

/** "Process id" in the header of every request. */
inline constexpr uint32_t kProcessId = 0xe0;

/** Length of the request and of the response buffer for the TZ app. */
inline constexpr uint32_t kRequestLength  = 0x818;
inline constexpr uint32_t kResponseLength = 0x840;

/**
 * The RBS TZ app ("egista64"): one command per step, the HAL drives the flows (see RbsSensor).
 */
class RbsTrustlet : public qsee::Trustlet {
    BufferAllocator mAllocator;

   protected:
    /** The locked shared buffer, with accessors for the parts of the layout above. */
    class Api {
        static inline constexpr size_t kRequestMessageOffset = sizeof(BaseTransaction);
        static inline constexpr size_t kResponseBufferOffset = kRequestLength;
        static inline constexpr size_t kResponseMessageOffset =
            kResponseBufferOffset + sizeof(ResponseStatus);

        qsee::Trustlet::LockedBuffer mLockedBuffer;

        inline uint8_t *Raw() {
            return reinterpret_cast<uint8_t *>(*mLockedBuffer);
        }

       public:
        inline Api(qsee::Trustlet::LockedBuffer &&lockedBuffer)
            : mLockedBuffer(std::move(lockedBuffer)) {
        }

        inline TrustletBuffer &GetRequest() {
            return *reinterpret_cast<TrustletBuffer *>(Raw() + kRequestMessageOffset);
        }

        inline TrustletBuffer &GetResponse() {
            return *reinterpret_cast<TrustletBuffer *>(Raw() + kResponseMessageOffset);
        }

        inline BaseTransaction &Base() {
            return *reinterpret_cast<BaseTransaction *>(Raw());
        }

        inline ResponseStatus &ResponseHeader() {
            return *reinterpret_cast<ResponseStatus *>(Raw() + kResponseBufferOffset);
        }

        inline BaseTransaction &PrepareBase(uint32_t process) {
            auto &base = Base();
            memset(&base, 0, sizeof(base));
            base.process_id = process;

            return base;
        }

        inline void *RequestBuffer() {
            return Raw();
        }

        inline void *ResponseBuffer() {
            return Raw() + kResponseBufferOffset;
        }

        inline void ClearResponse() {
            memset(ResponseBuffer(), 0, kResponseLength);
        }

        /** Maximum payload of a command message (TrustletBuffer::data). */
        static inline constexpr size_t MaxPayload() {
            return kRequestLength - kRequestMessageOffset - sizeof(TrustletBuffer);
        }

        /** Size of the shared buffer that is used: request and response. */
        static inline constexpr size_t BufferSize() {
            return kResponseBufferOffset + kResponseLength;
        }

        friend class RbsTrustlet;
    };

   public:
    /** Loads the TZ app (qsee::kTzFirmware). Throws if that fails. */
    RbsTrustlet();

    // Transport: every command returns 0, the error of QSEECom or the ret_val of the TZ app.

    /** Sends the message that is already in the locked buffer of 'api'. */
    int SendCommand(Api &api);

    /** Sends 'command' for 'gid' with the rest of the message as it is in 'api'. */
    int SendCommand(Api &api, CommandId command, uint32_t gid = 0);

    /** Sends 'command' for 'gid' without data. */
    int SendCommand(CommandId command, uint32_t gid = 0);

    /**
     * The SendCommand() variants with a dma-buf for the result ("extra buffer"); the size the TZ
     * app wrote to it is in api.Base().extra_buffer_size afterwards.
     */
    int SendModifiedCommand(Api &api, qsee::DmaBuffer &extra);
    int SendModifiedCommand(Api &api, qsee::DmaBuffer &extra, CommandId command, uint32_t gid = 0);
    int SendModifiedCommand(qsee::DmaBuffer &extra, CommandId command, uint32_t gid = 0);

    /**
     * Sends 'command' with 'length' bytes of 'data' as the payload of the message. -EMSGSIZE if
     * they do not fit.
     */
    int SendDataCommand(Api &api, CommandId command, const void *data, size_t length,
                        uint32_t gid = 0);
    int SendDataCommand(CommandId command, const void *data, size_t length, uint32_t gid = 0);

    /** Locks the shared buffer and clears it for the next command. */
    Api GetLockedApi();

    // Setup and teardown, in the order they are used.

    /** Sets the data path of the TZ app before a user is known (kInitDataDir). */
    int SetDataPath(std::string_view dataPath);

    /** Hands over the key from keymaster that the templates are encrypted with. */
    int SetMasterKey(const qsee::MasterKey &key);

    /** Initialises the sensor. */
    int InitializeSensor();

    /** Initialises the matching algorithm. */
    int InitializeAlgo();

    /** Calibrates the sensor; it needs some time afterwards. */
    int Calibrate();

    /** Sets the directory of the templates of the user 'gid'. */
    int SetUserDataPath(uint32_t gid, std::string_view dataPath);

    /** Switches the sensor to detect (waits for a finger), sleep or navigation. */
    int SetWorkMode(WorkMode workMode);

    /** Undoes InitializeSensor(). */
    int UninitializeSensor();

    /** Undoes InitializeAlgo(). */
    int UninitializeAlgo();

    /** Shuts the TZ app down. */
    int UninitializeSdk();

    // Sensor

    /** The hardware id of the sensor. Throws if the TZ app does not answer. */
    uint32_t GetHwId();

    /** The unique id of the sensor. Throws if the TZ app does not answer. */
    Uid GetUid();

    /** The authenticator id; -1 while no fingerprints are enrolled or if the TZ app fails. */
    uint64_t GetAuthenticatorId();

    /** The navigation event of the sensor in 'which' (not used: no gestures). */
    int GetNavEvent(int &which);

    /** Captures an image of the finger and rates it in 'quality'. */
    int GetImage(ImageResult &quality);

    /** ImageResult::kLost in 'status' once the finger is gone. 'timeout' seems to be ignored. */
    int IsFingerLost(uint32_t timeout, ImageResult &status);

    /** Opens (1) or closes (0) the SPI bus of the sensor for the TZ app. */
    int SetSpiState(uint32_t on);

    // Enrolling: CheckAuthToken(), CheckSecureId(), InitializeEnroll(), an Enroll() per touch,
    // FinalizeEnroll(), SaveEnrolledPrint().

    /** Checks the HAT of the enrollment. */
    int CheckAuthToken(const hw_auth_token_t &hat);

    /** Checks that 'secureUserId' (the secure user id of the HAT) owns the templates of 'gid'. */
    int CheckSecureId(uint32_t gid, uint64_t secureUserId);

    /** Picks a random id that is not in use. -ENOSPC if the user has no free slot. */
    int GetNewPrintId(uint32_t gid, uint32_t &newPrintId);

    /** Starts an enrollment. */
    int InitializeEnroll();

    /**
     * One step of an enrollment. The gid field of the request carries the finger state (1: finger
     * down, 0: add the image, 2: finger lost).
     */
    int Enroll(uint32_t fingerState, uint32_t fid, EnrollResult &result);

    /** Ends the enrollment. */
    int FinalizeEnroll();

    /** Saves the enrolled template as the fingerprint 'fid' of 'gid'. */
    int SaveEnrolledPrint(uint32_t gid, uint64_t fid);

    // Fingerprints

    /** The ids of the fingerprints of 'gid'. */
    int GetPrintIds(uint32_t gid, std::vector<uint32_t> &list);

    /** Removes the fingerprint 'fid' of 'gid'. */
    int RemovePrint(uint32_t gid, uint32_t fid);

    /** Number of fingerprints of the active user in 'count'. */
    int GetEnrolledCount(uint32_t &count);

    // Identification: InitializeIdentify(), an Identify() per image, FinalizeIdentify().

    /** Starts an identification. */
    int InitializeIdentify();

    /**
     * Matches the last image against the fingerprints of 'gid'. On a match the TZ app signs a HAT
     * with 'opid' (if it is not 0).
     */
    int Identify(uint32_t gid, uint64_t opid, IdentifyResult &result);

    /** Lets the TZ app learn from the last match; 'updated' tells whether the template changed. */
    int UpdateTemplate(bool &updated);

    /** Stores the template that UpdateTemplate() changed. */
    int SaveTemplate();

    /** Ends the identification. */
    int FinalizeIdentify();
};

}  // namespace egistec::rbs
