/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2019-2023 Marijn Suijten
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#include <errno.h>
#include <string.h>

#include <algorithm>
#include <format>
#include <span>
#include <string>
#include <string_view>

#include "egistec/rbs/RbsTrustlet.h"
#include "qsee/TzApp.h"

#define LOG_TAG FP_LOG_TAG("RBS")
#include "util/Log.h"

namespace egistec::rbs {

namespace {

/** The TZ app of RBS platforms; its file is configurable, see qsee/TzApp.h. */
constexpr uint32_t kSharedBufferSize = 0x2400;

/** Logs a failed command with the name of the caller and passes the result on. */
int LogIfFailed(int rc, std::string_view caller) {
    LOGE_IF(rc, "{} failed with rc = {}", caller, rc);

    return rc;
}

}  // namespace

#define CAPTURE_ERROR(cmd) LogIfFailed(cmd, __func__)

RbsTrustlet::RbsTrustlet() : qsee::Trustlet(qsee::kTzFirmware, kSharedBufferSize) {
}

int RbsTrustlet::SendCommand(RbsTrustlet::Api &api) {
    api.GetRequest().process = kProcessId;
    api.PrepareBase(kProcessId);

    int rc = qsee::Trustlet::SendCommand(api.RequestBuffer(), kRequestLength, api.ResponseBuffer(),
                                         kResponseLength);
    if (rc)
        return rc;

    // TODO: List expected response codes in an enum.
    rc = api.ResponseHeader().ret_val;
    LOGE_IF(rc, "{} ret_val = {:#x}", __func__, rc);

    return rc;
}

int RbsTrustlet::SendCommand(RbsTrustlet::Api &buffer, CommandId commandId, uint32_t gid) {
    buffer.GetRequest().command = commandId;
    buffer.GetRequest().gid     = gid;

    return SendCommand(buffer);
}

int RbsTrustlet::SendCommand(CommandId commandId, uint32_t gid) {
    auto api = GetLockedApi();

    return SendCommand(api, commandId, gid);
}

int RbsTrustlet::SendModifiedCommand(RbsTrustlet::Api &api, qsee::DmaBuffer &ionBuffer) {
    api.GetRequest().process = kProcessId;
    auto &base               = api.PrepareBase(kProcessId);

    // Capacity of the extra buffer; the TZ app replaces it with the size it returned.
    base.extra_buffer_size = ionBuffer.GetSize();

    // The kernel patches the 64-bit address of the dma-buf into the request at this offset.
    QSEECom_ion_fd_info ifd_data = {};
    ifd_data.data[0]             = {ionBuffer.GetFd(), kExtraBufferCmdOffset};

    int rc = qsee::Trustlet::SendModifiedCommand(api.RequestBuffer(), kRequestLength,
                                                 api.ResponseBuffer(), kResponseLength, &ifd_data);
    if (rc)
        return rc;

    // Return size of the extra buffer:
    LOGD("Extra buffer return size: {}", base.extra_buffer_size);

    // TODO: List expected response codes in an enum.
    rc = api.ResponseHeader().ret_val;
    LOGE_IF(rc, "{} ret_val = {:#x}", __func__, rc);

    return rc;
}

int RbsTrustlet::SendModifiedCommand(RbsTrustlet::Api &api, qsee::DmaBuffer &ionBuffer,
                                     CommandId commandId, uint32_t gid) {
    api.GetRequest().command = commandId;
    api.GetRequest().gid     = gid;

    return SendModifiedCommand(api, ionBuffer);
}

int RbsTrustlet::SendModifiedCommand(qsee::DmaBuffer &ionBuffer, CommandId commandId,
                                     uint32_t gid) {
    auto api = GetLockedApi();

    return SendModifiedCommand(api, ionBuffer, commandId, gid);
}

int RbsTrustlet::SendDataCommand(RbsTrustlet::Api &buffer, CommandId commandId, const void *data,
                                 size_t length, uint32_t gid) {
    if (length > Api::MaxPayload()) {
        LOGE("{}: payload of {} bytes does not fit (max {})", __func__, length, Api::MaxPayload());
        return -EMSGSIZE;
    }

    auto &req       = buffer.GetRequest();
    req.buffer_size = length;
    memcpy(req.data, data, length);

    return SendCommand(buffer, commandId, gid);
}

int RbsTrustlet::SendDataCommand(CommandId commandId, const void *data, size_t length,
                                 uint32_t gid) {
    auto api = GetLockedApi();

    return SendDataCommand(api, commandId, data, length, gid);
}

RbsTrustlet::Api RbsTrustlet::GetLockedApi() {
    auto lockedBuffer = GetLockedBuffer();
    // Request and response areas both start out zeroed.
    memset(*lockedBuffer, 0, RbsTrustlet::Api::BufferSize());

    return lockedBuffer;
}

int RbsTrustlet::Calibrate() {
    return CAPTURE_ERROR(SendCommand(CommandId::kCalibrate));
}

int RbsTrustlet::GetNavEvent(int &which) {
    qsee::TypedDmaBuffer<int> keycodeBuffer(mAllocator);

    auto api = GetLockedApi();
    int rc   = CAPTURE_ERROR(
        SendModifiedCommand(api, keycodeBuffer, CommandId::kGetNavEvent, /* GID: */ 0));
    if (rc)
        return rc;

    if (api.Base().extra_buffer_size != sizeof(which)) {
        LOGE("{}: did not return exactly {} bytes", __func__, sizeof(which));
        return -EBADMSG;
    }

    which = *keycodeBuffer;
    LOGV("{}: which={}", __func__, which);

    return 0;
}

int RbsTrustlet::InitializeAlgo() {
    return CAPTURE_ERROR(SendCommand(CommandId::kInitializeAlgo));
}

int RbsTrustlet::InitializeSensor() {
    return CAPTURE_ERROR(SendCommand(CommandId::kInitializeSensor));
}

int RbsTrustlet::SetDataPath(std::string_view dataPath) {
    return CAPTURE_ERROR(
        SendDataCommand(CommandId::kSetDataPath, dataPath.data(), dataPath.size(), 1));
}

int RbsTrustlet::SetMasterKey(const qsee::MasterKey &key) {
    return CAPTURE_ERROR(SendDataCommand(CommandId::kSetMasterKey, key.data(), key.size()));
}

int RbsTrustlet::SetUserDataPath(uint32_t gid, std::string_view dataPath) {
    return CAPTURE_ERROR(
        SendDataCommand(CommandId::kSetUserDataPath, dataPath.data(), dataPath.size(), gid));
}

int RbsTrustlet::SetWorkMode(WorkMode workMode) {
    // WARNING: Work mode is passed in through gid!
    return CAPTURE_ERROR(SendCommand(CommandId::kSetWorkMode, (uint32_t)workMode));
}

int RbsTrustlet::UninitializeAlgo() {
    return CAPTURE_ERROR(SendCommand(CommandId::kUninitializeAlgo));
}

int RbsTrustlet::UninitializeSdk() {
    return CAPTURE_ERROR(SendCommand(CommandId::kUninitializeSdk));
}

int RbsTrustlet::UninitializeSensor() {
    return CAPTURE_ERROR(SendCommand(CommandId::kUninitializeSensor));
}

uint32_t RbsTrustlet::GetHwId() {
    qsee::TypedDmaBuffer<uint32_t> id(mAllocator);
    // The TZ app returns only 2 bytes (e.g. 0x0033), so start from zero.
    *id          = 0;
    const int rc = CAPTURE_ERROR(SendModifiedCommand(id, CommandId::kGetHwId));
    if (rc)
        util::ThrowError("Failed to get the hardware id, rc = {}", rc);

    return *id;
}

Uid RbsTrustlet::GetUid() {
    qsee::TypedDmaBuffer<Uid> id(mAllocator);
    const int rc = CAPTURE_ERROR(SendModifiedCommand(id, CommandId::kGetUid));
    if (rc)
        util::ThrowError("Failed to get the uid, rc = {}", rc);

    return *id;
}

uint64_t RbsTrustlet::GetAuthenticatorId() {
    qsee::TypedDmaBuffer<uint64_t> id(mAllocator);
    auto api = GetLockedApi();

    const int rc = CAPTURE_ERROR(SendModifiedCommand(api, id, CommandId::kGetAuthenticatorId));
    if (rc)
        return -1;

    // Nothing is returned when no prints are set up:
    LOGW_IF(api.Base().extra_buffer_size != sizeof(uint64_t),
            "{}: did not return exactly sizeof(uint64_t) bytes!", __func__);
    if (api.Base().extra_buffer_size != sizeof(uint64_t))
        return -1;

    return *id;
}

int RbsTrustlet::GetImage(ImageResult &quality) {
    qsee::TypedDmaBuffer<ImageResult> ionBuffer(mAllocator);
    int rc = CAPTURE_ERROR(SendModifiedCommand(ionBuffer, CommandId::kGetImage));
    if (rc)
        return rc;

    quality = *ionBuffer;
    LOGD("GetImage quality = {}", static_cast<uint32_t>(quality));

    return 0;
}

int RbsTrustlet::IsFingerLost(uint32_t timeout, ImageResult &status) {
    qsee::TypedDmaBuffer<ImageResult> ionBuffer(mAllocator);
    // WARNING: timeout doesn't seem to change anything in terms of blocking.
    int rc = CAPTURE_ERROR(SendModifiedCommand(ionBuffer, CommandId::kIsFingerLost, timeout));
    if (rc)
        return rc;

    status = *ionBuffer;
    LOGD("IsFingerLost = {}", static_cast<uint32_t>(status));

    return 0;
}

int RbsTrustlet::SetSpiState(uint32_t on) {
    LOGD("Setting SPI state to {}", on);

    int rc = 0;
    if (on)
        rc = CAPTURE_ERROR(SendCommand(CommandId::kOpenSpi));
    else
        rc = CAPTURE_ERROR(SendCommand(CommandId::kCloseSpi));
    LOGE_IF(rc, "Failed to set SPI state to {}: {}", on, rc);

    return rc;
}

int RbsTrustlet::CheckAuthToken(const hw_auth_token_t &h) {
    return CAPTURE_ERROR(SendDataCommand(CommandId::kCheckAuthToken, &h, sizeof(h)));
}

int RbsTrustlet::CheckSecureId(uint32_t gid, uint64_t secureUserId) {
    return CAPTURE_ERROR(
        SendDataCommand(CommandId::kCheckSecureId, &secureUserId, sizeof(secureUserId), gid));
}

int RbsTrustlet::Enroll(uint32_t fingerState, uint32_t fid, EnrollResult &result) {
    auto api             = GetLockedApi();
    api.GetRequest().fid = fid;
    qsee::TypedDmaBuffer<EnrollResult> ionBuffer(mAllocator);

    int rc = CAPTURE_ERROR(SendModifiedCommand(api, ionBuffer, CommandId::kEnroll, fingerState));
    if (rc)
        return rc;

    memcpy(&result, ionBuffer(), sizeof(result));

    return 0;
}

int RbsTrustlet::GetNewPrintId(uint32_t gid, uint32_t &newPrintId) {
    // Use a seed other than the default 1:
    srand(clock());

    std::vector<uint32_t> prints;
    int rc = GetPrintIds(gid, prints);
    if (rc)
        return rc;

    if (prints.size() >= kMaxPrints)
        return -ENOSPC;

    bool match;

    do {
        match      = false;
        newPrintId = rand();

        LOGD("{}: Trying {}", __func__, newPrintId);

        for (auto p : prints)
            if (p == newPrintId) {
                match = true;
                break;
            }
    } while (match);

    return 0;
}

int RbsTrustlet::InitializeEnroll() {
    return CAPTURE_ERROR(SendCommand(CommandId::kInitializeEnroll));
}

int RbsTrustlet::SaveEnrolledPrint(uint32_t gid, uint64_t fid) {
    auto api             = GetLockedApi();
    api.GetRequest().fid = fid;

    return CAPTURE_ERROR(SendCommand(api, CommandId::kSaveEnrolledPrint, gid));
}

int RbsTrustlet::FinalizeEnroll() {
    return CAPTURE_ERROR(SendCommand(CommandId::kFinalizeEnroll));
}

int RbsTrustlet::GetPrintIds(uint32_t gid, std::vector<uint32_t> &list) {
    struct PrintIds {
        uint32_t ids[kMaxPrints];
        uint32_t num_prints;
    };

    qsee::TypedDmaBuffer<PrintIds> prints(mAllocator);
    auto api = GetLockedApi();

    int rc = CAPTURE_ERROR(SendModifiedCommand(api, prints, CommandId::kGetPrintIds, gid));
    if (rc)
        return rc;

    if (api.Base().extra_buffer_size != sizeof(PrintIds)) {
        LOGE("{}: did not return exactly sizeof(PrintIds) bytes", __func__);
        return -EBADMSG;
    }

    LOGD("GetFingerList reported {} fingers", prints->num_prints);

    list.clear();
    list.reserve(prints->num_prints);
    std::copy(prints->ids, prints->ids + prints->num_prints, std::back_inserter(list));

    for (auto p : list)
        LOGD("Print: {}", p);

    return 0;
}

int RbsTrustlet::RemovePrint(uint32_t gid, uint32_t fid) {
    auto api             = GetLockedApi();
    api.GetRequest().fid = fid;

    return CAPTURE_ERROR(SendCommand(api, CommandId::kRemovePrint, gid));
}

int RbsTrustlet::FinalizeIdentify() {
    return CAPTURE_ERROR(SendCommand(CommandId::kFinalizeIdentify));
}

int RbsTrustlet::GetEnrolledCount(uint32_t &count) {
    qsee::TypedDmaBuffer<uint32_t> result(mAllocator);
    int rc = CAPTURE_ERROR(SendModifiedCommand(result, CommandId::kGetEnrolledCount));
    if (rc)
        return rc;

    count = *result;

    return 0;
}

int RbsTrustlet::Identify(uint32_t gid, uint64_t opid, IdentifyResult &identifyResult) {
    // Modified command with data.
    auto api = GetLockedApi();

    auto &req = api.GetRequest();

    // Set to true if a HAT is passed and needs to be signed.
    req.fid = opid != 0;

    req.buffer_size                         = sizeof(opid);
    *reinterpret_cast<uint64_t *>(req.data) = opid;

    // A 512 byte buffer for the result; a match returns 85 bytes.
    struct IdentifyBuffer {
        uint8_t data[512];
    };
    qsee::TypedDmaBuffer<IdentifyBuffer> ionBuffer(mAllocator);

    int rc = CAPTURE_ERROR(SendModifiedCommand(api, ionBuffer, CommandId::kIdentify, gid));
    if (rc)
        return rc;

    const uint32_t returned =
        std::min<uint32_t>(api.Base().extra_buffer_size, sizeof(IdentifyBuffer));
    const uint8_t *raw = ionBuffer()->data;

    identifyResult = {};
    if (returned < 8) {
        LOGE("Identify returned only {} bytes", returned);
        return -EBADMSG;
    }

    memcpy(&identifyResult.match_id, raw, sizeof(uint32_t));
    memcpy(&identifyResult.raw_status, raw + 4, sizeof(uint32_t));

    const size_t hatOffset = 0x10;
    uint32_t hatSize       = 0;
    if (returned >= hatOffset)
        memcpy(&hatSize, raw + 0xc, sizeof(hatSize));
    identifyResult.returned_size = hatSize;

    const bool hasHat = hatSize == sizeof(hw_auth_token_t) && returned >= hatOffset + hatSize;
    if (hasHat)
        memcpy(&identifyResult.hat, raw + hatOffset, sizeof(hw_auth_token_t));

    // Only a match comes with a print id and a signed HAT.
    const bool matched    = identifyResult.match_id != 0 && hasHat;
    identifyResult.status = matched ? 0 : 1;
    LOGI("Identify: match_id = {}, raw status = {}, hat size = {} -> {}", identifyResult.match_id,
         identifyResult.raw_status, hatSize, matched ? "match" : "no match");

    return 0;
}

int RbsTrustlet::InitializeIdentify() {
    return CAPTURE_ERROR(SendCommand(CommandId::kInitializeIdentify));
}

int RbsTrustlet::SaveTemplate() {
    qsee::TypedDmaBuffer<uint32_t> result(mAllocator);
    int rc = CAPTURE_ERROR(SendModifiedCommand(result, CommandId::kSaveTemplate));
    if (rc)
        return rc;

    LOGD("Template save size = {}", *result);

    return 0;
}

int RbsTrustlet::UpdateTemplate(bool &updated) {
    qsee::TypedDmaBuffer<bool> result(mAllocator);
    int rc = CAPTURE_ERROR(SendModifiedCommand(result, CommandId::kUpdateTemplate));
    if (rc)
        return rc;

    LOGD("Template update success = {}", *result);
    updated = *result;

    return 0;
}

}  // namespace egistec::rbs
