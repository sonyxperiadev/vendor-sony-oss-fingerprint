/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2018-2023 Marijn Suijten
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <string>
#include <string_view>

#include <android-base/properties.h>

#include "qsee/ElfImage.h"
#include "qsee/KeymasterTrustlet.h"

#define LOG_TAG FP_LOG_TAG("Keymaster")
#include "util/Log.h"

namespace qsee {

namespace {

constexpr std::string_view kAppName  = "keymaster64";
constexpr std::string_view kPath     = "/vendor/firmware_mnt/image";
constexpr uint32_t kSharedBufferSize = 0x2400;

constexpr uint32_t kCmdGetMasterKey     = 0x205;
constexpr uint32_t kAuthTypeFingerprint = 0x02;

/** Request and response of kCmdGetMasterKey, at the start of the shared buffer. */
struct Request {
    uint32_t cmd_id;
    uint32_t auth_type;
};

struct Response {
    int32_t status;
    uint32_t offset;  // of the key, from the start of the buffer
    uint32_t length;
};

/**
 * Newer platforms keep the keymaster TZ app in a partition (keymaster_a/b) and have no
 * files of it; older ones have the split image in kPath.
 */
std::string PartitionPath() {
    return std::string("/dev/block/by-name/keymaster") +
           android::base::GetProperty("ro.boot.slot_suffix", "");
}

}  // namespace

KeymasterTrustlet::KeymasterTrustlet() : Trustlet(kAppName, kSharedBufferSize, kPath) {
}

KeymasterTrustlet::KeymasterTrustlet(const std::vector<uint8_t> &image)
    : Trustlet(kAppName, image, kSharedBufferSize) {
}

KeymasterTrustlet KeymasterTrustlet::Load() {
    const std::string partition = PartitionPath();
    if (access(partition.c_str(), R_OK) == 0) {
        LOGI("Loading {} from {}", kAppName, partition);
        return KeymasterTrustlet(ReadElfImage(partition));
    }

    LOGI("{} not found, loading {} from {}", partition, kAppName, kPath);

    return KeymasterTrustlet();
}

MasterKey KeymasterTrustlet::GetKey() {
    auto buffer = GetLockedBuffer();
    auto *req   = static_cast<Request *>(*buffer);

    req->cmd_id    = kCmdGetMasterKey;
    req->auth_type = kAuthTypeFingerprint;

    const int rc = SendCommand(*buffer, sizeof(Request), *buffer, kSharedBufferSize);
    if (rc)
        util::ThrowError("keymaster master key retrieval failed, rc = {}", rc);

    const auto *ret = static_cast<const Response *>(*buffer);
    LOGD("Keymaster response: status {}, length {}, offset {}", ret->status, ret->length,
         ret->offset);

    if (ret->status)
        util::ThrowError("Failed to retrieve the keymaster key, status = {}", ret->status);

    if (ret->length > kMasterKeySize)
        util::ThrowError("Keymaster returned too large key, {} > {}!", ret->length, kMasterKeySize);

    LOGW_IF(ret->length < kMasterKeySize, "Keymaster returned smaller key than expected, {} < {}",
            ret->length, kMasterKeySize);

    const auto *keyPtr = static_cast<const char *>(*buffer) + ret->offset;
    MasterKey key{};
    std::copy_n(keyPtr, ret->length, key.begin());

    return key;
}

}  // namespace qsee
