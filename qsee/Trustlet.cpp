/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2018-2023 Marijn Suijten
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#include <errno.h>

#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <utility>
#include <vector>

#include "qsee/Trustlet.h"
#include "util/SharedLibrary.h"

#define LOG_TAG FP_LOG_TAG("QSEECom")
#include "util/Log.h"

namespace qsee {

const Trustlet::Api &Trustlet::GetApi() {
    // Thread safe, and a failed attempt (an exception) is repeated on the next call.
    static const Api api = [] {
        const util::SharedLibrary lib("libQSEEComAPI.so");

        Api a;
        // Each is only needed for one kind of firmware file, the check is made when it is used.
        a.startApp          = lib.Find<StartAppFn>("QSEECom_start_app");
        a.startAppV2        = lib.Find<StartAppV2Fn>("QSEECom_start_app_V2");
        a.shutdownApp       = lib.Get<ShutdownAppFn>("QSEECom_shutdown_app");
        a.sendCmd           = lib.Get<SendCmdFn>("QSEECom_send_cmd");
        a.sendModifiedCmd64 = lib.Find<SendModifiedCmdFn>("QSEECom_send_modified_cmd_64");

        return a;
    }();

    return api;
}

Trustlet::Trustlet(std::string_view appName, uint32_t sharedBufferSize, std::string_view dir) {
    const Api &api = GetApi();
    if (!api.startApp)
        util::ThrowError("QSEECom_start_app not available, cannot load {}", appName);
    // The library wants NUL terminated strings.
    const std::string name(appName);
    const std::string path(dir);
    const int rc = api.startApp(&mHandle, path.c_str(), name.c_str(), sharedBufferSize);
    if (rc)
        util::ThrowError("start_app {} from {} failed, rc = {}", name, path, rc);
}

Trustlet::Trustlet(std::string_view firmwareFile, uint32_t sharedBufferSize) {
    const std::filesystem::path file(firmwareFile);
    const std::string appName   = file.stem().string();
    const std::string extension = file.extension().string();
    const Api &api              = GetApi();

    int rc;
    if (extension == ".mdt") {
        if (!api.startApp)
            util::ThrowError("QSEECom_start_app not available, cannot load {}", file.string());

        const std::string dir = file.parent_path().string();
        rc = api.startApp(&mHandle, dir.c_str(), appName.c_str(), sharedBufferSize);
    } else if (extension == ".mbn") {
        std::ifstream in(file, std::ios::binary | std::ios::ate);
        if (!in)
            util::ThrowError("Cannot open {}: {}", file.string(), strerror(errno));

        std::vector<uint8_t> image(static_cast<size_t>(in.tellg()));
        in.seekg(0);
        if (image.empty() || !in.read(reinterpret_cast<char *>(image.data()), image.size()))
            util::ThrowError("Cannot read {}", file.string());

        StartFromImage(appName, image, sharedBufferSize);
        return;
    } else {
        util::ThrowError("{}: the firmware has to be a .mdt or a .mbn file", file.string());
    }

    if (rc)
        util::ThrowError("Loading TZ app {} from {} failed, rc = {}", appName, file.string(), rc);
}

Trustlet::Trustlet(std::string_view appName, std::span<const uint8_t> image,
                   uint32_t sharedBufferSize) {
    StartFromImage(std::string(appName), image, sharedBufferSize);
}

void Trustlet::StartFromImage(const std::string &appName, std::span<const uint8_t> image,
                              uint32_t sharedBufferSize) {
    const Api &api = GetApi();
    if (!api.startAppV2)
        util::ThrowError("QSEECom_start_app_V2 not available, cannot load {}", appName);

    LOGV("Loading TZ app {} from memory ({} bytes)", appName, image.size());
    // The API takes a non-const pointer but does not change the image.
    const int rc =
        api.startAppV2(&mHandle, appName.c_str(), const_cast<unsigned char *>(image.data()),
                       static_cast<uint32_t>(image.size()), sharedBufferSize);
    if (rc)
        util::ThrowError("Loading TZ app {} from memory failed, rc = {}", appName, rc);
}

Trustlet::~Trustlet() {
    if (mHandle)
        GetApi().shutdownApp(&mHandle);
}

Trustlet::Trustlet(Trustlet &&other) noexcept : mHandle(std::exchange(other.mHandle, nullptr)) {
}

Trustlet &Trustlet::operator=(Trustlet &&other) noexcept {
    std::swap(mHandle, other.mHandle);

    return *this;
}

Trustlet::LockedBuffer Trustlet::GetLockedBuffer() {
    return LockedBuffer(this);
}

Trustlet::LockedBuffer::LockedBuffer(Trustlet *trustlet) : mTrustlet(trustlet) {
    LOGV("Locking {}", static_cast<const void *>(mTrustlet));
    mTrustlet->mBufferMutex.lock();
}

Trustlet::LockedBuffer::~LockedBuffer() {
    if (!mTrustlet)
        return;

    LOGV("Unlocking {}", static_cast<const void *>(mTrustlet));
    mTrustlet->mBufferMutex.unlock();
}

Trustlet::LockedBuffer::LockedBuffer(LockedBuffer &&other) noexcept
    : mTrustlet(std::exchange(other.mTrustlet, nullptr)) {
}

Trustlet::LockedBuffer &Trustlet::LockedBuffer::operator=(LockedBuffer &&other) noexcept {
    std::swap(mTrustlet, other.mTrustlet);

    return *this;
}

void *Trustlet::LockedBuffer::operator*() {
    return mTrustlet->mHandle->ion_sbuffer;
}

const void *Trustlet::LockedBuffer::operator*() const {
    return mTrustlet->mHandle->ion_sbuffer;
}

int Trustlet::SendCommand(const void *sendBuf, uint32_t sendLen, void *recvBuf, uint32_t recvLen) {
    return GetApi().sendCmd(mHandle, sendBuf, sendLen, recvBuf, recvLen);
}

int Trustlet::SendModifiedCommand(const void *sendBuf, uint32_t sendLen, void *recvBuf,
                                  uint32_t recvLen, QSEECom_ion_fd_info *ifdData) {
    const Api &api = GetApi();
    if (!api.sendModifiedCmd64)
        return -ENOSYS;

    return api.sendModifiedCmd64(mHandle, sendBuf, sendLen, recvBuf, recvLen, ifdData);
}

}  // namespace qsee
