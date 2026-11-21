/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#include <cstring>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <utility>

#include "qsee/MinkApp.h"
#include "util/SharedLibrary.h"

#define LOG_TAG FP_LOG_TAG("Mink")
#include "util/Log.h"

namespace qsee {

namespace {

constexpr uint32_t kAppLoaderUid = 3;  // CAppLoader_UID

/** The methods of the objects that are invoked. */
constexpr ObjectOp kClientEnvOpen    = 0;  // IClientEnv::open(uid) -> object
constexpr ObjectOp kAppLoaderLoad    = 0;  // IAppLoader::loadFromBuffer(elf) -> IAppController
constexpr ObjectOp kControllerGetApp = 2;  // IAppController::getAppObject() -> object
constexpr ObjectOp kAppRequest       = 0;  // the app object: request -> (data, status)

/**
 * The header of a chunk of data the app returns (offsets in the chunk buffer). The data follows at
 * kChunkData.
 */
constexpr size_t kChunkMore  = 0x00;  // u32, non-zero if another chunk follows
constexpr size_t kChunkLen   = 0x04;  // u32, bytes of data in this chunk
constexpr size_t kChunkTotal = 0x0c;  // u32, bytes of data in all chunks
constexpr size_t kChunkData  = 0x14;

using GetClientEnvFn = int (*)(Object *);

/**
 * TZCom_getClientEnvObject() of libminkdescriptor.so, loaded on the first call. Throws if the
 * library or the symbol is missing.
 */
GetClientEnvFn Resolve() {
    // Thread safe, and a failed attempt (an exception) is repeated on the next call.
    static const GetClientEnvFn fn =
        util::SharedLibrary("libminkdescriptor.so").Get<GetClientEnvFn>("TZCom_getClientEnvObject");

    return fn;
}

/** A little endian u32 at 'p' (which need not be aligned). */
uint32_t ReadU32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, sizeof(v));

    return v;
}

}  // namespace

MinkApp::MinkApp(std::string_view firmwareFile) {
    std::ifstream file(std::string(firmwareFile), std::ios::binary);
    if (!file)
        throw std::runtime_error("cannot open " + std::string(firmwareFile));

    const std::vector<uint8_t> image((std::istreambuf_iterator<char>(file)),
                                     std::istreambuf_iterator<char>());

    Object env = Object_NULL;
    if (int rc = Resolve()(&env))
        throw std::runtime_error("TZCom_getClientEnvObject failed: " + std::to_string(rc));

    try {
        uint32_t uid   = kAppLoaderUid;
        ObjectArg a[2] = {};
        a[0].bi        = {&uid, sizeof(uid)};
        if (int rc = Object_invoke(env, kClientEnvOpen, a, ObjectCounts_pack(1, 0, 0, 1)))
            throw std::runtime_error("IClientEnv::open(app loader) failed: " + std::to_string(rc));

        mLoader = a[1].o;

        a[0].bi = {image.data(), image.size()};
        a[1]    = {};
        if (int rc = Object_invoke(mLoader, kAppLoaderLoad, a, ObjectCounts_pack(1, 0, 0, 1)))
            throw std::runtime_error("IAppLoader::loadFromBuffer failed: " + std::to_string(rc));

        mController = a[1].o;

        ObjectArg g[1] = {};
        if (int rc =
                Object_invoke(mController, kControllerGetApp, g, ObjectCounts_pack(0, 0, 0, 1)))
            throw std::runtime_error("IAppController::getAppObject failed: " + std::to_string(rc));

        mApp = g[0].o;
    } catch (...) {
        Release();
        Object_ASSIGN_NULL(env);
        throw;
    }

    Object_ASSIGN_NULL(env);
    LOGI("Loaded {} ({} bytes)", firmwareFile, image.size());
}

MinkApp::~MinkApp() {
    Release();
}

void MinkApp::Release() {
    Object_ASSIGN_NULL(mApp);
    Object_ASSIGN_NULL(mController);
    Object_ASSIGN_NULL(mLoader);
}

MinkApp::MinkApp(MinkApp &&other) noexcept
    : mLoader(std::exchange(other.mLoader, Object_NULL)),
      mController(std::exchange(other.mController, Object_NULL)),
      mApp(std::exchange(other.mApp, Object_NULL)) {
}

MinkApp &MinkApp::operator=(MinkApp &&other) noexcept {
    if (this != &other) {
        Release();
        mLoader     = std::exchange(other.mLoader, Object_NULL);
        mController = std::exchange(other.mController, Object_NULL);
        mApp        = std::exchange(other.mApp, Object_NULL);
    }

    return *this;
}

MinkApp::Reply MinkApp::Call(std::span<const uint8_t> request, bool wantData, uint32_t outLen) {
    Reply reply;

    const size_t inSize    = kHeaderSize + request.size();
    const size_t chunkSize = wantData ? kChunkBufferSize : 0;
    if (inSize + chunkSize > kMaxTotal) {
        LOGE("Request of {} bytes does not fit ({} + {} > {})", request.size(), inSize, chunkSize,
             kMaxTotal);
        reply.rc = -EMSGSIZE;
        return reply;
    }

    /*
     * Header: the length of the answer the caller expects, 0, the size of the request buffer.
     */
    std::vector<uint8_t> in(inSize, 0);
    const uint32_t requestSize = static_cast<uint32_t>(request.size());
    memcpy(in.data(), &outLen, sizeof(outLen));
    memcpy(in.data() + 8, &requestSize, sizeof(requestSize));
    memcpy(in.data() + kHeaderSize, request.data(), request.size());

    std::vector<uint8_t> chunk(kChunkBufferSize);
    int32_t appStatus = 0;

    for (;;) {
        std::fill(chunk.begin(), chunk.end(), 0);
        ObjectArg a[3] = {};
        a[0].bi        = {in.data(), in.size()};
        a[1].b         = {chunk.data(), chunkSize};
        a[2].b         = {&appStatus, sizeof(appStatus)};

        reply.rc = Object_invoke(mApp, kAppRequest, a, ObjectCounts_pack(1, 2, 0, 0));
        if (reply.rc) {
            LOGE("Invoke failed: {}", reply.rc);
            return reply;
        }

        reply.status = appStatus;
        if (!wantData)
            return reply;

        const uint32_t len = ReadU32(&chunk[kChunkLen]);
        reply.out_len      = ReadU32(&chunk[kChunkTotal]);
        if (len > kChunkBufferSize - kChunkData) {
            LOGE("Chunk of {} bytes is too big", len);
            reply.rc = -EPROTO;
            return reply;
        }

        reply.data.insert(reply.data.end(), chunk.begin() + kChunkData,
                          chunk.begin() + kChunkData + len);

        // The same request is repeated until the app says that nothing follows.
        if (ReadU32(&chunk[kChunkMore]) == 0)
            return reply;
    }
}

}  // namespace qsee
