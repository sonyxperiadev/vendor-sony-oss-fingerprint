/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#include <errno.h>
#include <string.h>
#include <unistd.h>

#include <algorithm>
#include <exception>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include "egistec/bix/BixFlow.h"
#include "egistec/bix/BixProtocol.h"
#include "egistec/bix/BixTrustlet.h"
#include "qsee/TzApp.h"

#define LOG_TAG FP_LOG_TAG("BIX")
#include "util/Log.h"

namespace egistec::bix {

namespace {

/** Size of the buffer QSEECom shares with the TZ app (egisap64, see qsee/TzApp.h). */
constexpr uint32_t kSharedBufferSize = 0x2400;

/** Size of the dma-buf that carries results (the largest one seen is 4260 bytes). */
constexpr size_t kDmaBufferSize                 = 8192;
constexpr uint32_t kField28AfterFirstDmaCommand = 90;

/**
 * Through Mink the request is not the whole shared buffer: it is 1024 bytes, 2048 for the
 * configuration, and the request and the buffer of the answer together may not exceed 4096.
 */
constexpr size_t kMinkRequestLength      = 0x400;
constexpr size_t kMinkLargeRequestLength = 0x800;

/** How the TZ app is called, see qsee::kTzTransport. */
enum class Transport {
    kAuto,
    kMink,
    kQseecom,
};

/** The transport qsee::kTzTransport asks for. */
Transport ConfiguredTransport() {
    if (qsee::kTzTransport == "mink")
        return Transport::kMink;
    if (qsee::kTzTransport == "qseecom")
        return Transport::kQseecom;

    if (qsee::kTzTransport != "auto")
        LOGW("Unknown tz_transport '{}', using auto", qsee::kTzTransport);

    return Transport::kAuto;
}

/** Whether Mink can be tried at all: smcinvoke is there and the TZ app is a single .mbn. */
bool MinkPossible() {
    return access("/dev/smcinvoke", F_OK) == 0 && qsee::kTzFirmware.ends_with(".mbn");
}

}  // namespace

/**
 * The app loaded through libQSEEComAPI.so; the protected parts of qsee::Trustlet that this uses.
 */
class BixTrustlet::QseeApp : public qsee::Trustlet {
   public:
    QseeApp() : qsee::Trustlet(qsee::kTzFirmware, kSharedBufferSize) {
    }

    using qsee::Trustlet::GetLockedBuffer;
    using qsee::Trustlet::SendModifiedCommand;
};

BixTrustlet::BixTrustlet() {
    Load();
}

BixTrustlet::~BixTrustlet() = default;

void BixTrustlet::Load() {
    switch (ConfiguredTransport()) {
        case Transport::kMink:
            LoadMink();
            break;

        case Transport::kQseecom:
            LoadQsee();
            break;

        case Transport::kAuto:
            LoadAuto();
            break;
    }
}

void BixTrustlet::LoadMink() {
    if (!qsee::kTzFirmware.ends_with(".mbn"))
        util::ThrowError("Mink loads a .mbn, but the TZ app is {}", qsee::kTzFirmware);

    mMink = std::make_unique<qsee::MinkApp>(qsee::kTzFirmware);
    LOGI("Calling the TZ app through Mink");
}

void BixTrustlet::LoadQsee() {
    mQsee = std::make_unique<QseeApp>();
    LOGI("Calling the TZ app through QSEECom");
}

void BixTrustlet::LoadAuto() {
    /*
     * Both device nodes can exist while only one of them reaches the TZ app (on Kalama QSEECom is
     * a compatibility layer over smcinvoke, and the TZ app does not answer through it), so the
     * transport is the one the TZ app answers through. Mink first: a Mink that does not work fails
     * cleanly (no library, the loader refuses), QSEECom may just come back with nothing.
     */
    if (MinkPossible()) {
        try {
            LoadMink();
            if (Answers())
                return;

            LOGW("The TZ app does not answer through Mink, trying QSEECom");
        } catch (const std::exception &e) {
            LOGW("Loading the TZ app through Mink failed ({}), trying QSEECom", e.what());
        }

        Unload();
    }

    // The last resort: there is nothing else to try, so a missing answer is only logged.
    LoadQsee();
    LOGW_IF(!Answers(), "The TZ app does not answer the probe through QSEECom either");
}

bool BixTrustlet::Answers() {
    const Result r = Command(CommandId::kProbe);
    LOGD("Probe: rc = {}, ec = {:#x}", r.rc, r.ec);

    /*
     * Through Mink a transport that does not reach the TZ app fails the invoke. Through QSEECom
     * the call may succeed with an empty response; only the TZ app answers the probe with ec = 1.
     */
    return r.rc == 0 && (mMink || r.ec == kEcProbe);
}

void BixTrustlet::Unload() {
    mQsee.reset();
    mMink.reset();
    mSequence = 0;
    mField28  = 0;
}

void BixTrustlet::Restart() {
    // Unload first, then load: two instances of the same app must not exist at once.
    Unload();
    Load();
}

BixTrustlet::Result BixTrustlet::Command(CommandId command, util::Bytes payload) {
    return Transact(command, payload, 0, false, {});
}

BixTrustlet::Result BixTrustlet::Query(CommandId command, util::Bytes payload, uint32_t outLen,
                                       util::Bytes dmaIn) {
    return Transact(command, payload, outLen, true, dmaIn);
}

BixTrustlet::Result BixTrustlet::WriteProperty(Property property, util::Bytes value) {
    return Command(CommandId::kSetProperty, BuildSetProperty(property, value));
}

BixTrustlet::Result BixTrustlet::ReadProperty(Property property, uint32_t outLen) {
    return Query(CommandId::kGetProperty, util::ObjectBytes(property), outLen);
}

BixTrustlet::Result BixTrustlet::Transact(CommandId command, util::Bytes payload, uint32_t outLen,
                                          bool useDmaBuf, util::Bytes dmaIn) {
    if (mMink)
        return TransactMink(command, payload, useDmaBuf ? outLen : 0, dmaIn);

    return TransactQsee(command, payload, outLen, useDmaBuf, dmaIn);
}

BixTrustlet::Result BixTrustlet::TransactMink(CommandId command, util::Bytes payload,
                                              uint32_t outLen, util::Bytes dmaIn) {
    Result result;

    if (outLen > kDmaBufferSize) {
        LOGE("Command {:#x}: result of {} bytes does not fit", util::Raw(command), outLen);
        result.rc = -EMSGSIZE;
        return result;
    }

    /*
     * Through QSEECom the TZ app reads some of its input from the dma-buf (the first enroll stage
     * with the HAT, the service reply with the power state of the sensor). The app of the Mink
     * platforms has no dma-buf: the input is the data of the message. Where there is dma input it
     * starts with the payload (the stages) or the payload is empty (the service reply), so it
     * replaces it.
     */
    if (!dmaIn.empty())
        payload = dmaIn;

    const bool wantData = outLen != 0;

    /*
     * Only the message (process id, command, sequence, size, data) is handed over, the part of the
     * QSEECom request that starts at kMessageOffset; the dma addresses, the result size and field28
     * in front of it do not exist here.
     */
    const size_t needed = kMessageHeaderSize + payload.size();
    const size_t reqLen = (command == CommandId::kSetConfig || needed > kMinkRequestLength)
                              ? kMinkLargeRequestLength
                              : kMinkRequestLength;
    if (needed > reqLen) {
        LOGE("Command {:#x}: payload of {} bytes does not fit", util::Raw(command), payload.size());
        result.rc = -EMSGSIZE;
        return result;
    }

    const RequestArgs args = {
        .command  = util::Raw(command),
        .sequence = ++mSequence,
        .data     = payload,
        .out_len  = outLen,
        .field28  = mField28,
    };

    std::vector<uint8_t> frame(kRequestLength, 0);
    if (!BuildRequest(frame, args)) {
        LOGE("Command {:#x}: payload of {} bytes does not fit", util::Raw(command), payload.size());
        result.rc = -EMSGSIZE;
        return result;
    }

    std::vector<uint8_t> message(reqLen, 0);
    std::copy_n(frame.begin() + kMessageOffset, std::min(reqLen, kRequestLength - kMessageOffset),
                message.begin());

    const auto reply = mMink->Call(message, wantData, outLen);
    result.rc        = reply.rc;
    if (result.rc) {
        LOGE("Command {:#x} failed with rc = {}", util::Raw(command), result.rc);
        return result;
    }

    result.ec      = static_cast<uint32_t>(reply.status);
    result.out_len = reply.out_len ? reply.out_len : static_cast<uint32_t>(reply.data.size());
    result.out.assign(reply.data.begin(),
                      reply.data.begin() + std::min<size_t>(result.out_len, reply.data.size()));

    LOGV("Command {:#x} (seq {}): ec = {:#x}, {} bytes returned", util::Raw(command), args.sequence,
         result.ec, result.out_len);

    return result;
}

BixTrustlet::Result BixTrustlet::TransactQsee(CommandId command, util::Bytes payload,
                                              uint32_t outLen, bool useDmaBuf, util::Bytes dmaIn) {
    Result result;

    if (useDmaBuf && (outLen > kDmaBufferSize || dmaIn.size() > kDmaBufferSize)) {
        LOGE("Command {:#x}: result of {} bytes does not fit", util::Raw(command), outLen);
        result.rc = -EMSGSIZE;
        return result;
    }

    if (useDmaBuf)
        mField28 = kField28AfterFirstDmaCommand;

    auto locked = mQsee->GetLockedBuffer();
    const std::span sbuf(static_cast<uint8_t *>(*locked), kRequestLength + kResponseLength);

    const RequestArgs args = {
        .command  = util::Raw(command),
        .sequence = ++mSequence,
        .data     = payload,
        .out_len  = useDmaBuf ? outLen : 0,
        .field28  = mField28,
    };

    std::ranges::fill(sbuf, 0);
    if (!BuildRequest(sbuf.first(kRequestLength), args)) {
        LOGE("Command {:#x}: payload of {} bytes does not fit", util::Raw(command), payload.size());
        result.rc = -EMSGSIZE;
        return result;
    }

    QSEECom_ion_fd_info ifdData = {};

    /*
     * Both entries point into the same dma-buf: the TZ app reads its input from and writes its
     * result to it.
     */
    std::optional<qsee::DmaBuffer> buffer;
    std::span<uint8_t> dma;
    if (useDmaBuf) {
        buffer.emplace(mAllocator, kDmaBufferSize);
        dma = {static_cast<uint8_t *>((*buffer)()), kDmaBufferSize};
        std::ranges::fill(dma, 0);
        std::ranges::copy(dmaIn, dma.begin());
        ifdData.data[0] = {buffer->GetFd(), kDmaCmdBufOffset1};
        ifdData.data[1] = {buffer->GetFd(), kDmaCmdBufOffset2};
    }

    result.rc = mQsee->SendModifiedCommand(sbuf.data(), kRequestLength,
                                           sbuf.data() + kRequestLength, kResponseLength, &ifdData);
    if (result.rc) {
        LOGE("Command {:#x} failed with rc = {}", util::Raw(command), result.rc);
        return result;
    }

    const Response response = ParseResponse(sbuf.subspan(kRequestLength));
    result.ec               = response.ec;
    result.out_len          = response.out_len;

    if (useDmaBuf)
        result.out.assign(dma.begin(),
                          dma.begin() + std::min<size_t>(response.out_len, dma.size()));

    LOGV("Command {:#x} (seq {}): ec = {:#x}, {} bytes returned", util::Raw(command), args.sequence,
         result.ec, result.out_len);

    return result;
}

}  // namespace egistec::bix
